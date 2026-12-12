<?php
/**
 * Deleted files: a copy of every file or folder MuRu Guard deletes, kept for 30 days so a wrong delete can be undone.
 *
 * Before a flagged file or folder is deleted from the scan results, its bytes are saved in MuRu Guard's data folder
 * (helpers/data/recycle/). Each copy is a stub-protected data file: it opens with the same 403 "Forbidden" PHP stub as
 * every other data file and keeps the original bytes base64-encoded inside JSON, so a saved webshell can never run and
 * a direct web request gets nothing. When the copy cannot be made (too large, unreadable, the folder is not writable)
 * the delete does not happen. Restore puts the bytes back at the same path and never overwrites a file that is there
 * again. Copies older than 30 days are removed by themselves. Works on the Free edition, offline, on Joomla 3.10 to 6.
 */

defined('_JEXEC') or die;

class MuruguardRecycleBin
{
    /** Days a copy is kept before it is removed by itself. */
    public const RETENTION_DAYS = 30;

    /** Largest total size one deleted file or folder may have and still be saved (bytes). */
    public const MAX_ENTRY_BYTES = 26214400; // 25 MB

    /** Most files one deleted folder may hold and still be saved. */
    public const MAX_ENTRY_FILES = 2000;

    /** Largest total size of every saved copy together (bytes); the oldest copies make room for a new one. */
    public const MAX_TOTAL_BYTES = 209715200; // 200 MB

    public static function dir(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/recycle';
    }

    // ------------------------------------------------------------------
    // Pure parts
    // ------------------------------------------------------------------

    /** A copy's id as it appears in a file name or a form field: 8 to 40 lowercase hex characters, or '' when not. Pure. */
    public static function cleanId(string $id): string
    {
        $id = strtolower(trim($id));
        return preg_match('/^[a-f0-9]{8,40}$/', $id) ? $id : '';
    }

    /**
     * A relative path inside the site that a restore may write to, or '' when it is not one: no "..", no absolute or
     * drive path, no NUL byte, forward slashes only. Pure.
     */
    public static function cleanRelPath(string $rel): string
    {
        $rel = str_replace('\\', '/', $rel);
        if ($rel === '' || strpos($rel, "\0") !== false || $rel[0] === '/' || preg_match('#^[A-Za-z]:#', $rel)) return '';
        foreach (explode('/', $rel) as $part) {
            if ($part === '' || $part === '.' || $part === '..') return '';
        }
        return $rel;
    }

    /** True when a copy saved at $at (unix time) is past the retention period at $now. Pure. */
    public static function isExpired(int $at, int $now): bool
    {
        return $at <= 0 || ($now - $at) > self::RETENTION_DAYS * 86400;
    }

    // ------------------------------------------------------------------
    // Saving a copy
    // ------------------------------------------------------------------

    /**
     * Saves a copy of $abs (a file or a folder at $relPath inside the site) before it is deleted. Returns the copy's id,
     * or null when no copy could be made, in which case the caller must not delete.
     */
    public static function save(string $abs, string $relPath, string $kind): ?string
    {
        if (!self::ensureDir()) return null;
        self::purgeExpired();

        $files = [];
        $total = 0;
        if (is_file($abs) && !is_link($abs)) {
            $size = (int) @filesize($abs);
            if ($size > self::MAX_ENTRY_BYTES) return null;
            $bytes = @file_get_contents($abs);
            if ($bytes === false) return null;
            $files[] = ['rel' => '', 'b64' => base64_encode($bytes), 'sha256' => hash('sha256', $bytes), 'size' => strlen($bytes)];
            $total = strlen($bytes);
            $type = 'file';
        } elseif (is_dir($abs) && !is_link($abs)) {
            if (!self::collectFolder($abs, '', $files, $total)) return null;
            $type = 'folder';
        } else {
            return null;
        }

        self::makeRoomFor($total);

        $id = bin2hex(random_bytes(8));
        $user = '';
        try {
            $identity = MuruguardCompat::getUser();
            $user = $identity ? (string) $identity->username : '';
        } catch (\Throwable $e) { /* a copy without a name is still a copy */ }

        $entry = [
            'id'    => $id,
            'path'  => $relPath,
            'type'  => $type,
            'kind'  => $kind,
            'at'    => time(),
            'user'  => $user,
            'size'  => $total,
            'count' => count($files),
            'files' => $files,
        ];
        if (!\MuruguardHelper::writeDataFile(self::entryPath($id), $entry)) {
            @unlink(self::entryPath($id));
            return null;
        }
        // Read it back: a copy that cannot be read is not a copy.
        $check = self::read($id);
        if ($check === null || count((array) ($check['files'] ?? [])) !== count($files)) {
            @unlink(self::entryPath($id));
            return null;
        }
        self::writeIndexRow($entry);
        return $id;
    }

    /** Adds every file under $dir to $files (paths relative to the deleted folder). False when a limit is hit or a file cannot be read. */
    private static function collectFolder(string $dir, string $prefix, array &$files, int &$total): bool
    {
        $items = @scandir($dir);
        if ($items === false) return false;
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            $path = $dir . '/' . $item;
            $rel  = $prefix === '' ? $item : $prefix . '/' . $item;
            if (is_link($path)) continue; // a link is removed, never followed; nothing to keep
            if (is_dir($path)) {
                $files[] = ['rel' => $rel, 'dir' => true];
                if (!self::collectFolder($path, $rel, $files, $total)) return false;
                continue;
            }
            if (!is_file($path)) continue;
            if (count($files) >= self::MAX_ENTRY_FILES) return false;
            $size = (int) @filesize($path);
            if ($total + $size > self::MAX_ENTRY_BYTES) return false;
            $bytes = @file_get_contents($path);
            if ($bytes === false) return false;
            $files[] = ['rel' => $rel, 'b64' => base64_encode($bytes), 'sha256' => hash('sha256', $bytes), 'size' => strlen($bytes)];
            $total += strlen($bytes);
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Listing, restoring, removing
    // ------------------------------------------------------------------

    /** Every saved copy, newest first, without the file contents: id, path, type, kind, at, user, size, count. */
    public static function listEntries(): array
    {
        self::purgeExpired();
        $rows = array_values(self::readIndex());
        usort($rows, static function ($a, $b) { return (int) ($b['at'] ?? 0) <=> (int) ($a['at'] ?? 0); });
        return $rows;
    }

    /**
     * Puts a saved copy back at its original path. Never overwrites: a file that exists again is left as it is and
     * reported. Returns ['ok' => bool, 'restored' => int, 'skipped' => string[], 'error' => ?string].
     */
    public static function restore(string $id, string $rootReal): array
    {
        $id = self::cleanId($id);
        $entry = $id === '' ? null : self::read($id);
        if ($entry === null) return ['ok' => false, 'restored' => 0, 'skipped' => [], 'error' => 'not_found'];

        $base = self::cleanRelPath((string) ($entry['path'] ?? ''));
        if ($base === '') return ['ok' => false, 'restored' => 0, 'skipped' => [], 'error' => 'bad_path'];
        $resolved = realpath($rootReal);
        if ($resolved === false) return ['ok' => false, 'restored' => 0, 'skipped' => [], 'error' => 'bad_path'];
        $rootReal = rtrim(str_replace('\\', '/', $resolved), '/');

        $restored = 0;
        $skipped  = [];
        foreach ((array) ($entry['files'] ?? []) as $f) {
            $sub = (string) ($f['rel'] ?? '');
            if ($sub !== '' && self::cleanRelPath($sub) === '') { $skipped[] = $sub; continue; }
            $rel = $sub === '' ? $base : $base . '/' . $sub;
            $target = $rootReal . '/' . $rel;

            if (!empty($f['dir'])) {
                if (!is_dir($target) && !@mkdir($target, 0755, true)) $skipped[] = $rel;
                continue;
            }
            if (file_exists($target) || is_link($target)) { $skipped[] = $rel; continue; }
            $parent = dirname($target);
            if (!is_dir($parent) && !@mkdir($parent, 0755, true)) { $skipped[] = $rel; continue; }
            // The parent must still be inside the site after any link on the way.
            $parentReal = realpath($parent);
            if ($parentReal === false || strpos(str_replace('\\', '/', $parentReal) . '/', $rootReal . '/') !== 0) { $skipped[] = $rel; continue; }

            $bytes = base64_decode((string) ($f['b64'] ?? ''), true);
            if ($bytes === false || hash('sha256', $bytes) !== (string) ($f['sha256'] ?? '')) { $skipped[] = $rel; continue; }
            if (@file_put_contents($target, $bytes) === false) { $skipped[] = $rel; continue; }
            $restored++;
        }

        if ($skipped === []) self::remove($id);
        return ['ok' => $skipped === [], 'restored' => $restored, 'skipped' => $skipped, 'error' => null];
    }

    /** Removes a saved copy for good. */
    public static function remove(string $id): void
    {
        $id = self::cleanId($id);
        if ($id === '') return;
        @unlink(self::entryPath($id));
        $index = self::readIndex();
        unset($index[$id]);
        self::writeIndex($index);
    }

    /** Removes copies older than the retention period. */
    public static function purgeExpired(): void
    {
        $index = self::readIndex();
        $now = time();
        $changed = false;
        foreach ($index as $id => $row) {
            if (self::isExpired((int) ($row['at'] ?? 0), $now) || !is_file(self::entryPath((string) $id))) {
                @unlink(self::entryPath((string) $id));
                unset($index[$id]);
                $changed = true;
            }
        }
        if ($changed) self::writeIndex($index);
    }

    /** Removes the oldest copies until $incoming more bytes fit under MAX_TOTAL_BYTES. */
    private static function makeRoomFor(int $incoming): void
    {
        $index = self::readIndex();
        $used = 0;
        foreach ($index as $row) $used += (int) ($row['size'] ?? 0);
        if ($used + $incoming <= self::MAX_TOTAL_BYTES) return;
        uasort($index, static function ($a, $b) { return (int) ($a['at'] ?? 0) <=> (int) ($b['at'] ?? 0); });
        foreach ($index as $id => $row) {
            if ($used + $incoming <= self::MAX_TOTAL_BYTES) break;
            @unlink(self::entryPath((string) $id));
            $used -= (int) ($row['size'] ?? 0);
            unset($index[$id]);
        }
        self::writeIndex($index);
    }

    // ------------------------------------------------------------------
    // Storage
    // ------------------------------------------------------------------

    private static function entryPath(string $id): string
    {
        return self::dir() . '/copy-' . $id . '.php';
    }

    private static function indexPath(): string
    {
        return self::dir() . '/index.php';
    }

    private static function read(string $id): ?array
    {
        $path = self::entryPath($id);
        if (!is_file($path)) return null;
        $data = json_decode(\MuruguardHelper::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($data) && isset($data['id'], $data['path']) ? $data : null;
    }

    private static function readIndex(): array
    {
        $path = self::indexPath();
        if (!is_file($path)) return [];
        $data = json_decode(\MuruguardHelper::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($data) ? $data : [];
    }

    private static function writeIndex(array $index): void
    {
        \MuruguardHelper::writeDataFile(self::indexPath(), $index);
    }

    private static function writeIndexRow(array $entry): void
    {
        $index = self::readIndex();
        unset($entry['files']);
        $index[$entry['id']] = $entry;
        self::writeIndex($index);
    }

    /** Creates the folder with an empty index.html and a deny-all .htaccess on first use. */
    private static function ensureDir(): bool
    {
        $dir = self::dir();
        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) return false;
        if (!is_file($dir . '/index.html')) @file_put_contents($dir . '/index.html', '<!DOCTYPE html><title></title>');
        if (!is_file($dir . '/.htaccess')) {
            @file_put_contents($dir . '/.htaccess', "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order deny,allow\n  Deny from all\n</IfModule>\n");
        }
        return is_writable($dir);
    }
}
