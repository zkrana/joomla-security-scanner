<?php
/**
 * Fixes for end-of-life Joomla 3 and 4 core flaws.
 *
 * Joomla no longer fixes Joomla 3 and 4. The store publishes a short list of fixes in its feed; each one names the
 * Joomla versions, one core file, the SHA-256 of that file as Joomla shipped it, and the patched file (with its own
 * SHA-256). A fix is offered only when the file on disk matches the original byte for byte. Applying it first saves
 * the original file in MuRu Guard's data folder (so it can be put back), then writes and checks the patched file. A
 * fix is never an upgrade: the advice to move to Joomla 5 or 6 stays on screen.
 */

defined('_JEXEC') or die;

class MuruguardCoreFix
{
    /** Core folders a fix may touch; anything else is refused. */
    private const ALLOWED_PREFIXES = ['libraries/', 'administrator/components/com_', 'components/com_', 'plugins/', 'administrator/modules/', 'modules/', 'includes/', 'administrator/includes/', 'layouts/', 'api/'];

    // ------------------------------------------------------------------
    // Pure parts (tests/n18_n19_test.php)
    // ------------------------------------------------------------------

    /**
     * A fix from the feed, checked and trimmed, or null when anything about it is off: a path outside Joomla's core
     * folders or with "..", not a .php file, hashes that are not SHA-256, no versions, or patched content whose hash is
     * not the stated one. Pure.
     */
    public static function validate($fix): ?array
    {
        if (!is_array($fix)) return null;
        $file = ltrim(str_replace('\\', '/', trim((string) ($fix['file'] ?? ''))), '/');
        if ($file === '' || strpos($file, '..') !== false || !preg_match('/\.php$/', $file) || !preg_match('#^[A-Za-z0-9_./-]+$#', $file)) return null;
        $allowed = false;
        foreach (self::ALLOWED_PREFIXES as $p) if (strpos($file, $p) === 0) $allowed = true;
        if (!$allowed) return null;
        $orig = strtolower((string) ($fix['originalSha256'] ?? ''));
        $patchedHash = strtolower((string) ($fix['patchedSha256'] ?? ''));
        if (!preg_match('/^[a-f0-9]{64}$/', $orig) || !preg_match('/^[a-f0-9]{64}$/', $patchedHash) || $orig === $patchedHash) return null;
        $versions = array_values(array_filter(array_map(static function ($v) { return trim((string) $v); }, (array) ($fix['versions'] ?? [])), static function ($v) { return preg_match('/^[34]\.\d+\.\d+$/', $v) === 1; }));
        if ($versions === []) return null;
        $patched = base64_decode((string) ($fix['patched'] ?? ''), true);
        if (!is_string($patched) || $patched === '' || hash('sha256', $patched) !== $patchedHash) return null;
        return [
            'id' => preg_replace('/[^A-Za-z0-9_-]/', '', (string) ($fix['id'] ?? '')) ?: substr($patchedHash, 0, 16),
            'title' => mb_substr(trim((string) ($fix['title'] ?? 'Core fix')), 0, 200),
            'cve' => mb_substr(trim((string) ($fix['cve'] ?? '')), 0, 40),
            'versions' => $versions, 'file' => $file, 'originalSha256' => $orig, 'patchedSha256' => $patchedHash, 'patched' => $patched,
        ];
    }

    /**
     * What a fix means for this site: 'apply' (the file is the untouched original), 'applied' (already the patched
     * file), 'changed' (the file differs from both: never touched), 'missing' or 'other_version'. Pure.
     */
    public static function status(array $fix, string $jversion, ?string $diskSha256): string
    {
        $v = preg_match('/^(\d+\.\d+\.\d+)/', $jversion, $m) ? $m[1] : '';
        if (!in_array($v, $fix['versions'], true)) return 'other_version';
        if ($diskSha256 === null) return 'missing';
        if ($diskSha256 === $fix['originalSha256']) return 'apply';
        if ($diskSha256 === $fix['patchedSha256']) return 'applied';
        return 'changed';
    }

    // ------------------------------------------------------------------
    // Joomla side
    // ------------------------------------------------------------------

    /** The valid fixes from the cached feed (no network call). */
    public static function fixes(): array
    {
        $out = [];
        foreach (\MuruguardHelper::cachedCoreFixes() as $f) {
            $v = self::validate($f);
            if ($v !== null) $out[$v['id']] = $v;
        }
        return $out;
    }

    /** Fixes that concern this site's Joomla version, with their status (no patched content). */
    public static function forThisSite(): array
    {
        $jv = defined('JVERSION') ? (string) JVERSION : '';
        $out = [];
        foreach (self::fixes() as $f) {
            $abs = JPATH_ROOT . '/' . $f['file'];
            $hash = is_file($abs) ? (string) @hash_file('sha256', $abs) : null;
            $status = self::status($f, $jv, $hash ?: null);
            if ($status === 'other_version') continue;
            $out[] = ['id' => $f['id'], 'title' => $f['title'], 'cve' => $f['cve'], 'file' => $f['file'], 'status' => $status];
        }
        return $out;
    }

    /** Where the original of a fixed file is kept: a PHP data file that refuses to run (see MuruguardHelper::writeDataFile()). */
    public static function backupPath(string $id): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/corefix-backup-' . preg_replace('/[^A-Za-z0-9_-]/', '', $id) . '.php';
    }

    /** Applies one fix. Returns 'ok' or a reason: not_found, not_original, no_snapshot (no backup), write_failed. */
    public static function apply(string $id): string
    {
        $fix = self::fixes()[$id] ?? null;
        if ($fix === null) return 'not_found';
        $abs = JPATH_ROOT . '/' . $fix['file'];
        $before = is_file($abs) ? @file_get_contents($abs) : false;
        $jv = defined('JVERSION') ? (string) JVERSION : '';
        if ($before === false || self::status($fix, $jv, hash('sha256', $before)) !== 'apply') return 'not_original';
        $backup = ['file' => $fix['file'], 'at' => time(), 'sha256' => hash('sha256', $before), 'content' => base64_encode($before)];
        if (!\MuruguardHelper::writeDataFile(self::backupPath($fix['id']), $backup)) return 'no_snapshot';
        $ok = @file_put_contents($abs, $fix['patched'], LOCK_EX) !== false && @hash_file('sha256', $abs) === $fix['patchedSha256'];
        if (!$ok) {
            @file_put_contents($abs, $before, LOCK_EX);
            return 'write_failed';
        }
        if (function_exists('opcache_invalidate')) @opcache_invalidate($abs, true);
        \MuruguardHelper::recordAttackLogEntry(['type' => 'timemachine', 'ip' => '', 'time' => time(), 'blocked' => false, 'rule' => 'core_fix_applied', 'severity' => 'low',
            'why' => 'Core fix applied to ' . $fix['file'] . ($fix['cve'] !== '' ? ' (' . $fix['cve'] . ')' : '') . '. The original file is kept in MuRu Guard\'s data folder.', 'matched' => $fix['id']]);
        return 'ok';
    }
}
