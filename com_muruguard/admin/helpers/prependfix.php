<?php
/**
 * @package     com_muruguard
 * @license     GNU General Public License version 2 or later; see LICENSE.txt
 *
 * Server settings that load foreign code: auto_prepend_file / auto_append_file in .user.ini, php.ini or .htaccess make
 * PHP run another file before or after every page. MuruguardHelper::checkPhpAutoPrependDirective() reports them; this
 * adds the two fixes: remove just that line (a copy of the file is kept first, every other byte is kept) and approve
 * a line a host set on purpose (its fingerprint is stored; it is reported again only if the line changes).
 *
 * Pure logic plus the small approved-list data file.
 */

defined('_JEXEC') or die;

class MuruguardPrependFix
{
    /** Same pattern as the check: an optional php_value / php_admin_value, the directive, then its value. */
    private const LINE_RE = '/^[ \t]*(?:php_(?:admin_)?value[ \t]+)?(auto_(?:prepend|append)_file)[ \t]*(?:=[ \t]*)?["\']?([^"\'\r\n;]*)[^\r\n]*\r?$/im';

    /** Files the fix may edit (by base name). */
    public const FILES = ['.htaccess', '.user.ini', 'php.ini'];

    /**
     * The directive lines that load a file (value not empty and not "none").
     *
     * @return array<int,array{text:string,directive:string,target:string,hash:string}>
     */
    public static function findLines(string $content): array
    {
        if (!preg_match_all(self::LINE_RE, $content, $all, PREG_SET_ORDER)) return [];
        $out = [];
        foreach ($all as $m) {
            $target = trim($m[2]);
            if ($target === '' || strtolower($target) === 'none') continue;
            $out[] = ['text' => rtrim($m[0], "\r"), 'directive' => strtolower($m[1]), 'target' => $target, 'hash' => self::lineHash($m[0])];
        }
        return $out;
    }

    /** Fingerprint of a line, ignoring only whitespace differences (a changed target path changes it). */
    public static function lineHash(string $line): string
    {
        return hash('sha256', preg_replace('/\s+/', ' ', trim($line)));
    }

    /**
     * Removes the directive lines whose fingerprint is in $hashes ([] = every loading line) and nothing else. Line
     * endings (LF or CRLF) and all other lines stay byte-identical.
     *
     * @return array{content:string,removed:string[]}
     */
    public static function removeLines(string $content, array $hashes = []): array
    {
        $wanted = array_flip(array_filter($hashes, 'is_string'));
        $parts = preg_split('/(\r\n|\n|\r)/', $content, -1, PREG_SPLIT_DELIM_CAPTURE);
        $out = '';
        $removed = [];
        for ($i = 0, $n = count($parts); $i < $n; $i += 2) {
            $line = $parts[$i];
            $eol = $parts[$i + 1] ?? '';
            $hit = self::findLines($line);
            if ($hit !== [] && ($hashes === [] || isset($wanted[$hit[0]['hash']]))) {
                $removed[] = $hit[0]['text'];
                continue; // drop the line and its line ending
            }
            $out .= $line . $eol;
        }
        return ['content' => $out, 'removed' => $removed];
    }

    // ---------------------------------------------------------------- approved lines

    private static ?array $approvedCache = null;

    private static function statePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/prepend-approved.php';
    }

    /** @return array<string,array{text:string,at:int,by:string}> fingerprint => what was approved */
    public static function approved(): array
    {
        if (self::$approvedCache !== null) return self::$approvedCache;
        try {
            $path = self::statePath();
            $d = is_file($path) ? json_decode(\MuruguardHelper::stripDataFileStub((string) @file_get_contents($path)), true) : null;
            return self::$approvedCache = is_array($d) ? $d : [];
        } catch (\Throwable $e) {
            return self::$approvedCache = [];
        }
    }

    public static function isApproved(string $hash): bool
    {
        return isset(self::approved()[$hash]);
    }

    /** Stores the line as approved (kept to the newest 50). */
    public static function approve(string $text, string $by): bool
    {
        $list = self::approved();
        $list[self::lineHash($text)] = ['text' => mb_substr($text, 0, 300), 'at' => time(), 'by' => mb_substr($by, 0, 100)];
        if (count($list) > 50) $list = array_slice($list, -50, null, true);
        self::$approvedCache = $list;
        try {
            return (bool) \MuruguardHelper::writeDataFile(self::statePath(), $list);
        } catch (\Throwable $e) {
            return false;
        }
    }

    public static function unapprove(string $hash): void
    {
        $list = self::approved();
        unset($list[$hash]);
        self::$approvedCache = $list;
        try {
            \MuruguardHelper::writeDataFile(self::statePath(), $list);
        } catch (\Throwable $e) {
        }
    }

    /** For tests: forget the cached list. */
    public static function resetCache(): void
    {
        self::$approvedCache = null;
    }
}
