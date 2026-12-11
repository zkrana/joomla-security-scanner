<?php
/**
 * Opt-in anonymous detection sharing (Free, off by default).
 *
 * When the owner switches it on, the Dashboard lists what the last scan found that may be shared: each file's
 * SHA-256, size, file type and the rule that matched. The owner picks which rows to send and, only by ticking it per
 * row, the file itself. Nothing is sent without that choice, and nothing identifies the site: no domain, no path, no
 * license key. What is never offered: configuration.php, any file that holds a password or key, caches, logs, uploads
 * that are not code, and files over 512 KB (a file is never sent above that size).
 */

defined('_JEXEC') or die;

class MuruguardDetectShare
{
    public const MAX_FILE_BYTES = 524288;
    public const MAX_ITEMS = 50;

    /** File types that may be offered: code an attacker plants, never media or documents. */
    private const CODE_EXTS = ['php', 'phtml', 'phar', 'pht', 'phps', 'inc', 'js', 'html', 'htm', 'htaccess', 'shtml', 'cgi', 'pl', 'py', 'sh'];

    // ------------------------------------------------------------------
    // Pure parts (tests/n18_n19_test.php)
    // ------------------------------------------------------------------

    /** Why a file may not be offered, or null when it may. $sample is its first 64 KB. Pure. */
    public static function excluded(string $relPath, string $sample): ?string
    {
        $rel = strtolower(ltrim(str_replace('\\', '/', $relPath), '/'));
        $base = basename($rel);
        if ($base === 'configuration.php' || preg_match('/(^|\/)(configuration|config|settings|wp-config|\.env)(\.[a-z0-9]+)*$/', $rel) && !preg_match('/\.(js|html?)$/', $rel)) return 'config';
        if (preg_match('#(^|/)(administrator/)?(cache|tmp|logs?)/#', $rel) || preg_match('/\.(log|logs)$/', $base)) return 'cache_or_log';
        $ext = $base === '.htaccess' ? 'htaccess' : strtolower(pathinfo($base, PATHINFO_EXTENSION));
        if (!in_array($ext, self::CODE_EXTS, true) && !preg_match('/^php\d+$/', $ext)) return 'not_code';
        if (preg_match('/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\$(?:db_?)?pass(?:word)?\s*=\s*[\'"][^\'"]{4,}|[\'"](?:password|passwd|secret|api_?key|db_password)[\'"]\s*=>\s*[\'"][^\'"]{4,}|define\s*\(\s*[\'"](?:DB_PASSWORD|AUTH_KEY|SECRET_KEY)[\'"]/i', $sample)) return 'holds_secret';
        return null;
    }

    /**
     * The rows that may be offered from a scan's findings: one per file, with its hash, size, type and the first
     * matched rule (the rule name only, without the quoted code). $read($abs) gives [sha256|null, size, sample].
     *
     * @return array<int,array{rel:string, sha256:string, size:int, ext:string, signature:string}>
     */
    public static function candidates(array $findings, callable $read, array $alreadyShared = []): array
    {
        $out = [];
        foreach ($findings as $f) {
            if (!is_array($f) || ($f['type'] ?? 'file') === 'dir') continue;
            $rel = (string) ($f['rel'] ?? '');
            $abs = (string) ($f['abs'] ?? '');
            if ($rel === '' || $abs === '') continue;
            [$sha, $size, $sample] = $read($abs);
            if ($sha === null || isset($alreadyShared[$sha])) continue;
            if (self::excluded($rel, (string) $sample) !== null) continue;
            $base = strtolower(basename($rel));
            $out[] = ['rel' => $rel, 'sha256' => $sha, 'size' => (int) $size, 'ext' => $base === '.htaccess' ? 'htaccess' : strtolower(pathinfo($base, PATHINFO_EXTENSION)),
                'signature' => self::signatureOf((array) ($f['reasons'] ?? [(string) ($f['reason'] ?? '')]))];
            if (count($out) >= self::MAX_ITEMS) break;
        }
        return $out;
    }

    /** The rule name from a finding's reasons ("Content signature: x (...)" gives x), or the reason's first words. Pure. */
    public static function signatureOf(array $reasons): string
    {
        foreach ($reasons as $r) {
            if (preg_match('/Content signature:\s*([a-z0-9_]+)/i', (string) $r, $m)) return $m[1];
        }
        $first = preg_replace('/\s*(Matched code:|Offending code:|Preview:).*$/s', '', (string) ($reasons[0] ?? ''));
        return mb_substr(trim($first), 0, 120);
    }

    // ------------------------------------------------------------------
    // Joomla side
    // ------------------------------------------------------------------

    private static function statePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/detection-shared.php';
    }

    public static function alreadyShared(): array
    {
        $p = self::statePath();
        if (!is_file($p)) return [];
        $d = json_decode(\MuruguardHelper::stripDataFileStub((string) @file_get_contents($p)), true);
        return is_array($d) ? $d : [];
    }

    /** The rows the owner can choose from, for the last scan's findings. */
    public static function forFindings(array $findings): array
    {
        return self::candidates($findings, static function (string $abs): array {
            if (!is_file($abs)) return [null, 0, ''];
            $size = (int) @filesize($abs);
            $hash = @hash_file('sha256', $abs);
            return [$hash === false ? null : $hash, $size, (string) @file_get_contents($abs, false, null, 0, 65536)];
        }, self::alreadyShared());
    }

    /**
     * Sends the rows the owner picked (by SHA-256) and, for those ticked, the file. Every row is checked again here
     * against the same rules. Returns how many rows were sent, or -1 when the store could not be reached.
     *
     * @param string[] $pickedHashes
     * @param string[] $withFile hashes whose file may be sent
     */
    public static function send(array $findings, array $pickedHashes, array $withFile): int
    {
        $picked = array_flip(array_map('strtolower', $pickedHashes));
        $files = array_flip(array_map('strtolower', $withFile));
        $items = [];
        $byHash = [];
        foreach ($findings as $f) {
            if (is_array($f) && isset($f['abs'])) $byHash[(string) @hash_file('sha256', (string) $f['abs'])] = $f;
        }
        foreach (self::forFindings($findings) as $row) {
            if (!isset($picked[$row['sha256']])) continue;
            $item = ['sha256' => $row['sha256'], 'size' => $row['size'], 'ext' => $row['ext'], 'signature' => $row['signature']];
            $abs = (string) ($byHash[$row['sha256']]['abs'] ?? '');
            if (isset($files[$row['sha256']]) && $abs !== '' && $row['size'] > 0 && $row['size'] <= self::MAX_FILE_BYTES) {
                $content = @file_get_contents($abs);
                if (is_string($content) && hash('sha256', $content) === $row['sha256'] && self::excluded($row['rel'], substr($content, 0, 65536)) === null) {
                    $item['file'] = base64_encode($content);
                }
            }
            $items[] = $item;
        }
        if ($items === []) return 0;
        $version = '';
        try {
            $cache = json_decode((string) \Joomla\CMS\Component\ComponentHelper::getComponent('com_muruguard')->get('manifest_cache'), true);
            $version = (string) ($cache['version'] ?? '');
        } catch (\Throwable $e) { }
        $res = \MuruguardHelper::callDashboardApi('/detection-share', ['product' => 'muru-guard', 'version' => $version, 'items' => $items], 4096, 30);
        // Only the store's own "ok" counts: a refusal (rate limit, server error) keeps the rows for a later try.
        if (empty($res['ok']) || empty($res['data']['ok'])) return -1;
        $shared = self::alreadyShared();
        foreach ($items as $i) $shared[$i['sha256']] = time();
        if (count($shared) > 5000) $shared = array_slice($shared, -5000, null, true);
        \MuruguardHelper::writeDataFile(self::statePath(), $shared);
        return count($items);
    }
}
