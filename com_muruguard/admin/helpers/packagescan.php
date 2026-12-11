<?php
/**
 * Install guard: every extension package is scanned before Joomla copies a single file of it.
 *
 * The Shield calls check() from onExtensionBeforeInstall / onExtensionBeforeUpdate. At that moment the package is
 * unpacked in Joomla's tmp folder and none of its code has run (the package's own install script is loaded later, by
 * the installer adapter). A package with high-confidence malware is held: its unpacked folder is moved into a holding
 * folder, so the installer finds no files to copy and rolls back on its own, and the site keeps the version it had.
 *
 * Only high-confidence content signatures and exact known-malware hashes hold a package; "needs manual review"
 * matches never do. (MuRu Guard Pro also holds a package that the store's block list names by fingerprint.)
 * The scan has a time cap: when it runs out of time the install goes on (never blocked by a slow scan). MuRu Guard's
 * own packages are never scanned here (they contain the detection patterns as text).
 *
 * A held package can be let through once, by a Super User, by its fingerprint ("Install anyway"). Everything fails open: any error means the install goes on as Joomla would do it without MuRu Guard.
 */

defined('_JEXEC') or die;

class MuruguardPackageScan
{
    /** Seconds the content scan may take before the install is let through unscanned (the rest is not read). */
    public const TIME_CAP = 8.0;

    /** Files read for content; a package with more is scanned up to this many and the rest is let through. */
    public const FILE_CAP = 6000;

    /** Larger files are hashed against known malware but not read for content. */
    public const MAX_CONTENT_BYTES = 2097152;

    /** Held packages kept in the list (oldest dropped first; their folders are removed with them). */
    private const HOLD_KEEP = 30;

    /** How long an "Install anyway" stays valid. */
    private const ALLOW_TTL = 86400;

    /** MuRu Guard's own extensions: type|folder|element. */
    private const OWN = ['package||pkg_muruguard', 'component||com_muruguard', 'plugin|system|muruguardshield',
        'plugin|quickicon|muruguardquickicon', 'module||mod_muruguardstatus', 'plugin|task|muruguard'];

    // ------------------------------------------------------------------
    // Pure parts (no Joomla, tested in tests/n16_install_guard_test.php)
    // ------------------------------------------------------------------

    /**
     * type|folder|element of a manifest, or null when it names none. Enough to recognise MuRu Guard's own packages
     * and to show which extension was held.
     */
    public static function manifestKey(\SimpleXMLElement $m): ?string
    {
        $type = strtolower((string) $m->attributes()->type);
        $folder = '';
        $element = '';
        switch ($type) {
            case 'package':
                $element = strtolower(trim((string) $m->packagename));
                if ($element !== '' && strpos($element, 'pkg_') !== 0) $element = 'pkg_' . $element;
                break;
            case 'component':
                $element = strtolower(trim((string) $m->element !== '' ? (string) $m->element : (string) $m->name));
                $element = preg_replace('/[^a-z0-9_]/', '', $element);
                if ($element !== '' && strpos($element, 'com_') !== 0) $element = 'com_' . $element;
                break;
            case 'plugin':
                $folder = strtolower(trim((string) $m->attributes()->group));
                if (isset($m->files)) {
                    foreach ($m->files->children() as $f) {
                        if ((string) $f->attributes()->plugin !== '') { $element = strtolower((string) $f->attributes()->plugin); break; }
                    }
                }
                break;
            case 'module':
                $element = strtolower(trim((string) $m->element));
                if ($element === '' && isset($m->files)) {
                    foreach ($m->files->children() as $f) {
                        if ((string) $f->attributes()->module !== '') { $element = strtolower((string) $f->attributes()->module); break; }
                    }
                }
                break;
            default:
                $element = strtolower(trim((string) $m->element !== '' ? (string) $m->element : (string) $m->name));
        }
        if ($type === '' || $element === '') return null;
        return $type . '|' . $folder . '|' . $element;
    }

    public static function isOwnKey(?string $key): bool
    {
        return $key !== null && in_array($key, self::OWN, true);
    }

    /**
     * The package's fingerprint: SHA-256 over every file's path (relative, "/" separated, sorted) and its own
     * SHA-256. The same folder always gives the same value, wherever it was unpacked. Null when it cannot be read.
     */
    public static function fingerprint(string $dir): ?string
    {
        $files = self::listFiles($dir);
        if ($files === null) return null;
        $ctx = hash_init('sha256');
        foreach ($files as $rel) {
            $h = @hash_file('sha256', $dir . '/' . $rel);
            if ($h === false) return null;
            hash_update($ctx, $rel . "\0" . $h . "\n");
        }
        return hash_final($ctx);
    }

    /**
     * Every file under $dir, relative, sorted, "/" separated. Links are not followed. Null when $dir is not a folder.
     *
     * @return list<string>|null
     */
    public static function listFiles(string $dir): ?array
    {
        if (!is_dir($dir)) return null;
        $out = [];
        $base = strlen(rtrim($dir, '/\\')) + 1;
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::LEAVES_ONLY);
            foreach ($it as $f) {
                if ($f->isLink() || !$f->isFile()) continue;
                $out[] = str_replace('\\', '/', substr($f->getPathname(), $base));
            }
        } catch (\Throwable $e) {
            return null;
        }
        sort($out, SORT_STRING);
        return $out;
    }

    /** True for a reason that alone is enough to hold a package: a high-confidence signature or an exact known sample. */
    public static function isHoldingReason(string $reason): bool
    {
        return strpos($reason, '(high-confidence exploit pattern)') !== false || strpos($reason, 'Known malware match:') !== false
            || strpos($reason, '(polyglot shell disguised with an image extension)') !== false;
    }

    /**
     * Files the web server can run, or that a loader includes as code (pictures carrying a payload). Only in these
     * does a content signature hold a package; any "php" plus digits (.php56) counts. Text, XML, HTML and JSON do
     * not: security tools ship malware patterns in them as text.
     */
    private const RUNNABLE_EXTS = ['php', 'phtml', 'phar', 'pht', 'phps', 'inc', 'htaccess', 'shtml', 'shtm', 'cgi', 'pl',
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp'];

    /**
     * Security tools the scanner already trusts by path (SAFE_COMPONENT_PATHS, and JED Checker's rule file): they
     * ship malware patterns as text. For their packages only an exact known-malware hash or a picture carrying PHP
     * holds; a signature match does not.
     */
    private const SECURITY_TOOL_KEYS = ['component||com_rsfirewall', 'package||pkg_rsfirewall', 'component||com_htprotect', 'package||pkg_htprotect',
        'component||com_akeeba', 'component||com_akeebabackup', 'package||pkg_akeeba', 'package||pkg_akeebabackup',
        'component||com_admintools', 'package||pkg_admintools', 'component||com_jedchecker'];

    /** The extension a file is read as: server-run variants (.php56, .shtml, .inc ...) are read as PHP, not skipped. */
    public static function contentExt(string $ext): string
    {
        $ext = strtolower($ext);
        return preg_match('/^(php\d*|phtml|pht|phps|shtml?|inc|cgi|pl)$/', $ext) ? 'php' : $ext;
    }

    public static function isSecurityToolKey(?string $key): bool
    {
        return $key !== null && in_array($key, self::SECURITY_TOOL_KEYS, true);
    }

    /**
     * Whether one reason holds a package, given the file it was found in. An exact known sample or a picture carrying
     * PHP always does. A content signature does only in a file that can run (for a zip, the archive entry named in
     * the reason), and never for a trusted security tool.
     */
    public static function holds(string $reason, string $relPath, bool $signaturesHold = true): bool
    {
        if (!self::isHoldingReason($reason)) return false;
        if (strpos($reason, 'Known malware match:') !== false || strpos($reason, '(polyglot shell disguised with an image extension)') !== false) return true;
        if (!$signaturesHold) return false;
        $name = $relPath;
        if (preg_match('/^Inside archive entry "([^"]*)"/', $reason, $m)) $name = $m[1];
        $base = strtolower(basename($name));
        $ext = $base === '.htaccess' ? 'htaccess' : strtolower(pathinfo($base, PATHINFO_EXTENSION));
        return in_array($ext, self::RUNNABLE_EXTS, true) || preg_match('/^php\d+$/', $ext) === 1;
    }

    /**
     * Scans the unpacked package. $scanner(string $path, string $ext, array &$reasons): bool reads one file (the
     * real one is MuruguardHelper::scanFileContent); it is a parameter so the logic can be tested without Joomla.
     *
     * @return array{files:int, scanned:int, complete:bool, hits:array<string,list<string>>}
     */
    public static function scanFolder(string $dir, callable $scanner, float $timeCap = self::TIME_CAP, int $fileCap = self::FILE_CAP, bool $signaturesHold = true): array
    {
        $files = self::listFiles($dir) ?? [];
        $start = microtime(true);
        $hits = [];
        $scanned = 0;
        $complete = true;
        foreach ($files as $rel) {
            if ($scanned >= $fileCap || (microtime(true) - $start) > $timeCap) { $complete = false; break; }
            $scanned++;
            $ext = strtolower(pathinfo($rel, PATHINFO_EXTENSION));
            $reasons = [];
            try {
                $scanner($dir . '/' . $rel, $ext, $reasons);
            } catch (\Throwable $e) {
                continue;
            }
            $holding = array_values(array_filter(array_map('strval', $reasons), static function (string $r) use ($rel, $signaturesHold): bool {
                return self::holds($r, $rel, $signaturesHold);
            }));
            if ($holding !== []) $hits[$rel] = array_slice($holding, 0, 3);
        }
        return ['files' => count($files), 'scanned' => $scanned, 'complete' => $complete, 'hits' => $hits];
    }

    /**
     * What to do with a package: 'hold_blocklist', 'hold_scan', 'allow_once' (held by the scan but let through by an
     * "Install anyway") or 'pass'. The block list wins over "Install anyway".
     */
    public static function decide(bool $onBlockList, bool $hasHits, bool $allowedOnce): string
    {
        if ($onBlockList) return 'hold_blocklist';
        if (!$hasHits) return 'pass';
        return $allowedOnce ? 'allow_once' : 'hold_scan';
    }

    /** Valid fingerprints from the feed's blockedPackages list (64 hex characters, lower case). */
    public static function blockListHashes(array $entries): array
    {
        $out = [];
        foreach ($entries as $e) {
            $h = strtolower(trim((string) (is_array($e) ? ($e['sha256'] ?? '') : $e)));
            if (preg_match('/^[a-f0-9]{64}$/', $h)) $out[$h] = is_array($e) ? trim((string) ($e['name'] ?? '')) : '';
        }
        return $out;
    }

    // ------------------------------------------------------------------
    // Joomla side
    // ------------------------------------------------------------------

    private static function dataDir(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data';
    }

    private static function holdPath(): string
    {
        return self::dataDir() . '/install-guard-held.php';
    }

    private static function allowPath(): string
    {
        return self::dataDir() . '/install-guard-allow.php';
    }

    /** Folder the held packages are moved to: inside Joomla's tmp folder, never under the web root's code. */
    private static function holdingRoot(): string
    {
        $tmp = '';
        try { $tmp = (string) \Joomla\CMS\Factory::getApplication()->get('tmp_path', ''); } catch (\Throwable $e) { }
        if ($tmp === '' || !is_dir($tmp)) $tmp = JPATH_ROOT . '/tmp';
        return rtrim($tmp, '/\\') . '/muruguard-held';
    }

    private static function read(string $path): array
    {
        if (!is_file($path) || !class_exists('MuruguardHelper')) return [];
        $d = json_decode(\MuruguardHelper::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($d) ? $d : [];
    }

    /** @return list<array> held packages, newest first */
    public static function held(): array
    {
        $list = self::read(self::holdPath());
        return array_values(array_filter($list, 'is_array'));
    }

    public static function find(string $id): ?array
    {
        foreach (self::held() as $e) if ((string) ($e['id'] ?? '') === $id) return $e;
        return null;
    }

    /** Fingerprints on the store's block list. The block list is part of MuRu Guard Pro, so it is empty here. */
    public static function blockList(): array
    {
        return [];
    }

    private static function allowedOnce(string $hash): bool
    {
        $a = self::read(self::allowPath())[$hash] ?? null;
        return is_array($a) && (time() - (int) ($a['at'] ?? 0)) < self::ALLOW_TTL;
    }

    private static function useAllowance(string $hash): void
    {
        $all = self::read(self::allowPath());
        unset($all[$hash]);
        \MuruguardHelper::writeDataFile(self::allowPath(), $all);
    }

    /**
     * Checks one package just before Joomla installs it. Returns the decision ('pass', 'allow_once', 'hold_scan',
     * 'hold_blocklist', 'own', 'unscanned') and, when held, the new entry. Never throws.
     */
    public static function check(\SimpleXMLElement $manifest, string $sourceDir, string $method): array
    {
        try {
            $key = self::manifestKey($manifest);
            if (self::isOwnKey($key)) return ['decision' => 'own'];
            if (!is_dir($sourceDir)) return ['decision' => 'unscanned'];
            $hash = self::fingerprint($sourceDir);
            if ($hash === null) return ['decision' => 'unscanned'];

            $sig = \MuruguardHelper::getSignatures();
            $scan = self::scanFolder($sourceDir, static function (string $path, string $ext, array &$reasons) use ($sig): bool {
                return \MuruguardHelper::scanFileContent($path, self::contentExt($ext), $sig, self::MAX_CONTENT_BYTES, $reasons);
            }, self::TIME_CAP, self::FILE_CAP, !self::isSecurityToolKey($key));
            $blocked = self::blockList();
            $decision = self::decide(isset($blocked[$hash]), $scan['hits'] !== [], self::allowedOnce($hash));

            $info = [
                'hash' => $hash, 'key' => (string) $key, 'name' => trim((string) $manifest->name), 'version' => trim((string) $manifest->version),
                'method' => $method, 'files' => $scan['files'], 'scanned' => $scan['scanned'], 'complete' => $scan['complete'],
            ];
            if ($decision === 'pass') return ['decision' => $scan['complete'] ? 'pass' : 'unscanned'] + $info;
            if ($decision === 'allow_once') {
                self::useAllowance($hash);
                self::log('install_guard_allowed', 'An extension held by the install guard was installed with "Install anyway": ' . $info['name'] . ' ' . $info['version'], $hash);
                return ['decision' => 'allow_once'] + $info;
            }

            $entry = $info + [
                'id' => substr($hash, 0, 12) . dechex(time()), 'at' => time(), 'user' => self::currentUsername(),
                'reason' => $decision === 'hold_blocklist' ? 'blocklist' : 'scan',
                'blocklistName' => $decision === 'hold_blocklist' ? (string) $blocked[$hash] : '',
                'hits' => array_slice($scan['hits'], 0, 20, true), 'hitCount' => count($scan['hits']),
            ];
            $moved = self::moveAway($sourceDir, $entry['id']);
            if ($moved === null) {
                // Could not take the files away from the installer: it goes ahead, the owner is told.
                $entry['stopped'] = false;
                self::remember($entry);
                self::log('install_guard_not_stopped', 'The install guard found malware in ' . $entry['name'] . ' but could not stop the install.', $hash);
                return ['decision' => 'not_stopped', 'entry' => $entry];
            }
            $entry['stopped'] = true;
            $entry['heldDir'] = $moved;
            self::remember($entry);
            self::log('install_guard_held', 'Install stopped: ' . $entry['name'] . ' ' . $entry['version'] . ($entry['reason'] === 'blocklist' ? ' is on the block list' : ' contains malware'), $hash);
            return ['decision' => $decision, 'entry' => $entry];
        } catch (\Throwable $e) {
            return ['decision' => 'unscanned'];
        }
    }

    /** Sets an unpacked package aside without listing it as held (an automatic update stopped for lack of a restore point). */
    public static function setAside(string $sourceDir, string $id): ?string
    {
        return is_dir($sourceDir) ? self::moveAway($sourceDir, $id) : null;
    }

    /** Moves the unpacked package into the holding folder; null when that is not possible. */
    private static function moveAway(string $sourceDir, string $id): ?string
    {
        $root = self::holdingRoot();
        if (!is_dir($root) && !@mkdir($root, 0755, true)) return null;
        if (!is_file($root . '/.htaccess')) @file_put_contents($root . '/.htaccess', "Require all denied\nDeny from all\n");
        if (!is_file($root . '/index.html')) @file_put_contents($root . '/index.html', '<!DOCTYPE html><title></title>');
        $dest = $root . '/' . preg_replace('/[^a-z0-9]/', '', $id);
        if (file_exists($dest) || !@rename($sourceDir, $dest)) return null;
        clearstatcache();
        return is_dir($sourceDir) ? null : $dest;
    }

    private static function remember(array $entry): void
    {
        $list = self::held();
        array_unshift($list, $entry);
        foreach (array_slice($list, self::HOLD_KEEP) as $old) self::removeHeldDir((string) ($old['heldDir'] ?? ''));
        \MuruguardHelper::writeDataFile(self::holdPath(), array_slice($list, 0, self::HOLD_KEEP));
    }

    private static function removeHeldDir(string $dir): void
    {
        $root = self::holdingRoot();
        if ($dir === '' || strpos($dir, $root . '/') !== 0 || !is_dir($dir)) return;
        try {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) $f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
            @rmdir($dir);
        } catch (\Throwable $e) { }
    }

    /**
     * "Install anyway" for one held package: its fingerprint is let through once, within a day, by a Super User.
     * Refused for a package on the block list. The admin then installs it again the normal way.
     */
    public static function allow(string $id, string $user): string
    {
        $e = self::find($id);
        if ($e === null) return 'not_found';
        if (($e['reason'] ?? '') === 'blocklist' || isset(self::blockList()[(string) $e['hash']])) return 'blocklist';
        $all = self::read(self::allowPath());
        $all[(string) $e['hash']] = ['at' => time(), 'by' => $user, 'name' => (string) ($e['name'] ?? '')];
        \MuruguardHelper::writeDataFile(self::allowPath(), $all);
        self::log('install_guard_allow', 'Install anyway allowed by ' . $user . ' for ' . ($e['name'] ?? '') . ' ' . ($e['version'] ?? ''), (string) $e['hash']);
        return 'ok';
    }

    /** Removes a held entry and its files (the package is gone for good; it can be downloaded again). */
    public static function dismiss(string $id): bool
    {
        $list = self::held();
        $keep = [];
        $found = false;
        foreach ($list as $e) {
            if ((string) ($e['id'] ?? '') === $id) { $found = true; self::removeHeldDir((string) ($e['heldDir'] ?? '')); continue; }
            $keep[] = $e;
        }
        if ($found) \MuruguardHelper::writeDataFile(self::holdPath(), $keep);
        return $found;
    }

    private static function log(string $rule, string $why, string $hash): void
    {
        try {
            \MuruguardHelper::recordAttackLogEntry([
                'type' => 'install_guard', 'time' => time(), 'ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''), 'blocked' => strpos($rule, 'held') !== false,
                'rule' => $rule, 'severity' => strpos($rule, 'held') !== false || strpos($rule, 'not_stopped') !== false ? 'high' : 'low',
                'why' => $why, 'matched' => $hash,
            ]);
        } catch (\Throwable $e) { }
    }

    /** Plain-text summary of a held package for the e-mail and the screen. */
    public static function describe(array $entry): string
    {
        $lines = [($entry['name'] ?? '?') . ' ' . ($entry['version'] ?? '') . ' (' . ($entry['method'] ?? '') . ')', 'Fingerprint: ' . ($entry['hash'] ?? '')];
        if (($entry['reason'] ?? '') === 'blocklist') {
            $lines[] = 'This package is on the MuRu Guard block list' . (($entry['blocklistName'] ?? '') !== '' ? ' (' . $entry['blocklistName'] . ')' : '') . '.';
        }
        foreach ((array) ($entry['hits'] ?? []) as $file => $reasons) {
            $lines[] = '- ' . $file . ': ' . mb_substr((string) ($reasons[0] ?? ''), 0, 220);
        }
        if ((int) ($entry['hitCount'] ?? 0) > count((array) ($entry['hits'] ?? []))) $lines[] = '- and ' . ((int) $entry['hitCount'] - count((array) $entry['hits'])) . ' more files';
        return implode("\n", $lines);
    }

    /** Username of the logged-in admin, or '' (CLI, a guest, an error). */
    public static function currentUsername(): string
    {
        try {
            $user = \MuruguardCompat::getUser();
            return ($user && empty($user->guest)) ? (string) $user->username : '';
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** A mailer on every supported Joomla version: the mailer factory on Joomla 4+, Factory::getMailer() on Joomla 3. */
    public static function mailer()
    {
        try {
            if (\MuruguardCompat::isJoomla4() && interface_exists('Joomla\\CMS\\Mail\\MailerFactoryInterface')) {
                return \Joomla\CMS\Factory::getContainer()->get(\Joomla\CMS\Mail\MailerFactoryInterface::class)->createMailer();
            }
        } catch (\Throwable $e) {
            // Fall back to the older mailer below.
        }
        try {
            return \Joomla\CMS\Factory::getMailer();
        } catch (\Throwable $e) {
            return null;
        }
    }

    /** E-mails the alert address: one mail per held package. Sent after the response when possible. */
    public static function mail(array $entry): void
    {
        try {
            $params = \Joomla\CMS\Component\ComponentHelper::getParams('com_muruguard');
            $to = trim((string) $params->get('alert_email', ''));
            if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) return;
            $app = \Joomla\CMS\Factory::getApplication();
            $site = (string) $app->get('sitename', 'your Joomla site');
            $stopped = !empty($entry['stopped']);
            $subject = '[MuRu Guard] ' . ($stopped ? 'Install stopped' : 'Malware installed') . ': ' . ($entry['name'] ?? '') . ' on ' . $site;
            $body = ($stopped
                    ? "MuRu Guard stopped an extension install or update before any of its files were copied. The site keeps the version it had.\n\n"
                    : "MuRu Guard found malware in an extension that was being installed, but could not stop the install. Check the site now.\n\n")
                . self::describe($entry) . "\n\nReview it in MuRu Guard: " . \Joomla\CMS\Uri\Uri::root() . "administrator/index.php?option=com_muruguard#install-guard\n";
            $mailer = self::mailer();
            if ($mailer === null) return;
            $mailer->setSender([$app->get('mailfrom'), $app->get('fromname')]);
            $mailer->addRecipient($to);
            $mailer->setSubject($subject);
            $mailer->isHtml(false);
            $mailer->setBody($body);
            $mailer->Send();
        } catch (\Throwable $e) { }
    }
}
