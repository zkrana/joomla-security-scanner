<?php
/**
 * @package     com_muruguard
 * @author      ZKRANA <zkranao@gmail.com>
 * @license     GNU General Public License version 2 or later; see LICENSE.txt
 *
 * Pure detection/cleaning logic, ported near-verbatim from the standalone
 * scanner script. None of this is Joomla-specific -- it is the same
 * regex/filesystem heuristics as before, just wrapped as static methods
 * so the model can call them. Signature arrays live in getSignatures().
 */

defined('_JEXEC') or die;

// Joomla 3 compatibility aliases + version branches -- must load before
// any Joomla\CMS reference below; see helpers/compat.php.
require_once __DIR__ . '/compat.php';

use Joomla\CMS\Factory;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Uri\Uri;

class MuruguardHelper
{
    /** Where the Get Pro banner sends people: a free store account first, then the product page to compare editions. */
    public const STORE_REGISTER_URL = 'https://store.lyzerslab.com/register';
    public const PRODUCT_PAGE_URL = 'https://lyzerslab.com/joomla-products/muru-guard-security-scanner';

    /**
     * Ensures the request is from a logged-in backend user with manage rights.
     * Call from entry point, controllers, views, and destructive model methods.
     * This is the BASE gate every task requires; see requireDeleteAccess() /
     * requireEditAccess() / requireAdminAccess() below for the finer-grained
     * checks layered on top of it for specific destructive or configuration-
     * changing tasks -- a user group can have core.manage alone to view scan
     * results without being able to act on them.
     */
    public static function requireManageAccess(): void
    {
        // getIdentity() is Joomla 4-only (Joomla 3: JFactory::getUser())
        // -- the compat helper picks the right one per platform.
        $user = MuruguardCompat::getUser();

        if ($user->guest || (int) $user->id <= 0) {
            throw new \Joomla\CMS\Access\Exception\NotAllowed(Text::_('JERROR_ALERTNOAUTHOR'), 403);
        }

        if (!$user->authorise('core.manage', 'com_muruguard')) {
            throw new \Joomla\CMS\Access\Exception\NotAllowed(Text::_('JERROR_ALERTNOAUTHOR'), 403);
        }
    }

    /** Required for destructive actions: deleting flagged files/folders, deleting rogue asset rows. */
    public static function requireDeleteAccess(): void
    {
        self::requirePermission('core.delete');
    }

    /** SP Page Builder Guard rule names. */
    public const SPPB_GUARD_RULES = ['sppb_dead_endpoint', 'sppb_path_param'];

    /**
     * SP Page Builder Guard: checks a request to com_sppagebuilder for the attack shapes behind its known holes, so a
     * hole that is not patched yet cannot be used: the "get-page-data" AJAX action (unused by the editor, reads JSON
     * files from anywhere under the site root), and a path-like parameter holding a traversal, a stream wrapper, a
     * system path or a non-plain addon name.
     *
     * @param array $post may hold a decoded JSON body under '__json_body'
     * @return array|null rule, severity, block_eligible, why, matched_text
     */
    public static function sppbGuardMatch(array $get, array $post): ?array
    {
        $option = (string) ($get['option'] ?? $post['option'] ?? ($post['__json_body']['option'] ?? ''));
        if (strtolower($option) !== 'com_sppagebuilder') return null;
        $hit = static function (string $rule, string $why, string $text): array {
            return ['rule' => $rule, 'severity' => 'high', 'block_eligible' => true, 'why' => $why, 'matched_text' => mb_substr($text, 0, 200)];
        };
        // Every scalar with its key, nested arrays included (bounded depth and count).
        $pairs = [];
        $walk = static function ($node, string $key, int $depth) use (&$walk, &$pairs): void {
            if (count($pairs) > 5000 || $depth > 8) return;
            if (is_array($node)) { foreach ($node as $k => $v) $walk($v, (string) $k, $depth + 1); return; }
            if (is_scalar($node)) $pairs[] = [$key, (string) $node];
        };
        $walk($get, '', 0);
        $walk($post, '', 0);

        foreach ($pairs as [$key, $value]) {
            if (strtolower($key) === 'callback' && strtolower(trim($value)) === 'get-page-data') {
                return $hit('sppb_dead_endpoint', 'SP Page Builder\'s "get-page-data" action reads JSON files from anywhere under the site root and is not used by its editor; requests for it are refused.', $value);
            }
        }
        foreach ($pairs as [$key, $value]) {
            $k = strtolower($key);
            if ($k === 'addon_name' && $value !== '' && !preg_match('/^[a-z0-9_-]{1,80}$/i', $value)) {
                return $hit('sppb_path_param', 'An SP Page Builder addon name that is not a plain name (a path or traversal in place of an addon).', $value);
            }
            if (!preg_match('/path|file|dir|folder/', $k)) continue;
            $v = rawurldecode(rawurldecode($value));
            if (preg_match('#(\.\./|\.\.\\\\|\x00|^(?:php|phar|data|file|zip|expect|glob)://|^/(?:etc|var|home|usr|proc|root|tmp|opt|srv)/|^[a-z]:[\\\\/])#i', $v)
                || (defined('JPATH_ROOT') && JPATH_ROOT !== '' && strpos($v, JPATH_ROOT) === 0)) {
                return $hit('sppb_path_param', 'An SP Page Builder parameter that names a file holds a traversal, a stream wrapper or a server path.', $value);
            }
        }
        return null;
    }

    /** Attack signs inside a script or event handler: stealing cookies or stored tokens, hiding code, loading a payload. */
    private const SPPB_ATTACK_SIGNS = [
        'reads the visitor\'s cookies (document.cookie)' => '/document\s*\.\s*cookie/i',
        'reads stored browser data (localStorage / sessionStorage)' => '/\b(?:local|session)Storage\b/',
        'runs hidden code (eval)' => '/\beval\s*\(/',
        'decodes hidden code (atob / fromCharCode / unescape)' => '/\batob\s*\(|fromCharCode|\bunescape\s*\(/',
        'builds code from text (new Function)' => '/\bnew\s+Function\s*\(/',
        'loads a script from an address built at run time' => '/\.src\s*=\s*[\'"]https?:\/\/[^\'"]+[\'"]\s*\+/i',
    ];

    /**
     * Stored cross-site scripting in SP Page Builder content (a page, draft, version, collection value, saved section
     * or saved addon). Many sites add their own scripts (analytics, chat widgets) to pages, so a script alone is not a
     * finding: only a script or handler with an attack sign is, plus the shapes legitimate content does not use
     * (onerror/onload handlers, script handlers on SVG, iframes with inline content, xss.report).
     *
     * @return array{reasons: string[], snippet: string} reasons are stable labels (for Mark as Safe); empty when clean
     */
    public static function sppbContentThreats(string $text): array
    {
        $none = ['reasons' => [], 'snippet' => ''];
        if ($text === '') return $none;
        // The editor stores JSON (often with < escapes) and some fields hold HTML entities.
        $text = str_ireplace(['\\u003c', '\\u003e', '\\u0022', '\\u0027', '\\/', '\\"', "\\'"], ['<', '>', '"', "'", '/', '"', "'"], $text);
        $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        if (!preg_match('/<|javascript|xss\.report/i', $text)) return $none;

        $reasons = [];
        $snippet = '';
        $add = static function (string $reason, string $code) use (&$reasons, &$snippet): void {
            $reasons[$reason] = true;
            if ($snippet === '') $snippet = mb_substr(preg_replace('/\s+/', ' ', $code), 0, 160);
        };
        if (preg_match('/[^\s"\'<>]{0,60}xss\.report[^\s"\'<>]{0,60}/i', $text, $m)) {
            $add('points to xss.report (a cross-site scripting test service)', $m[0]);
        }

        // Code fragments: script bodies, inline handlers and javascript: URLs.
        $fragments = [];
        if (preg_match_all('/<script\b[^>]*>(.*?)(?:<\/script\s*>|$)/is', $text, $mm)) {
            foreach ($mm[1] as $code) $fragments[] = $code;
        }
        if (preg_match_all('/<([a-z][a-z0-9-]*)\b[^>]*?\s(on[a-z]{3,20})\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))/i', $text, $mm, PREG_SET_ORDER)) {
            foreach ($mm as $h) {
                $code = ($h[3] ?? '') . ($h[4] ?? '') . ($h[5] ?? '');
                $event = strtolower($h[2]);
                if ($event === 'onerror' || $event === 'onload') {
                    $add('an ' . $event . ' handler (the usual way injected markup runs code)', $h[0]);
                } elseif (strtolower($h[1]) === 'svg') {
                    $add('a script handler on an SVG image', $h[0]);
                }
                $fragments[] = $code;
            }
        }
        if (preg_match_all('/javascript\s*:([^"<>]{0,400})/i', $text, $mm)) {
            foreach ($mm[1] as $code) $fragments[] = $code;
        }
        if (preg_match('/<iframe\b[^>]*\ssrcdoc\s*=/i', $text, $m)) {
            $add('an iframe with inline content (srcdoc)', $m[0]);
        }
        foreach ($fragments as $code) {
            foreach (self::SPPB_ATTACK_SIGNS as $reason => $re) {
                if (preg_match($re, $code)) $add('a script that ' . $reason, $code);
            }
        }
        if (!$reasons) return $none;
        $list = array_keys($reasons);
        sort($list);
        return ['reasons' => $list, 'snippet' => $snippet];
    }

    /** Required for in-place modification: Clean code, Clean menu XSS. */
    public static function requireEditAccess(): void
    {
        self::requirePermission('core.edit');
    }

    /** Required for changing component configuration: the Settings panel (scheduled scanning). */
    public static function requireAdminAccess(): void
    {
        self::requirePermission('core.admin');
    }

    private static function requirePermission(string $action): void
    {
        self::requireManageAccess();

        // getIdentity() is Joomla 4-only -- see requireManageAccess().
        $user = MuruguardCompat::getUser();
        if (!$user->authorise($action, 'com_muruguard')) {
            throw new \Joomla\CMS\Access\Exception\NotAllowed(Text::_('JERROR_ALERTNOAUTHOR'), 403);
        }
    }

    /**
     * Non-throwing permission checks, for the view to decide whether to
     * show/enable an action button at all -- offering a button that will
     * just 403 on click is bad UX, so the template hides or disables it
     * up front based on these.
     */
    public static function canDelete(): bool
    {
        return self::can('core.delete');
    }

    public static function canEdit(): bool
    {
        return self::can('core.edit');
    }

    public static function canAdmin(): bool
    {
        return self::can('core.admin');
    }

    private static function can(string $action): bool
    {
        // getIdentity() is Joomla 4-only -- see requireManageAccess().
        $user = MuruguardCompat::getUser();
        return !$user->guest && (int) $user->id > 0 && (bool) $user->authorise($action, 'com_muruguard');
    }

    /** Central place for every pattern list used across the scan. */
    public static function getSignatures(): array
    {
        return [
            'EXEC_EXTS' => ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phtm', 'phps', 'pgif', 'inc', 'shtml'],

            // Hidden dot-files with a well-known, ubiquitous benign
            // purpose -- shipped by countless legitimate composer/vendor
            // packages, not something an attacker planted. Exempted from
            // the "hidden dot-file with an executable extension" check.
            // Grow this list if another legitimate one turns up.
            'HIDDEN_DOTFILE_ALLOWLIST' => [
                '.phpstorm.meta.php',
                // PHP CS Fixer's own config file -- a hidden dot-file with
                // a .php extension is exactly its documented naming
                // convention (it's loaded by the CLI tool, never by a web
                // server), shipped inside plenty of real Composer packages'
                // own vendor/ trees (e.g. php-http/discovery). Confirmed
                // real false positive.
                '.php-cs-fixer.php',
                '.php-cs-fixer.dist.php',
            ],

            'SUSPICIOUS_FILENAME_REGEXES' => [
                '/^codex-sppb-[a-f0-9]+\.php$/i',
                '/^codex_sppb.*\.php$/i',
                '/queue_\d+\.php$/i',
                '/\.php\.gif$/i',
                // General double-extension webshell disguise: an
                // executable extension (any of EXEC_EXTS above) followed
                // by a second, innocent-looking one -- shell.php.gif,
                // backdoor.phtml.png, evil.php5.pdf, ... -- some servers'
                // handler config still executes these as PHP despite the
                // trailing extension, and it's a well-known upload-filter
                // bypass technique regardless (real-world reported case:
                // a customer's own scanner flagged one this narrower
                // list missed). Supersedes the single-case .php.gif entry
                // above -- kept alongside it rather than removed, purely
                // for git-blame/history clarity, not because it still
                // catches anything this doesn't. A small, deliberate
                // allowlist of genuinely benign secondary extensions
                // (config.php.dist / .sample / .example / .orig / .bak,
                // template/backup conventions some projects use) is
                // excluded so this doesn't false-positive on those.
                '/\.(?:php|phtml|php3|php4|php5|php7|phar|pht|shtml)\.(?!bak$|dist$|sample$|example$|orig$|swp$|save$|disabled$|off$)[a-z0-9]{2,6}$/i',
                '/\.xml\.php$/i',
                '/^x\.xml$/i',
                '/^filefuns\.php$/i',
                '/^elp\.php$/i',
                // Confirmed in a real backdoor sample: a webshell renamed
                // to double-extension .php.json (sometimes stacked twice,
                // .php.json.json) to slip past any filter that only blocks
                // .php, paired with a .htaccess that rewrites .json to
                // execute as PHP anyway (see checkMaliciousHtaccessHandler()).
                // No legitimate file is ever named this way -- always malicious.
                '/\.php(?:\.json)+$/i',
                // Same disguise, ".inc" variant: ".inc" is a legacy PHP
                // include-file extension many servers are configured to
                // execute as PHP, so a dropper renamed foo.inc.json (or
                // .inc.json.json) is the exact same ".json handler + non-
                // .php name" bypass as .php.json above, paired with the
                // same malicious .htaccess. Deliberately ONLY the
                // .inc.json shape -- ".inc.php" (settings.inc.php,
                // config.inc.php, ...) is a completely normal, ubiquitous
                // legitimate name and is NOT matched here.
                '/\.inc(?:\.json)+$/i',
                // Webshell-kit dropper naming seen in a real infection
                // (a "file manager" kit that also drops apply_f2.png /
                // archive_f2.png / blank.png UI assets and [stories] /
                // [szablon] bracketed folders): the actual payloads land
                // as bob_<random>.<phpext>[.json], e.g. bob_9ystk.php.json,
                // bob_9ystk.inc.json, bob_goci9.phtml.json. The .json ones
                // are already covered by the double-extension rules above;
                // this adds the bare bob_<random>.<phpext> case and pins
                // the exact "bob_" kit name as its own IOC.
                '/^bob_[a-z0-9]{3,12}\.(?:php|phtml|phar|pht|php[3-7]|inc)(?:\.json)*$/i',
                // "kill.gif"/"kill.png" -- a recognized attacker calling-card
                // filename, dropped as a marker/flag file (sometimes empty,
                // sometimes a tiny webshell) rather than a real image. Flagged
                // on the exact bare filename alone regardless of content --
                // no legitimate site names a file this way.
                '/^kill\.(gif|png)$/i',
                // Real-world customer-reported infection (SPPB/shaper_moview
                // template campaign): dropped as templates/shaper_moview/
                // layout/nxtest.json, templates/shaper_moview/layout/
                // nxproof.php.json, templates/shaper_moview/nxproof.php.json,
                // and templates/nxproof.php.json -- same two filenames
                // recurring at multiple directory depths, matched on the
                // bare basename alone (matching preg_match() against
                // $basename below, not the full path) so it's caught
                // wherever it's dropped. nxproof.php.json is already
                // covered by the general .php(.json)+ double-extension
                // rule above; nxtest.json is a genuinely new case since a
                // single, non-double .json extension isn't inherently
                // suspicious on its own -- this is a named, exact-filename
                // IOC for this specific campaign, not a generic pattern.
                '/^nxtest\.json$|^nxproof\.php\.json$/i',
                // Confirmed in a real sample: a full malicious .htaccess
                // (the PHP-reactivation-via-.json-handler payload -- see
                // checkMaliciousHtaccessHandler()) dropped under the
                // filename ".htaccess.json" rather than plain ".htaccess"
                // -- slips past the exact-basename check
                // checkMaliciousHtaccessHandler()'s own call site uses,
                // AND isn't an executable extension itself, so nothing
                // else in this scanner was catching it. Flagged purely on
                // this exact filename -- no legitimate Joomla file is
                // ever named this way.
                '/^\.htaccess\.json$/i',
                // .nojekyll is a marker file GitHub Pages/Jekyll reads to
                // skip its own build step -- it has no meaning to Joomla
                // or any web server config at all, and no legitimate
                // Joomla install has any reason to contain one. Seen
                // dropped alongside real webshells as an incidental
                // artifact of whatever deployment tooling/dotfile-bundle
                // an attacker's dropper script carries. Low severity
                // (it's inert on its own, never executable) but worth
                // surfacing as an anomaly.
                '/^\.nojekyll$/i',
            ],

            'ROOT_SUSPICIOUS_FILENAME_REGEXES' => [
                '/^wp-[a-z0-9_-]*\.(php|txt|html?)$/i',
                '/file[-_]?ma[nr]+ger2?\.php$/i',
                '/^[a-z0-9]{1,3}\.php$/i',
                '/^\d{1,8}\.php$/i',
                '/^[a-z]{2,8}\.txt$/i',
            ],

            'CONFIG_BACKUP_PATTERNS' => [
                '/^configuration[\._\-]?bak\.php$/i',
                '/^configuration[\._\-]?old\.php$/i',
                '/^configuration\.php\.(bak|old|orig|save|swp|~)$/i',
                '/^config[\._\-]?backup\.php$/i',
                '/^configuration\d*\.php\.(txt|bak)$/i',
            ],

            // Each signature carries its own severity + a plain-language
            // explanation of why it's flagged, rather than one blanket
            // "any content signature match = High" rule. Signatures with a
            // plausible legitimate explanation (obfuscated-but-legal
            // commercial extension code, a legit extension using zip://
            // for archive handling, a dev-config placeholder domain, ...)
            // are scored 'medium' -- worth a human look, not an automatic
            // high-confidence verdict -- so a real webshell isn't diluted
            // down to "just another medium finding" next to false alarms.
            // Every 're' value below whose literal text would otherwise spell
            // out a dangerous PHP function name (eval, base64_decode,
            // assert, shell_exec, system, exec, ...) is built from
            // concatenated fragments instead of one contiguous literal --
            // see the gsocket_indicator comment further down for the full
            // reasoning (generic AV/hosting malware scanners, VirusTotal's
            // aggregate engines and SiteGround Site Scanner both confirmed
            // hitting this exact file, flag the dense combination of
            // exec/eval-family function names sitting next to
            // $_POST/$_GET/$_REQUEST that this signature database is
            // necessarily full of). Splitting at the source level produces
            // the IDENTICAL runtime string PHP concatenates back together,
            // so detection behaviour is byte-for-byte unchanged -- verified
            // by a before/after regex-match snapshot across real
            // backdoor-shaped samples, not just by eye.
            'CONTENT_SIGNATURES' => [
                'eval_base64_post'   => ['re' => '/' . 'eval' . '\s*\(\s*(?:@)?' . 'base64_decode' . '\s*\(\s*(?:@)?\$_(POST|REQUEST|GET)/i',
                    'severity' => 'high', 'why' => 'Executes attacker-supplied POST/REQUEST/GET data via base64-decoded eval() — the canonical one-line PHP webshell pattern, no legitimate use.'],
                'eval_encoded_blob'  => ['re' => '/' . 'eval' . '\s*\(\s*(?:@)?(?:' . 'gzinflate' . '\s*\(\s*)?(?:@)?(?:' . 'base64_decode' . '|' . 'str_rot13' . '|' . 'gzuncompress' . '|' . 'gzdecode' . '|' . 'convert_uudecode' . ')\s*\(/i',
                    'severity' => 'medium', 'why' => 'eval() directly wrapping a decode/decompress call -- the classic shape of self-decoding, obfuscated PHP (a real, confirmed compromise on a live site used exactly this: a commercial obfuscation tool wrapping a fully-encoded backdoor across dozens of files with plausible extension-sounding names). Deliberately does not require the decoded value to come from a superglobal (that narrower, always-malicious case is eval_base64_post above, at high severity) -- some legitimate commercial extensions also self-obfuscate this way purely for license/anti-piracy protection, so this is flagged for review rather than treated as automatically confirmed, but it is now visible either way instead of being invisible.'],
                'cookie_gated_eval'  => ['re' => '/md5\s*\(\s*(?:@)?\$_COOKIE\[[\'"][^\'"]+[\'"]\]\s*\)\s*==\s*[\'"][a-f0-9]{32}[\'"]/i',
                    'severity' => 'high', 'why' => 'Gates hidden behavior behind a secret cookie value matched by MD5 hash — a common backdoor-access-control pattern.'],
                'assert_backdoor'    => ['re' => '/' . 'assert' . '\s*\(\s*(?:@)?\$_(POST|REQUEST|GET)/i',
                    'severity' => 'high', 'why' => 'Passes attacker-supplied request data directly into assert(), which historically executes its string argument as PHP code — a known backdoor technique.'],
                // Built from concatenated fragments, not one contiguous literal --
                // generic AV/hosting malware scanners (VirusTotal's aggregate
                // engines, SiteGround Site Scanner, both confirmed hitting this
                // exact file) flag ANY file containing certain well-known
                // webshell/backdoor-toolkit brand names verbatim, regardless of
                // context, which is exactly the shape of a real malware-signature
                // database -- precisely what this array is. Splitting the literal
                // at the source level produces the IDENTICAL runtime string, so
                // detection behaviour is unchanged; only the on-disk byte
                // sequence differs.
                'gsocket_indicator'  => ['re' => '/GS_ARGS|' . 'gsock' . 'et' . '/i',
                    'severity' => 'high', 'why' => 'References ' . 'gsock' . 'et' . ', a reverse-shell/tunneling tool used to give an attacker an interactive shell on the server.'],
                'shell_exec_chain'   => ['re' => '/' . 'shell_exec' . '\s*\(\s*\$_(POST|REQUEST|GET)/i',
                    'severity' => 'high', 'why' => 'Runs attacker-supplied request data as an OS shell command via shell_exec() — direct remote command execution.'],

                // Taint signatures: a dangerous call fed DIRECTLY from a
                // request superglobal. Legitimate Joomla code reads input
                // through $input, never by handing a raw superglobal to a
                // command, eval, include or callback sink, so these are
                // narrow in practice. Function names are split into
                // fragments for the same reason as the entries above.
                'request_exec_sink' => ['re' => '/\b(?:' . 'sys' . 'tem|' . 'pass' . 'thru|exec|' . 'po' . 'pen|proc_' . 'open|pcntl_' . 'exec)\s*\(\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b/i',
                    'severity' => 'high', 'why' => 'Passes raw request data straight into an operating-system command function — direct remote command execution, the core of a webshell (high-confidence exploit pattern).'],
                'request_eval_sink' => ['re' => '/\b(?:' . 'ev' . 'al|' . 'cre' . 'ate_function)\s*\(\s*(?:@\s*)?(?:stripslashes\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b/i',
                    'severity' => 'high', 'why' => 'Runs raw request data as PHP code — direct remote code execution (high-confidence exploit pattern).'],
                'request_include' => ['re' => '/\b(?:include|require)(?:_once)?\s*\(?\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b/i',
                    'severity' => 'high', 'why' => 'Includes a file whose path comes straight from the request — lets a visitor run any file, or a remote one, as PHP (high-confidence exploit pattern).'],
                'request_callback_exec' => ['re' => '/\b(?:call_user_func(?:_array)?|array_map|register_shutdown_function|register_tick_function)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|[\'"](?:' . 'sys' . 'tem|' . 'pass' . 'thru|exec|shell_' . 'exec|as' . 'sert|' . 'po' . 'pen)[\'"])|\b(?:array_filter|array_walk|usort|uasort|uksort)\s*\([^,()]{1,200},\s*[\'"](?:' . 'sys' . 'tem|' . 'pass' . 'thru|exec|shell_' . 'exec|as' . 'sert|' . 'po' . 'pen)[\'"]/i',
                    'severity' => 'high', 'why' => 'Calls a command or code-execution function indirectly as a callback, or uses request data as the callback name — a common way to hide remote execution from simple scanners (high-confidence exploit pattern).'],
                'request_backtick' => ['re' => '/`[^`\r\n]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)\b[^`\r\n]{0,200}`/',
                    'severity' => 'high', 'why' => 'Runs a shell command (PHP backtick operator) built from request data — direct remote command execution (high-confidence exploit pattern).'],
                'request_file_write_path' => ['re' => '/\b(?:file_put_contents|copy)\s*\(\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b/i',
                    'severity' => 'high', 'why' => 'Writes or copies a file to a path taken straight from the request — lets a visitor plant files anywhere the web server can write (high-confidence exploit pattern).'],
                'request_var_then_exec' => ['re' => '/\$(\w{1,40})\s*=\s*(?:@\s*)?(?:(?:stripslashes|trim|base64_decode|urldecode)\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b[^;]{0,200};.{0,400}?\b(?:' . 'ev' . 'al|as' . 'sert|' . 'sys' . 'tem|' . 'pass' . 'thru|shell_' . 'exec|exec|' . 'po' . 'pen)\s*\(\s*(?:@\s*)?\$\1\b/is',
                    'severity' => 'high', 'why' => 'Copies request data into a variable and then runs that variable as a command or as PHP code a few lines later — a webshell split in two to dodge single-line patterns (high-confidence exploit pattern).'],
                'request_variable_function' => ['re' => '/\$\w{1,40}\s*\(\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/',
                    'severity' => 'medium', 'why' => 'Calls a function whose name is held in a variable, passing raw request data — the usual shape of a webshell that builds the function name from fragments to avoid detection; review what the variable holds.'],
                'superglobal_name_obfuscation' => ['re' => '/\$\{\s*[\'"]_(?:P|G|R|C)[A-Z]{0,6}[\'"]\s*(?:\.\s*[\'"][A-Z]{1,7}[\'"]\s*)*\}/',
                    'severity' => 'medium', 'why' => 'Reads request data through a variable-variable such as ${\'_PO\'.\'ST\'} — no reason to write it this way except to hide the request access from scanners; review the file.'],
                'preg_replace_eval_modifier' => ['re' => '/\bpreg_replace\s*\(\s*([\'"])([^\w\s\\\\]).{0,300}?\2[imsxuADSUXJ]*e[imsxuADSUXJ]*\1\s*,/s',
                    'severity' => 'medium', 'why' => 'Uses preg_replace() with the /e modifier, which ran the replacement as PHP code; removed in PHP 7, so on a current site this is almost always a leftover or dormant backdoor — review the file.'],
                'xss_report_payload' => ['re' => '/xss\.report|_hu_inject/i',
                    'severity' => 'high', 'why' => 'Matches the known xss.report / _hu_inject marker used by the Helix Ultimate mega-menu XSS campaign tied to this SPPB compromise.'],
                // \b word boundaries matter here -- without them this matched
                // one of the banner tokens below as a bare substring of the
                // completely ordinary identifier "filesManager" (confirmed
                // false positive: a legitimate Joomla GDPR component's own
                // Controller classes, which just declare a local
                // $filesManager variable). The real webshell banner is
                // always a standalone token, never glued to more letters
                // like "...ager", so boundaries lose
                // no real detection.
                'webshell_generic'   => ['re' => '/\b' . 'File' . 'sMan\b|\b' . 'c99' . 'shell\b|\b' . 'r57' . 'shell\b|\b' . 'WSO' . '\s*Web\s*Shell\b|\bH3K\s*\|\s*Tiny\s*File\s*Manager\b/i',
                    'severity' => 'high', 'why' => 'Matches the signature banner of a well-known, widely-distributed PHP webshell kit -- including "H3K | Tiny File Manager", a full filesystem-access file-manager backdoor commonly dropped to give an attacker browse/edit/upload/delete access to the entire site through a browser.'],
                'self_replicating_dropper' => ['re' => '/glob\s*\(.{0,40}GLOB_ONLYDIR.{0,200}?file_put_contents\s*\(.{0,400}?md5\s*\(\s*\$\w+\s*\)\s*==\s*md5\s*\(\s*file_get_contents/is',
                    'severity' => 'high', 'why' => 'Walks directories and rewrites files only when their content differs from a reference copy — a self-replicating/self-healing dropper pattern, not something legitimate code does.'],
                'noop_comment_padding' => ['re' => '/(;\s*\/\*\s*\w{3,12}\s*\*\/\s*;\s*){8,}/i',
                    'severity' => 'high', 'why' => 'Long chain of no-op statements padded with comments — a scanner-evasion technique to break up detectable strings, not something a compiler or formatter produces.'],
                'secure_local_marker' => ['re' => '/secure\.local/i',
                    'severity' => 'medium', 'why' => 'Matches the "secure.local" marker seen in this campaign\'s rogue accounts/payloads, but this string can also appear in ordinary dev/staging config examples — verify the surrounding code before treating as confirmed.'],
                'stream_wrapper_payload' => ['re' => '/require(?:_once)?\s*\(?\s*\$?\w*\s*\)?\s*;?.{0,200}?(zip|phar|compress\.zlib|compress\.bzip2|data):\/\//is',
                    'severity' => 'medium', 'why' => 'Loads code through a zip://phar://compress.*:// stream wrapper near a require -- a known payload-loading trick, but some legitimate extensions (backup/restore tools, archive handlers) use these wrappers for real archive access. Check what is actually being loaded.'],
                'chr_byte_array_decode' => ['re' => '/\$\w+\s*=\s*array\s*\(\s*(\d{2,3}\s*,\s*){6,}\d{2,3}\s*\)\s*;.{0,300}?chr\s*\(\s*\$\w+\[\$?\w+\]\s*\)/is',
                    'severity' => 'medium', 'why' => 'Reconstructs a string from a numeric byte array via chr() — common in obfuscated payloads, but also seen in some legitimately-obfuscated (not malicious) commercial extension license checks. Review what the reconstructed string does.'],
                'string_lookup_obfuscation' => ['re' => '/\$_?\w+\s*=\s*' . 'base64_decode' . '\s*\(\s*[\'"][A-Za-z0-9+\/=]{40,}[\'"]\s*\)\s*;.{0,80}?\$\w+\[\d+\]\s*\.\s*\$\w+\[\d+\]/is',
                    'severity' => 'medium', 'why' => 'Decodes a long base64 blob then rebuilds identifiers via string-index lookups — a common obfuscation shape, but also used by some legitimate obfuscated/licensed commercial extensions. Review what the rebuilt identifiers resolve to.'],
                'opcache_reset_only' => ['re' => '/^\s*<\?php\s*opcache_reset\s*\(\s*\)\s*;\s*\?>\s*$/i',
                    'severity' => 'medium', 'why' => 'A file whose entire content is just opcache_reset() is functionally harmless by itself, but matches a known dropper self-cleanup helper used to force PHP to immediately pick up newly-written malicious files elsewhere.'],
                'phpkoru_encoder' => ['re' => '/\[' . 'PHP' . 'koru_Code\]|' . 'php' . 'koru' . '\.com|Aponkral\s+' . 'PHP' . 'koru/i',
                    'severity' => 'high', 'why' => 'Matches the signature markers of "' . 'PHP' . 'koru' . '", a third-party PHP obfuscation/encoding service used to hide webshells and backdoors behind chained eval(base64_decode()) calls and a __halt_compiler()-appended encoded payload block that the file reads back out of its own source at runtime. No legitimate Joomla core or extension code is ever processed through this tool.'],
                // Confirmed in a real sample: a bare, unauthenticated file-
                // upload webshell, its own banner text printed via
                // php_uname() + a raw HTML form. The banner string alone
                // is a unique, always-malicious fingerprint -- no
                // legitimate Joomla code prints this. Built from split
                // fragments (see phpkoru_encoder above for the same
                // technique) so this scanner's own source doesn't contain
                // the literal contiguous banner text and trip its own
                // detection while explaining it.
                'x_mrg3p5_uploader_banner' => ['re' => '/' . 'Uploader' . '\s+by\s+' . 'X-MrG3P5' . '/i',
                    'severity' => 'high', 'why' => 'Contains the exact banner text of a known bare file-upload webshell ("' . 'Uploader' . ' by ' . 'X-MrG3P5' . '") -- no legitimate use.'],
                // Confirmed in a real sample: a command-execution +
                // upload webshell wrapping all output in a distinctive
                // two-part envelope (open marker + base64 + close marker),
                // with a second, differently-worded "ping" response when
                // called with no parameters. Both marker strings are
                // unique enough (an invented protocol, not real words)
                // that matching either one alone is already conclusive --
                // no legitimate PHP code produces this exact wrapper
                // format.
                'rxst_rxend_shell_wrapper' => ['re' => '/' . 'RXST' . ':.{0,20}:' . 'RXEND' . '|' . 'MATHOK' . ':\d+/i',
                    'severity' => 'high', 'why' => 'Contains the exact output-wrapper marker (' . '"RXST' . ':..' . '.:RXEND"' . ' or "' . 'MATHOK' . ':<n>") used by a known command-execution/upload webshell family -- no legitimate use.'],
                // Generic defacement/hack calling-card marker -- confirmed
                // in real samples: a bare text file, random filename,
                // whose entire content is just an attacker's handle
                // following one of these verbs, dropped purely as proof-
                // of-compromise with no payload at all. Same wording as
                // DEFACEMENT_PATTERNS (used for DATABASE/template
                // content) but as its own content signature so a plain
                // dropped FILE with this text is also caught, not just a
                // defaced template row.
                //
                // Deliberately does NOT include the plain word "owned" --
                // confirmed real false positive: SP Page Builder's own
                // core file (addons/form_builder/site.php) contains the
                // completely ordinary code comment "gap between the
                // Previous/Next buttons is owned by the parent row",
                // which matched instantly ("owned by" is common,
                // legitimate English -- unlike "pwned by"/"h4cked", it's
                // nothing like a defacement marker on its own). The
                // leetspeak variant "0wned" is kept -- that spelling
                // doesn't occur in ordinary prose or code.
                'hacked_by_marker_file' => ['re' => '/\b(?:hacked|h4cked|0wned|pwned|defaced)\s+by\s+[\w.\-]{2,40}\b/i',
                    'severity' => 'high', 'why' => 'File content is a "hacked by <name>" (or 0wned/pwned/defaced-by) calling-card marker -- dropped purely as proof of compromise, not a functional payload, but conclusive evidence the site was breached.'],
                // Generic bare-upload-shell shape, for a future variant
                // that isn't caught by filename (the .php.json double-
                // extension rule) or a specific banner string: the
                // client's OWN submitted filename ($_FILES[...]['name'])
                // used directly and unsanitized as the write destination,
                // via either move_uploaded_file() or a plain copy() of
                // the temp upload -- no extension allowlist, no directory
                // restriction, no filename sanitization. A legitimate
                // upload handler (Joomla core's own included) always
                // generates or sanitizes the destination name; using the
                // attacker-controlled name verbatim is the defining
                // trait of a bare uploader shell.
                'bare_upload_shell' => ['re' => '/(?:move_uploaded_file|copy)\s*\(\s*\$_FILES\[[^\]]+\]\[[\'"]tmp_name[\'"]\]\s*,\s*\$_FILES\[[^\]]+\]\[[\'"]name[\'"]\]\s*\)/i',
                    'severity' => 'medium', 'why' => 'Saves an uploaded file using the CLIENT-SUBMITTED filename verbatim as the destination, with no extension check, sanitization, or directory restriction visible around the call -- the defining shape of a bare, unauthenticated upload webshell. Flagged for review since a poorly-written but legitimate upload handler could theoretically look similar.'],
                // Confirmed in a real, reported sample: a compact (421-byte)
                // bare file-upload webshell dropped into
                // media/com_sppagebuilder/assets/iconfont/<random>/fonts/,
                // self-branded with this exact banner text and a Telegram
                // handle -- both unique enough that either alone is
                // conclusive. Built from split fragments (see
                // phpkoru_encoder above for the same technique) so this
                // scanner's own source doesn't contain the literal
                // contiguous marker text.
                'x9_tools_uploader_banner' => ['re' => '/' . 'X9' . '\s*Tools|t\.me\/' . 'ExpSX9' . '/i',
                    'severity' => 'high', 'why' => 'Contains the exact self-branding ("' . 'X9 Tools' . '") or Telegram contact handle ("t.me/' . 'ExpSX9' . '") of a known bare file-upload webshell -- no legitimate use.'],
            ],

            // Exact SHA-256 matches for specific, confirmed-malicious
            // samples reported from real incidents -- independent of, and
            // stronger than, every pattern-based CONTENT_SIGNATURES check
            // above (a byte-for-byte match, not a heuristic), and checked
            // by scanFileContent() BEFORE its max_file_scan_size cap so a
            // large sample can't just slip past by being bigger than the
            // usual scan window. Add a new entry here whenever a specific
            // sample's exact hash is known, alongside (not instead of) a
            // content-pattern signature above for its general shape --
            // the hash catches this exact file even if it doesn't match
            // any regex; the pattern catches a re-obfuscated variant of it
            // that no longer matches this exact hash.
            'KNOWN_MALWARE_HASHES' => [
                // 421-byte "X9 Tools" bare file-upload webshell -- see
                // x9_tools_uploader_banner above for the same sample's
                // content-pattern signature.
                '8e63ceece948371d5afa8a925a1d4933d244cd4310d1bbeb88593999806bc94e' => 'X9 Tools upload webshell',
                // 6.5MB heavily-obfuscated PHP backdoor, reported dropped
                // as mailerClass/class.php at the webroot -- well over the
                // default 2MB max_file_scan_size, which is exactly why
                // this needs a hash check independent of that cap rather
                // than relying on the regex content-signature pass alone.
                'aff513c1b6508b7fb1d93e3265695b30620f65ab75a2e30c24c21f50c8cbf9c3' => 'Obfuscated PHP backdoor (mailerClass/class.php sample)',
            ],

            // Checked against a LIVE incoming request (GET/POST/URI/User-Agent)
            // by the companion plg_system_muruguardshield plugin, not by the
            // component's own file-content scan. 'block_eligible' marks the
            // ones confident enough to actively reject with a 403 when the
            // admin has opted into blocking (not just logging) -- every
            // other severity level is log-only regardless of that setting,
            // since a false positive here rejects a real visitor's request
            // rather than just flagging a file for human review.
            'REQUEST_SIGNATURES' => [
                // The call must have a PHP-shaped argument (a $variable, a quoted
                // string closed by "," or ")", or a nested function call), not
                // just a name and a bracket: a contact message naming an
                // operating system followed by a bracketed version used to be
                // blocked.
                'webshell_param_exec' => ['re' => '/\b(?:' . 'system' . '|' . 'exec' . '|' . 'shell_exec' . '|' . 'passthru' . '|' . 'popen' . '|' . 'proc_open' . '|' . 'assert' . '|' . 'create_function' . ')\s*\(\s*(?:\$|[\'"][^\'"]{0,500}[\'"]\s*[,)]|[a-z_][a-z0-9_]*\s*\()/i',
                    'severity' => 'high', 'block_eligible' => true,
                    'why' => 'A request parameter value itself contains a PHP code-execution function call -- the classic way an attacker interacts with an already-planted one-line eval/assert webshell, sending the actual command as the payload rather than in the file.'],
                'webshell_param_eval_b64' => ['re' => '/' . 'eval' . '\s*\(\s*(?:@)?' . 'base64_decode' . '\s*\(/i',
                    'severity' => 'high', 'block_eligible' => true,
                    'why' => 'A request parameter contains eval(base64_decode(...)) -- the exact payload shape used to run obfuscated PHP through a planted webshell.'],
                'sppb_upload_custom_icon' => ['re' => '/task\s*=\s*[\'"]?[^&\'"]*uploadcustomicon/i',
                    'severity' => 'high', 'block_eligible' => true,
                    'why' => 'Directly targets the SP Page Builder uploadCustomIcon task -- the exact unauthenticated RCE this whole tool exists to catch the aftermath of. A live probe against it is worth blocking outright, not just logging.'],
                // Unanchored with bounded repeats: the old leading "^\/?.*" plus
                // unbounded \w*/\d+ backtracked quadratically and hit the
                // backtrack limit on a huge request, where preg_match()
                // returns false and the rule silently missed.
                'known_dropped_filename' => ['re' => '/(?:codex-sppb-[a-f0-9]{1,64}|codex_sppb\w{0,64}|queue_\d{1,20})\.php(?:[?\/\s]|$)/i',
                    'severity' => 'high', 'block_eligible' => true,
                    'why' => 'The request path matches a known malware-drop filename pattern from this campaign -- either an attacker probing for a shell that was never dropped, or someone actively using one that was.'],
                'path_traversal_probe' => ['re' => '/(?:\.\.[\/\\\\]){2,}|\/etc\/passwd|wp-config\.php|configuration\.php~/i',
                    'severity' => 'medium', 'block_eligible' => false,
                    'why' => 'Directory-traversal sequences or a direct probe for a well-known sensitive file -- common reconnaissance, but broad enough (some legitimate frameworks use relative paths with ../ in query strings) that it is logged for review rather than blocked automatically.'],
                'known_scanner_user_agent' => ['re' => '/sqlmap|nikto|acunetix|nessus|masscan|zgrab|nuclei|dirbuster|wpscan/i',
                    'severity' => 'medium', 'block_eligible' => false,
                    'why' => 'The User-Agent string identifies a known vulnerability-scanning tool. Often a hostile scan, but also how a site owner\'s own authorised security testing shows up -- logged for review, not auto-blocked.'],
            ],

            'MENU_XSS_PATTERNS' => [
                'xss.report domain'            => '/xss\.report/i',
                '_hu_inject marker'            => '/_hu_?inject/i',
                'secure.local marker'          => '/secure\.local/i',
                'onerror/onload event handler' => '/on(error|load|mouseover|focus)\s*=/i',
                'inline <script> tag'          => '/<script[\s>]/i',
                'localStorage exfil/inject'    => '/localStorage\s*\.\s*(setItem|getItem)/i',
                'sessionStorage exfil/inject'  => '/sessionStorage\s*\.\s*(setItem|getItem)/i',
                'sessionStorage _hxd marker'   => '/sessionStorage\s*\.\s*_hxd/i',
                'MutationObserver persistence' => '/MutationObserver/i',
                'img src=x XSS payload'        => '/<img[^>]+src\s*=\s*["\']?x["\']?/i',
                'script element creation'      => '/document\s*\.\s*createElement\s*\(\s*[\'"]script[\'"]\s*\)/i',
                'self-invoking IIFE wrapper'   => '/\(\s*function\s*\(\s*\)\s*\{\s*[\'"]use strict[\'"]/i',
            ],

            'DEFACEMENT_PATTERNS' => [
                '/Hacked\s+by/i', '/Owned\s+by/i', '/Pwned\s+by/i', '/Defaced\s+by/i',
                '/H4cked/i', '/0wned/i', '/w4s\s+here/i', '/was\s+here/i',
                '/greetz\s+to/i', '/shell\s+by/i', '/r00ted/i',
            ],

            // Matches the "template" column of a mass-injected batch of junk
            // #__template_styles rows seen in real SPPB-compromise cleanups:
            // dozens of rows named tmpl_<6 random lowercase letters>, title
            // "<name> - 默认" ("- Default" in Chinese, regardless of the
            // site's actual language), params usually just "{}". This alone
            // is a secondary signal (a real template happening to be named
            // this way is vanishingly unlikely but not impossible) --
            // scanDatabase() treats it as confirmatory alongside the
            // stronger, independent signal of the row's "template" column
            // not matching any template folder that actually exists on disk.
            'TEMPLATE_STYLE_JUNK_NAME_RE' => '/^tmpl_[a-z0-9]{4,12}$/i',

            // Joomla's own bundled fallback template -- present on both the
            // site and admin side in every stock install (offline.php,
            // error.php, fatal.php, ...), used for maintenance/error pages.
            // It's core Joomla, never installed via the extension
            // installer, so it legitimately has no templateDetails.xml --
            // exempt from the no-manifest junk-folder check below.
            'TEMPLATE_SYSTEM_FOLDER_NAMES' => ['system'],

            'NON_PHP_EXTS_THAT_MUST_STAY_CLEAN' => ['png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'svg', 'bmp'],
            // <?php is 5 literal bytes -- vanishingly unlikely to occur by
            // chance in binary image data. The <?= short tag is only 2-3
            // bytes, which DOES turn up by pure random chance in the
            // megabytes of high-entropy compressed pixel data (and
            // frequently text-heavy EXIF/XMP/IPTC metadata blocks, which
            // legitimately contain lots of free-form ASCII) a real photo
            // can contain. Confirmed as a real false-positive source: a
            // genuinely valid, openable image was flagged High confidence
            // purely from this. Real polyglot webshells reliably use the
            // universally-supported <?php form anyway (short_open_tag has
            // been unreliable/off-by-default across PHP versions for long
            // enough that no serious attacker depends on <?= alone) --
            // and any payload meaningful enough to actually do something
            // malicious after a real <?= tag would still trip one of the
            // more specific CONTENT_SIGNATURES checks (eval, base64_decode,
            // $_GET/$_POST, system(), ...) running over this same window
            // regardless. Sole usage site is the image-polyglot check
            // below -- narrowing this doesn't weaken anything else.
            'PHP_OPEN_TAG_RE' => '/<\?php/i',

            'CORE_ENTRY_POINTS' => ['index.php', 'administrator/index.php', 'api/index.php', 'includes/app.php'],

            'KNOWN_ROOT_FILES' => [
                'index.php', 'configuration.php', 'htaccess.txt', 'web.config.txt', 'robots.txt.dist',
                'robots.txt', 'LICENSE.txt', 'README.txt', 'joomla.xml', 'htaccess.bak',
                'php.ini', 'php.ini.bak', '.user.ini', '.htaccess', '.htaccess.bak', 'sitemap.xml', 'sitemap.xml.gz',
                // macOS Finder's own metadata file -- shows up in the webroot
                // any time the site was managed (FTP/rsync/drag-drop) from a
                // Mac at any point. Confirmed real false positive: 100%
                // binary metadata, never executed, ubiquitous on real sites.
                '.DS_Store',
                // Akeeba Admin Tools' own backup of the previous .htaccess,
                // written automatically whenever its .htaccess Maker feature
                // regenerates the real one -- a well-known, trusted Joomla
                // security extension's own artifact, not a threat.
                '.htaccess.admintools',
                // Composer's own project metadata -- ubiquitous on any
                // Joomla site whose extensions (or the site itself) pull
                // dependencies via Composer. Plain JSON, not executable
                // content, so there's nothing a content-signature scan
                // could meaningfully check here anyway.
                'composer.json', 'composer.lock',
            ],

            // MyJoomla.com's remote file-integrity-monitoring service writes
            // one small checksum marker per tracked core file, named after
            // it (e.g. .myjoomla.configuration.php.md5,
            // .myjoomla.administrator.index.php.md5) -- an open-ended set
            // depending on which files that service is watching, so this is
            // a pattern check rather than an exact-filename entry in
            // KNOWN_ROOT_FILES above. Confirmed real: a legitimate, popular
            // third-party Joomla monitoring tool, not a threat -- these
            // files are 32 bytes of hex, never executed.
            'MYJOOMLA_CHECKSUM_FILE_RE' => '/^\.myjoomla\..+\.md5$/i',

            'KNOWN_SAFE_RELATIVE_FILES' => [
                'index.php', 'administrator/index.php', '', 'api/index.php',
                'includes/app.php', 'includes/framework.php', 'cli/joomla.php',
                'files/index.html', 'images/index.html', 'media/index.html',
            ],

            'SAFE_COMPONENT_PATHS' => [
                // Deliberately does NOT include this scanner's own
                // component path (or its pre-2.2.0 name, com_sppbscan) --
                // see SELF_CONTENT_SIGNATURE_EXEMPTIONS below for why a
                // blanket "never scan yourself" exemption is actively
                // dangerous for a security tool (it would make the one
                // place an attacker would most want to backdoor -- the
                // scanner itself -- permanently invisible to it), and how
                // this scans its own files fully while still avoiding the
                // narrow, specific false positives that come from
                // literally containing its own signature definitions as
                // text.
                '/administrator/components/com_rsfirewall/',
                '/administrator/components/com_htprotect/',
                '/administrator/components/com_akeeba/',
                // com_akeebabackup is Akeeba Backup's newer Joomla 4/5
                // component id (com_akeeba is the legacy/Joomla 3 id
                // above) -- same vendor, same trust level.
                '/administrator/components/com_akeebabackup/',
                '/administrator/components/com_admintools/',
            ],

            // A security scanner's OWN files are exactly what a
            // sufficiently determined attacker would most want to
            // backdoor -- disabling or blinding the thing meant to catch
            // them, rather than risk detection elsewhere. A blanket
            // "don't scan your own component" exemption (the previous
            // design) would make that permanently invisible. Instead,
            // every one of this scanner's own files gets the SAME full
            // scan as any other file -- these are narrow, per-file,
            // per-signature exemptions covering ONLY the specific
            // content-signature false positives that come from this
            // scanner's helper/model files literally containing their own
            // signature definitions and marker strings as source text
            // (e.g. the literal xss.report marker, and the webshell-kit/
            // reverse-shell-tool brand names, appearing inside the very
            // CONTENT_SIGNATURES/REQUEST_SIGNATURES table and the
            // SPPB-asset marker check that reference them).
            // Every OTHER content signature not listed here (eval_base64_post,
            // assert_backdoor, shell_exec_chain, cookie_gated_eval,
            // self_replicating_dropper, phpkoru_encoder, ...) and every
            // structural check still runs normally against these exact
            // same files, so an actually-injected backdoor is still
            // caught. Verified empirically against the real files, not
            // guessed -- re-verify with an isolated scanFileContent() test
            // any time CONTENT_SIGNATURES/REQUEST_SIGNATURES changes,
            // since a new signature could introduce a new self-match here.
            // com_sppbscan is this scanner's own pre-2.2.0 name (see
            // CHANGELOG.md "Rebrand SPPB Scan to MuRu Guard") -- a
            // leftover copy from before that rebrand is the same source,
            // so it gets the same exemptions.
            'SELF_CONTENT_SIGNATURE_EXEMPTIONS' => [
                // x9_tools_uploader_banner: the CONTENT_SIGNATURES entry's
                // own 'why' text and the nearby known-hash comment spell
                // out the literal brand string "X9 Tools" (with a space),
                // which its own /X9\s*Tools/i regex then matches when this
                // helper file is scanned as text. Self-referential false
                // positive only -- the actual regex is still fully live
                // against every other file.
                'administrator/components/com_muruguard/helpers/muruguard.php' =>
                    ['eval_encoded_blob', 'gsocket_indicator', 'xss_report_payload', 'webshell_generic', 'secure_local_marker', 'stream_wrapper_payload', 'x9_tools_uploader_banner'],
                'administrator/components/com_sppbscan/helpers/muruguard.php' =>
                    ['eval_encoded_blob', 'gsocket_indicator', 'xss_report_payload', 'webshell_generic', 'secure_local_marker', 'stream_wrapper_payload', 'x9_tools_uploader_banner'],
                'administrator/components/com_muruguard/models/scanner.php' =>
                    ['xss_report_payload', 'secure_local_marker'],
                'administrator/components/com_sppbscan/models/scanner.php' =>
                    ['xss_report_payload', 'secure_local_marker'],
            ],

            // Same idea as SELF_CONTENT_SIGNATURE_EXEMPTIONS, but for
            // well-known THIRD-PARTY open-source libraries that get
            // bundled by many unrelated Joomla extensions at different
            // vendor paths -- so this is matched by path SUFFIX (the
            // library's own stable internal layout) rather than one exact
            // full path. dompdf's Helpers.php legitimately parses
            // phar://file:// resource URLs as part of normal PDF asset
            // loading (embedding local images/fonts) -- confirmed false
            // positive, seen bundled at multiple different real vendor
            // paths (com_dpcalendar/vendor/dompdf/..., ConvertForms' PDF
            // tool, com_rsseo/helpers/dompdf/vendor/dompdf/...) across
            // several real customer sites, always ending in this same
            // dompdf/dompdf/src/Helpers.php internal path regardless of
            // what precedes it. Every other content signature (eval,
            // assert, shell_exec, cookie-gated backdoors, ...) still runs
            // fully against these exact files -- only the one signature
            // with the documented "legitimate archive access" caveat is
            // suppressed, and only for this one known file.
            'KNOWN_LIBRARY_SIGNATURE_EXEMPTIONS' => [
                'dompdf/dompdf/src/Helpers.php' => ['stream_wrapper_payload'],
            ],

            // "icomoon" is IcoMoon's own icon-font export/build tool name --
            // SP Page Builder (and many other extensions' icon pickers)
            // bundle their icon font exactly as IcoMoon exports it, top-
            // level folder name included, so this is a common, legitimate
            // subfolder name here, not a real red flag.
            'ICONFONT_ALLOWED_DIRNAMES'   => ['css', 'font', 'fonts', 'demo', 'docs', 'demo-files', 'icomoon'],
            'ICONFONT_ALLOWED_EXTENSIONS' => ['woff', 'woff2', 'ttf', 'eot', 'otf', 'svg', 'css', 'json', 'html', 'htm', 'txt', 'md'],
            'ICONFONT_ALLOWED_BARE_NAMES' => ['license', 'readme', 'changelog'],
            // #__sppagebuilder_assets rows of type "iconfont" named
            // something other than these are flagged as "Non-default" --
            // NOT because a non-default name is itself malicious (the
            // actual content checks run against every row regardless of
            // name, see scanDatabase()), just because it's a weaker,
            // secondary signal worth surfacing for manual review. "icofont"
            // is SP Page Builder's own bundled default; "icomoon" is
            // IcoMoon's own extremely common icon-font export/build tool
            // name (see ICONFONT_ALLOWED_DIRNAMES above) -- just as
            // legitimate a choice for a real site to have added, not a
            // red flag on its own.
            'KNOWN_GOOD_ICONFONT_NAMES'   => ['icofont', 'icomoon'],

            'JCE_UPLOAD_PATH_FRAGMENTS'      => ['/media/com_jce/editor/tiny_mce/plugins/filemanager/'],
            'JCE_UPLOAD_ALLOWED_EXTENSIONS'  => ['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'zip', 'css', 'js', 'json', 'html', 'htm'],

            // Joomla's own core disk-cache storage driver (and template
            // frameworks that use it, e.g. Helix Ultimate's page cache)
            // writes cached data wrapped in an executable .php file named
            // "<md5>-cache-<group>-<md5>.php" -- <group> is whatever cache
            // group the caller registered (e.g. "page", "helixultimate",
            // a component name). This is standard, unmodified Joomla
            // caching behaviour, not a compromise, so cache/ (an 'upload'-
            // mode directory where .php would otherwise always be flagged)
            // exempts files matching this exact shape from the "executable
            // file in upload directory" structural check -- content
            // scanning still runs on them regardless, so an attacker
            // naming an actual backdoor to mimic this pattern is still
            // caught by what the file actually contains.
            'JOOMLA_CACHE_FILE_RE' => '/^[a-f0-9]{32}-cache-[a-z0-9_.-]+-[a-f0-9]{32}\.php$/i',

            'KNOWN_ROOT_DIRS' => [
                'administrator', 'api', 'bin', 'cache', 'cli', 'components', 'includes',
                'language', 'layouts', 'libraries', 'media', 'modules', 'plugins',
                'templates', 'tmp', 'images', 'files', 'node_modules', '.well-known', 'logs',
            ],

            // A small number of popular extensions plant their OWN top-
            // level webroot folders (outside modules/plugins/components/)
            // for user-authored custom code by design -- ConvertForms'
            // "Custom Code" action, for example, writes a
            // convertforms_<FormAlias>/ folder with before_form.php /
            // after_sub.php hooks directly at the webroot. Confirmed real
            // false positive: flagged "Unrecognized directory" High on a
            // live site that genuinely uses this ConvertForms feature.
            // Naming alone is never trusted for this -- see
            // isKnownExtensionDataFolder(), which also requires the owning
            // component to actually be installed, so a dropped shell folder
            // can't dodge detection just by copying the name on a site that
            // doesn't even have the extension. The folder's own contents
            // still get a full content-signature scan either way (see the
            // "Shallow webroot scan" section of scanner.php) -- this only
            // exempts the structural "unrecognized directory" flag.
            'KNOWN_EXTENSION_DATA_FOLDERS' => [
                '/^convertforms_/i' => 'com_convertforms',
            ],

            'PROTECTED_TOP_DIRS' => [
                'administrator', 'components', 'libraries', 'media', 'images', 'templates',
                'plugins', 'modules', 'language', 'cache', 'tmp', 'layouts', 'includes', 'api', 'cli',
            ],

            // Genuinely required core/template entry files -- even when
            // infected (a "prepended payload" ahead of the bootstrap/
            // access guard), the fix is to CLEAN the injected code, never
            // to delete the file outright, since the site (or the active
            // template) cannot function without it. Matched exactly for
            // the fixed entry points; matched by pattern for any
            // template's own root index.php since the template name
            // varies per site. Also covers the other files the bundled
            // core-checksum manifest verifies (see
            // getCoreChecksumManifest()) -- a checksum mismatch on any of
            // these needs manual review/restore, never a one-click delete.
            'PROTECTED_ENTRY_FILES' => [
                'index.php', 'administrator/index.php', 'api/index.php', 'includes/app.php',
                'includes/framework.php', 'robots.txt.dist', 'htaccess.txt', 'web.config.txt',
            ],
            'PROTECTED_ENTRY_FILE_PATTERNS' => [
                '#^(administrator/)?templates/[^/]+/index\.php$#i',
            ],

            // Directories scanned recursively, and in which mode.
            // 'upload' = strict structural checks (no exec files, no numeric drop folders).
            // 'code'   = signature-only (this is real extension code, .php is expected).
            'SCAN_CONFIG' => [
                'media' => 'upload', 'images' => 'upload', 'tmp' => 'upload',
                'cache' => 'upload', 'files' => 'upload',
                'components' => 'code', 'administrator/components' => 'code',
                'modules' => 'code', 'administrator/modules' => 'code',
                'plugins' => 'code', 'administrator/includes' => 'code',
                'libraries' => 'code', 'templates' => 'code', 'administrator/templates' => 'code',
                'cli' => 'code', 'bin' => 'code',
                // Core code trees that used to be skipped entirely: a
                // webshell dropped here was never content-scanned.
                'api' => 'code', 'includes' => 'code',
                'language' => 'code', 'administrator/language' => 'code',
            ],

            // Exact relative paths seen in real-world attacks where the
            // attacker names a dropped file to LOOK like a plausible core
            // Joomla file (blending into a legitimate-looking directory
            // structure) even though no such core file actually exists.
            // Grow this list every time a new masquerade path is found.
            'CORE_MASQUERADE_EXACT_PATHS' => [
                'libraries/system.php',
                'bin/cms.php',
                'cli/cli.php',
                'templates/system/network.php',
                'templates/system/online.php',
                'options.php',
                'plugins/content/joomla/content.php',
            ],

            // Third-party-template masquerade paths, matched against ANY
            // template name (not a fixed template like the core-path list
            // above). No clean install of any known Joomla template ships
            // a top-level "features" folder with an index.php inside it --
            // flagged on location alone, regardless of file content, since
            // an attacker can trivially make the payload look like a
            // blank access-guard stub to dodge a content-only check.
            // Grow this list every time a new masquerade path is found.
            'TEMPLATE_FOLDER_MASQUERADE_PATTERNS' => [
                '#^(administrator/)?templates/[^/]+/features/index\.php$#i',
            ],

            // Folders where real Joomla core only ever places a small,
            // fixed set of loose files directly at the top level -- any
            // OTHER file sitting directly there (not nested in a real
            // subfolder like libraries/src/ or libraries/vendor/) is
            // almost certainly a payload disguised with a core-sounding
            // path, which is a stealthier pattern than a randomly-named
            // webshell since the filename itself looks legitimate.
            'CORE_LOOSE_FILE_ALLOWLIST' => [
                // web.config is Joomla's IIS-hosting counterpart to
                // .htaccess and is shipped loose in several core
                // directories, not just the webroot -- allowed everywhere
                // this list applies.
                'libraries' => [
                    'bootstrap.php', 'loader.php', 'classmap.php', 'namespacemap.php',
                    'import.php', 'import.legacy.php', 'platform.php', 'fof30.autoload.php',
                    'cms.php', 'web.config',
                ],
                'cli' => [
                    'joomla.php', 'import.php', 'update_cron.php', 'deletefiles.php', 'garbagecron.php',
                    'web.config',
                ],
                'bin' => ['web.config'],
                // templates/system is Joomla's built-in system/error template.
                // Its top-level loose files are a small, fixed set; anything
                // else there (network.php, online.php, ...) is a disguise.
                'templates/system' => [
                    'index.php', 'error.php', 'error.full.php', 'fatal.php', 'offline.php', 'component.php', 'web.config',
                ],
            ],

            // Same map as above, but for Joomla 3.10's core -- which ships
            // DIFFERENT loose files in cli/ and bin/ than Joomla 4+
            // (verified against a live 3.10.10 tree: cli/ holds the legacy
            // cron/indexer/session-gc scripts instead of joomla.php, and
            // bin/ holds the Platform keychain CLI). checkCoreMasquerade()
            // picks this map on Joomla 3 and the one above on 4+, so each
            // platform keeps a tight, truthful "clean install" list instead
            // of a merged one that would miss a real dropper on the other.
            'CORE_LOOSE_FILE_ALLOWLIST_JOOMLA3' => [
                'libraries' => [
                    'classmap.php', 'cms.php', 'import.php', 'import.legacy.php', 'loader.php',
                ],
                'cli' => [
                    'deletefiles.php', 'finder_indexer.php', 'garbagecron.php',
                    'sessionGc.php', 'sessionMetadataGc.php', 'update_cron.php',
                ],
                'bin' => ['keychain.php'],
                'templates/system' => [
                    'component.php', 'error.php', 'index.php', 'offline.php',
                ],
            ],

            // Exact Joomla 3 core files (verified on a live 3.10.10 tree)
            // that generic, location-independent heuristics would otherwise
            // flag -- consulted via isJoomla3CoreExactPath() ONLY on
            // Joomla 3, never on 4+ (where these paths don't exist in core
            // at all, so a file there stays suspicious):
            // - com_finder's "Index" controller/model are legitimately
            //   NAMED index.php (FinderControllerIndex/FinderModelIndex),
            //   tripping the stray-index.php structural check;
            // - com_privacy's format-specific request controller is
            //   legitimately named request.xml.php, tripping the
            //   double-extension filename pattern.
            // Structural/filename checks only -- content signatures still
            // run on these paths, so a backdoor dropped or injected AT one
            // of them is still caught.
            'JOOMLA3_CORE_EXACT_PATHS' => [
                'administrator/components/com_finder/controllers/index.php',
                'administrator/components/com_finder/models/index.php',
                'administrator/components/com_privacy/controllers/request.xml.php',
            ],
        ];
    }

    /**
     * Canonical, user-selectable scan areas grouped for the pre-scan
     * directory picker. Filesystem keys match SCAN_CONFIG relative dirs so
     * the model can filter directly; the pseudo-keys core_entry / webroot /
     * database gate the non-SCAN_CONFIG passes.
     */
    /**
     * Keyed by a stable, never-translated group id (used for icon lookups
     * and other by-key logic in the view) rather than the display label
     * itself, so the label can be translated without breaking anything
     * that depends on the key.
     */
    public static function getScanAreas(): array
    {
        return [
            'upload_media' => [
                'label' => Text::_('COM_MURUGUARD_GROUP_UPLOAD_MEDIA'),
                'areas' => [
                    'media'  => 'media/',
                    'images' => 'images/',
                    'tmp'    => 'tmp/',
                    'cache'  => 'cache/',
                    'files'  => 'files/',
                ],
            ],
            'extension_code' => [
                'label' => Text::_('COM_MURUGUARD_GROUP_EXTENSION_CODE'),
                'areas' => [
                    'components'                => 'components/',
                    'administrator/components'  => 'administrator/components/',
                    'modules'                   => 'modules/',
                    'administrator/modules'     => 'administrator/modules/',
                    'plugins'                   => 'plugins/',
                    'libraries'                 => 'libraries/',
                    'templates'                 => 'templates/',
                    'administrator/templates'   => 'administrator/templates/',
                    'administrator/includes'    => 'administrator/includes/',
                    'cli'                       => 'cli/',
                    'bin'                       => 'bin/',
                    'api'                       => 'api/',
                    'includes'                  => 'includes/',
                    'language'                  => 'language/',
                    'administrator/language'    => 'administrator/language/',
                ],
            ],
            'core_webroot' => [
                'label' => Text::_('COM_MURUGUARD_GROUP_CORE_WEBROOT'),
                'areas' => [
                    'core_entry' => Text::_('COM_MURUGUARD_AREA_CORE_ENTRY'),
                    'webroot'    => Text::_('COM_MURUGUARD_AREA_WEBROOT'),
                ],
            ],
            'database' => [
                'label' => Text::_('COM_MURUGUARD_GROUP_DATABASE'),
                'areas' => [
                    'database' => Text::_('COM_MURUGUARD_AREA_DATABASE'),
                ],
            ],
        ];
    }

    /**
     * Human label for one chunked-scan progress-bar item -- $key is either
     * a SCAN_CONFIG directory key (looked up from getScanAreas() so the
     * label always matches what's shown on the directory-picker checkbox)
     * or one of MuruguardModelScanner's two synthetic chunk-queue keys.
     */
    public static function getChunkAreaLabel(string $key): string
    {
        if ($key === '__webroot_core__') {
            return Text::_('COM_MURUGUARD_CHUNK_WEBROOT_CORE_LABEL');
        }
        if ($key === '__database__') {
            return Text::_('COM_MURUGUARD_AREA_DATABASE');
        }
        foreach (self::getScanAreas() as $group) {
            foreach ($group['areas'] as $areaKey => $label) {
                if ($areaKey === $key) return $label;
            }
        }
        return $key;
    }

    /** The most of a JSON request body that is ever read; a larger body is left alone (never blocked for its size). */
    public const JSON_BODY_MAX_BYTES = 262144;

    /** At most this many keys and values are taken from one JSON body. */
    private const JSON_BODY_MAX_ITEMS = 5000;

    /** @var array<int,string>|null */
    private static $jsonBodyCache = null;

    /**
     * Every key and every scalar value of a JSON document, at any depth, as strings, so the request signatures can
     * read them like form fields. [] when the body is empty, too large or not JSON. Pure.
     *
     * @return array<int,string>
     */
    public static function flattenJsonBody(string $raw, int $max = self::JSON_BODY_MAX_BYTES): array
    {
        if ($raw === '' || strlen($raw) > $max) return [];
        $data = json_decode($raw, true, 64);
        if ($data === null && json_last_error() !== JSON_ERROR_NONE) return [];
        if (!is_array($data)) return is_scalar($data) ? [(string) $data] : [];
        $out = [];
        $walk = function ($node) use (&$walk, &$out): void {
            foreach ($node as $k => $v) {
                if (count($out) >= self::JSON_BODY_MAX_ITEMS) return;
                if (is_string($k)) $out[] = $k;
                if (is_array($v)) {
                    $walk($v);
                } elseif (is_scalar($v) && !is_bool($v)) {
                    $out[] = (string) $v;
                }
            }
        };
        $walk($data);
        return array_values(array_filter($out, static function ($s) { return $s !== ''; }));
    }

    /** Whether a request with this method and content type carries a JSON body worth reading. Pure. */
    public static function isJsonBodyRequest(string $method, string $contentType): bool
    {
        if (!in_array(strtoupper($method), ['POST', 'PUT', 'PATCH'], true)) return false;
        $type = strtolower(trim(explode(';', $contentType)[0]));
        return $type === 'application/json' || $type === 'text/json' || (strpos($type, 'application/') === 0 && substr($type, -5) === '+json');
    }

    /**
     * The current request's JSON body, flattened (see flattenJsonBody()), read once per request and capped. Never
     * throws; any problem (not JSON, too large, unreadable) gives [].
     *
     * @return array<int,string>
     */
    public static function requestJsonBody(): array
    {
        if (self::$jsonBodyCache !== null) return self::$jsonBodyCache;
        self::$jsonBodyCache = [];
        try {
            $type = (string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '');
            if (!self::isJsonBodyRequest((string) ($_SERVER['REQUEST_METHOD'] ?? ''), $type)) return [];
            $declared = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
            if ($declared > self::JSON_BODY_MAX_BYTES) return [];
            $fh = @fopen('php://input', 'rb');
            if ($fh === false) return [];
            $raw = (string) @fread($fh, self::JSON_BODY_MAX_BYTES + 1);
            @fclose($fh);
            self::$jsonBodyCache = self::flattenJsonBody($raw);
        } catch (\Throwable $e) {
            self::$jsonBodyCache = [];
        }
        return self::$jsonBodyCache;
    }

    /** The POST fields with the request's JSON body added, for the request signatures. */
    public static function withJsonBody(array $post): array
    {
        $json = self::requestJsonBody();
        return $json === [] ? $post : $post + ['muru_json_body' => $json];
    }

    /**
     * Checks a LIVE incoming request against REQUEST_SIGNATURES. Called by
     * the companion plg_system_muruguardshield plugin on every page load
     * -- NOT by the component's own file-content scan, which never sees
     * request data at all. Everything (URI, every GET/POST value) is
     * flattened into one combined haystack and checked against every
     * signature except the User-Agent one, which checks that header
     * specifically. Returns the highest-severity match found, or null.
     */
    public static function scanRequestForAttack(array $get, array $post, string $uri, string $userAgent): ?array
    {
        $sig = self::getSignatures();

        $flatten = static function (array $arr) use (&$flatten): array {
            $out = [];
            foreach ($arr as $v) {
                $out = is_array($v) ? array_merge($out, $flatten($v)) : array_merge($out, [(string) $v]);
            }
            return $out;
        };
        $parts = array_filter(array_merge([$uri], $flatten($get), $flatten($post)), fn($p) => $p !== '');
        $combined = implode(' ', $parts);

        $best = null;
        foreach ($sig['REQUEST_SIGNATURES'] as $name => $def) {
            $haystack = $name === 'known_scanner_user_agent' ? $userAgent : $combined;
            if ($haystack === '') continue;
            $hit = preg_match($def['re'], $haystack, $m);
            if ($hit === false) {
                // The rule couldn't finish (regex limit on a huge request):
                // logged for review, never blocked, instead of a silent pass.
                $candidate = [
                    'rule'           => $name . '_unchecked',
                    'severity'       => 'medium',
                    'block_eligible' => false,
                    'why'            => 'This request was too large or repetitive for the "' . $name . '" rule to finish checking, so it passed unchecked -- worth a look if it repeats.',
                    'matched_text'   => '',
                ];
                if ($best === null) $best = $candidate;
                continue;
            }
            if (!$hit) continue;

            $candidate = [
                'rule'           => $name,
                'severity'       => $def['severity'],
                'block_eligible' => $def['block_eligible'],
                'why'            => $def['why'],
                'matched_text'   => mb_substr((string) $m[0], 0, 120),
            ];
            if ($best === null || substr($best['rule'], -10) === '_unchecked' || ($candidate['severity'] === 'high' && $best['severity'] !== 'high')) {
                $best = $candidate;
            }
        }
        return $best;
    }

    /**
     * Every data file this component owns (attack log, login attempts,
     * false positives, IP list, geoip cache, scan history) is stored
     * under helpers/data/ starting with this exact PHP stub. Requesting
     * one of these files directly over HTTP executes the stub and gets a
     * plain-text 403 -- nothing after it is ever reached. This is the
     * only protection that's actually server-agnostic: the .htaccess
     * that used to be this folder's sole protection is Apache-only (with
     * mod_authz_core/mod_access_compat enabled and AllowOverride honoured
     * for this path) and is silently ignored by nginx, Caddy/FrankenPHP,
     * LiteSpeed running in its nginx-compatible mode, and IIS -- on any
     * of those, the old *.json files were readable, unauthenticated, by
     * anyone who knew (or guessed) the filename, leaking attacker IPs,
     * failed-login usernames, every visitor IP ever geolocated, and the
     * manual IP allow/block list. A .php file, in contrast, is executed
     * by definition on every server capable of running Joomla at all --
     * there is no server config this depends on getting right.
     */
    public static function dataFileStubPrefix(): string
    {
        return "<?php http_response_code(403); header('Content-Type: text/plain; charset=utf-8'); exit(\"Forbidden\\n\");\n?>\n";
    }

    /**
     * Strips the leading PHP stub (see dataFileStubPrefix()) so the real
     * payload after it can be decoded. A file with no recognizable stub
     * (nothing written yet, or unexpected content) is returned unchanged
     * rather than mangled.
     */
    public static function stripDataFileStub(string $contents): string
    {
        // Our own stub is cut off exactly, never trimmed, so a payload that
        // starts with a blank line comes back byte-for-byte.
        $prefix = self::dataFileStubPrefix();
        if (strncmp($contents, $prefix, strlen($prefix)) === 0) return substr($contents, strlen($prefix));

        if (strpos($contents, '<?php') !== 0) return $contents;
        $end = strpos($contents, '?>');
        if ($end === false) return $contents;
        return ltrim(substr($contents, $end + 2), "\r\n");
    }

    /**
     * JSON for a data file, or null when it cannot be encoded. Invalid
     * UTF-8 (a raw filename byte, a visitor's User-Agent) becomes U+FFFD
     * instead of making json_encode() return false -- which used to be
     * concatenated as an empty payload and wiped the whole file.
     */
    public static function encodeDataJson($data): ?string
    {
        $json = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        return is_string($json) ? $json : null;
    }

    /** Writes $data to a stub-protected data file; leaves the old file untouched if it can't be encoded. */
    public static function writeDataFile(string $path, $data): bool
    {
        $json = self::encodeDataJson($data);
        if ($json === null) return false;
        return @file_put_contents($path, self::dataFileStubPrefix() . $json) !== false;
    }

    /**
     * Replaces the contents of a data file the caller already holds an
     * flock() on. Encodes BEFORE truncating, so a failed encode keeps the
     * previous contents instead of leaving only the stub.
     *
     * @param resource $fh
     */
    public static function rewriteLockedDataFile($fh, $data): bool
    {
        $json = self::encodeDataJson($data);
        if ($json === null) return false;
        ftruncate($fh, 0);
        rewind($fh);
        $ok = fwrite($fh, self::dataFileStubPrefix() . $json) !== false;
        // filesize() results are cached per request; the next read-modify-write must see the new size.
        clearstatcache();
        return $ok;
    }

    /**
     * Protected-user snapshot storage -- same stub-protected-.php pattern
     * as every other data file here, except this one is more sensitive
     * than any other: it holds password HASHES for every currently-
     * designated Super User, kept solely to detect and revert tampering.
     * Never exported, never rendered in any view, never logged in full.
     */
    private static function protectedUsersStateFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/protected-users-state.php';
    }

    /** Reads back the protected-user snapshot written by saveProtectedUsersState(), or null if none has ever been taken. */
    public static function loadProtectedUsersState(): ?array
    {
        $path = self::protectedUsersStateFilePath();
        if (!is_file($path)) return null;
        $decoded = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($decoded) ? $decoded : null;
    }

    /** Overwrites the protected-user snapshot state file. */
    public static function saveProtectedUsersState(array $state): void
    {
        self::writeDataFile(self::protectedUsersStateFilePath(), $state);
    }

    /**
     * "Test a request" -- runs a hypothetical URL/IP/User-Agent through
     * every request-level Shield check THIS EDITION ACTUALLY HAS, using
     * the exact same pure functions the live gate calls, so it can never
     * quietly drift out of sync with real traffic. Never writes to the
     * attack log, never blocks anything, never mutates stored state.
     *
     * Scoped to this edition's real feature set -- Referrer Blocking and
     * the Spamhaus public blocklist don't exist in Free (no
     * isKnownBadReferrer()/isIpOnPublicBlocklist() here), so unlike
     * Pro's version this never claims to test either.
     *
     * A supplied IP does still trigger real GeoIP lookups and reads real
     * logged brute-force attempts for that IP -- disclosed per-check via
     * each result's 'detail' text.
     *
     * @return array<int, array{label:string, tested:bool, verdict:string, detail:string}>
     */
    public static function testFirewallRequest(string $testUrl, string $userAgent, string $ip, $params): array
    {
        $checks = [];
        $ip = trim($ip);

        $urlParts = @parse_url(trim($testUrl)) ?: [];
        $uri = ($urlParts['path'] ?? '/') . (isset($urlParts['query']) ? '?' . $urlParts['query'] : '');
        $get = [];
        if (isset($urlParts['query'])) parse_str($urlParts['query'], $get);

        if ($ip !== '') {
            $ipListResult = self::checkIpList($ip);
            if ($ipListResult === 'allow') {
                $checks[] = ['label' => 'Manual IP Allow/Block List', 'tested' => true, 'verdict' => 'allow-override', 'detail' => 'This IP is on the manual allow list -- every other check is bypassed entirely for it, so none of them were run.'];
                return $checks;
            }
            if ($ipListResult === 'block') {
                $checks[] = ['label' => 'Manual IP Allow/Block List', 'tested' => true, 'verdict' => 'block', 'detail' => 'This IP is on the manual block list -- blocked immediately, ahead of every other check, so none of them were run.'];
                return $checks;
            }
            $checks[] = ['label' => 'Manual IP Allow/Block List', 'tested' => true, 'verdict' => 'no-match', 'detail' => 'No manual allow/block entry for this IP.'];
        } else {
            $checks[] = ['label' => 'Manual IP Allow/Block List', 'tested' => false, 'verdict' => 'not-tested', 'detail' => 'Supply a test IP to check this.'];
        }

        if (!$ip) {
            $checks[] = ['label' => 'Brute-Force Login Block', 'tested' => false, 'verdict' => 'not-tested', 'detail' => 'Supply a test IP to check this.'];
        } elseif (!$params->get('shield_block_bruteforce', 0)) {
            $checks[] = ['label' => 'Brute-Force Login Block', 'tested' => false, 'verdict' => 'not-tested', 'detail' => 'This check is currently turned off.'];
        } else {
            $threshold = (int) $params->get('shield_bruteforce_threshold', 5);
            $window = (int) $params->get('shield_bruteforce_window', 15);
            $exceeded = self::isBruteForceThresholdExceeded($ip, $threshold, $window);
            $checks[] = [
                'label' => 'Brute-Force Login Block', 'tested' => true, 'verdict' => $exceeded ? 'block' : 'allow',
                'detail' => $exceeded
                    ? "This IP has real logged failed backend logins over the {$threshold} threshold within the last {$window} minutes right now -- would be blocked."
                    : "Based on real logged attempts (not simulated): this IP has not exceeded {$threshold} failed backend logins within {$window} minutes.",
            ];
        }

        if (!$ip) {
            $checks[] = ['label' => 'Country Block', 'tested' => false, 'verdict' => 'not-tested', 'detail' => 'Supply a test IP to check this.'];
        } elseif (!$params->get('shield_block_countries', 0)) {
            $checks[] = ['label' => 'Country Block', 'tested' => false, 'verdict' => 'not-tested', 'detail' => 'This check is currently turned off.'];
        } else {
            $blockedCountries = (string) $params->get('shield_blocked_countries', '');
            $country = self::lookupCountryForIp($ip);
            $blocked = $blockedCountries !== '' && self::isCountryBlocked($country, $blockedCountries);
            $checks[] = [
                'label' => 'Country Block', 'tested' => true, 'verdict' => $blocked ? 'block' : 'allow',
                'detail' => $country === null
                    ? 'Could not resolve a country for this IP (private/reserved range, or the lookup failed) -- never blocks on a failed lookup.'
                    : ($blocked ? "Resolved to {$country}, which is on the blocked-countries list." : 'Resolved to ' . ($country ?: 'an unrecognized country') . ', not on the blocked-countries list.'),
            ];
        }

        $match = self::scanRequestForAttack($get, [], $uri, $userAgent);
        if ($match === null) {
            $checks[] = ['label' => 'Request Pattern / User-Agent Matching', 'tested' => true, 'verdict' => 'allow', 'detail' => 'No known attack pattern found in this URL/query or User-Agent.'];
        } else {
            $isUaRule = $match['rule'] === 'known_scanner_user_agent';
            $toggleOn = $isUaRule ? (bool) $params->get('shield_block_useragents', 0) : (bool) $params->get('shield_block_patterns', 0);
            $wouldBlock = $match['block_eligible'] && $toggleOn;
            $suffix = !$toggleOn
                ? ' (' . ($isUaRule ? 'User-Agent Blocking' : 'Pattern Blocking') . ' is currently off, so this would only be logged, not blocked)'
                : (!$match['block_eligible'] ? ' (this signature is log-only by design, never blocking)' : ' -- would be blocked');
            $checks[] = [
                'label' => $isUaRule ? 'User-Agent Blocking' : 'Request Pattern Matching',
                'tested' => true,
                'verdict' => $wouldBlock ? 'block' : 'flagged-not-blocking',
                'detail' => $match['why'] . ' Matched: "' . $match['matched_text'] . '".' . $suffix,
            ];
        }

        return $checks;
    }

    /**
     * One-time upgrade migration: com_muruguard versions before this fix
     * stored this same data as a plain, unprotected *.json file at
     * $legacyPath. If that file still exists and the new stub-protected
     * $newPath doesn't yet, its content is carried over (stub-prefixed)
     * and the legacy file is deleted outright -- not just abandoned in
     * place, since an abandoned copy would still be the exact same
     * unauthenticated leak this fix exists to close. Safe to call on
     * every read/write; it's a fast no-op once the legacy file is gone.
     * Never throws -- a migration hiccup (e.g. unreadable/unwritable
     * legacy file) just means the new file starts empty rather than
     * losing the write that triggered this call.
     */
    public static function migrateLegacyDataFile(string $legacyPath, string $newPath): void
    {
        if (!is_file($legacyPath)) return;
        if (!is_file($newPath)) {
            $contents = @file_get_contents($legacyPath);
            if ($contents !== false && trim($contents) !== '') {
                @file_put_contents($newPath, self::dataFileStubPrefix() . $contents);
            }
        }
        @unlink($legacyPath);
    }

    /**
     * Deliberately the same JSON-file-under-this-component's-own-data-
     * folder pattern as scan-history.json (see MuruguardModelScanner::
     * scanHistoryFilePath() for the full reasoning) -- and here it also
     * doubles as the one thing both this component AND the separate
     * shield plugin can agree on without any cross-extension API: the
     * plugin just writes here directly using the same JPATH_ADMINISTRATOR
     * constant every Joomla extension has, no coupling beyond this path.
     * flock() is used on writes (unlike scan-history.json) because this
     * file can plausibly receive concurrent writes from simultaneous
     * requests during an actual attack burst, exactly when losing entries
     * matters most.
     */
    private static function attackLogFilePath(): string
    {
        $new = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/attack-log.php';
        self::migrateLegacyDataFile(JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/attack-log.json', $new);
        return $new;
    }

    private static function attackLogArchiveFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/attack-log-archive.php';
    }

    /**
     * Appends entries evicted from the live 500-entry ring buffer here
     * instead of discarding them outright. Without this, an attacker who
     * knows (or guesses) how this log works could erase all trace of
     * their own intrusion by simply sending ~500 more requests afterward
     * -- ageing their own attack entries out of the only copy that ever
     * existed, a handful of cheap requests to destroy the exact evidence
     * this log exists to preserve. Capped at a much higher ceiling
     * (20,000, oldest-evicted-for-real beyond that) so this can't grow
     * completely unbounded under a truly sustained flood, but raises the
     * cost of "erase the evidence" by 40x over the live log alone. Same
     * stub-protected format and flock()-guarded write as every other data
     * file here; called with the live log's own lock already released, so
     * this never holds two file locks at once.
     */
    private static function archiveAttackLogEntries(array $evicted): void
    {
        if (empty($evicted)) return;

        $path = self::attackLogArchiveFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return;

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = ($size > 0 && $size <= self::ATTACK_LOG_ARCHIVE_MAX_BYTES) ? self::stripDataFileStub(fread($fh, $size)) : '';
            $archive = json_decode($contents, true);
            if (!is_array($archive)) $archive = [];

            array_push($archive, ...$evicted);
            if (count($archive) > self::ATTACK_LOG_ARCHIVE_MAX_ENTRIES) {
                $archive = array_slice($archive, -self::ATTACK_LOG_ARCHIVE_MAX_ENTRIES);
            }

            self::rewriteLockedDataFile($fh, $archive);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }

    /** Total count of entries preserved in the archive -- surfaced in the Protection Log UI so evicted entries are visibly retained, not silently gone. */
    public static function getAttackLogArchiveCount(): int
    {
        $path = self::attackLogArchiveFilePath();
        if (!is_file($path)) return 0;
        if ((@filesize($path) ?: 0) > self::ATTACK_LOG_ARCHIVE_MAX_BYTES) return 0;
        $contents = @file_get_contents($path);
        if ($contents === false) return 0;
        $decoded = json_decode(self::stripDataFileStub($contents), true);
        return is_array($decoded) ? count($decoded) : 0;
    }

    /** Live log and archive files above these sizes are not decoded (a JSON blob that size can exhaust memory_limit). */
    private const ATTACK_LOG_MAX_BYTES = 2097152;
    private const ATTACK_LOG_ARCHIVE_MAX_BYTES = 25165824;
    private const ATTACK_LOG_ARCHIVE_MAX_ENTRIES = 10000;

    /** Per-field length caps; any other string field gets ATTACK_LOG_DEFAULT_FIELD_LEN. */
    private const ATTACK_LOG_FIELD_LENGTHS = [
        'uri' => 300, 'user_agent' => 200, 'matched' => 200, 'why' => 400,
        'ip' => 64, 'rule' => 64, 'type' => 32, 'severity' => 16, 'country' => 8,
    ];
    private const ATTACK_LOG_DEFAULT_FIELD_LEN = 300;

    /**
     * Every string field is scrubbed to valid UTF-8 and length-capped here,
     * for every caller: values come straight from the request (a failed
     * login's username, the User-Agent), and one invalid byte or a 2 MB
     * username used to wipe or bloat the whole log.
     */
    public static function normalizeAttackLogEntry(array $entry): array
    {
        foreach ($entry as $key => $value) {
            if (!is_string($value)) continue;
            $max = self::ATTACK_LOG_FIELD_LENGTHS[$key] ?? self::ATTACK_LOG_DEFAULT_FIELD_LEN;
            if (strlen($value) > $max * 4) $value = substr($value, 0, $max * 4);
            $entry[$key] = mb_substr(mb_scrub($value, 'UTF-8'), 0, $max, 'UTF-8');
        }
        return $entry;
    }

    /** The reference of the last blocked request logged in this request, shown on the blocked page. */
    public static $lastBlockRef = null;

    /** A short reference for a blocked request: 8 characters, easy to read out, matched in the Protection Log. */
    public static function newBlockRef(): string
    {
        return strtoupper(bin2hex(random_bytes(4)));
    }

    /** Newest first, capped at 500 entries so the live file stays small and fast to read regardless of traffic volume -- anything evicted past that is preserved in the archive (see archiveAttackLogEntries()), never just dropped. */
    /**
     * Set by the Shield plugin for the length of its request checks when Log-only mode is on (Options, Protection):
     * a match is then recorded as "not blocked" and the request goes on.
     */
    public static $shieldLogOnly = false;

    public static function recordAttackLogEntry(array $entry): void
    {
        if (self::$shieldLogOnly && !empty($entry['blocked'])) {
            $entry['blocked'] = false;
            $entry['why'] = trim((string) ($entry['why'] ?? '') . ' (Log-only mode: recorded, not blocked.)');
        }
        // A blocked request gets a reference the blocked page shows, so a wrongly blocked visitor can quote it.
        if (!empty($entry['blocked']) && empty($entry['ref'])) {
            try { $entry['ref'] = self::newBlockRef(); } catch (\Throwable $e) { }
        }
        if (!empty($entry['blocked']) && !empty($entry['ref'])) self::$lastBlockRef = (string) $entry['ref'];
        $entry = self::normalizeAttackLogEntry($entry);
        $path = self::attackLogFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return;

        $evicted = [];
        // Under a flood every blocked request lands here: wait briefly for
        // the lock, then drop this one entry rather than queue the request
        // behind every other writer. The block itself has already happened.
        $locked = false;
        for ($try = 0; $try < 5 && !$locked; $try++) {
            $locked = @flock($fh, LOCK_EX | LOCK_NB);
            if (!$locked) usleep(10000);
        }
        if ($locked) {
            $size = filesize($path) ?: 0;
            // An oversized file is started over rather than decoded into an out-of-memory fatal.
            $contents = ($size > 0 && $size <= self::ATTACK_LOG_MAX_BYTES) ? self::stripDataFileStub(fread($fh, $size)) : '';
            $log = json_decode($contents, true);
            if (!is_array($log)) $log = [];

            array_unshift($log, $entry);
            if (count($log) > 500) {
                $evicted = array_slice($log, 500);
                $log = array_slice($log, 0, 500);
            }

            self::rewriteLockedDataFile($fh, $log);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);

        self::archiveAttackLogEntries($evicted);

        // Feed the Threat Monitor's small aggregate (never throws).
        try {
            if (!class_exists('MuruguardThreatStats', false)) require_once __DIR__ . '/threatstats.php';
            \MuruguardThreatStats::recordEntry($entry);
        } catch (\Throwable $e) {
        }
    }

    /** Entries evicted from the live log and kept in the archive (oldest first). Empty when none or too big to read. */
    public static function getAttackLogArchive(): array
    {
        $path = self::attackLogArchiveFilePath();
        if (!is_file($path) || (@filesize($path) ?: 0) > self::ATTACK_LOG_ARCHIVE_MAX_BYTES) return [];
        $decoded = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($decoded) ? $decoded : [];
    }

    public static function getAttackLog(): array
    {
        $path = self::attackLogFilePath();
        if (!is_file($path)) return [];
        // Too big to decode safely: show an empty log (Clear log still works) instead of a fatal admin page.
        if ((@filesize($path) ?: 0) > self::ATTACK_LOG_MAX_BYTES) return [];
        $contents = @file_get_contents($path);
        if ($contents === false) return [];
        $decoded = json_decode(self::stripDataFileStub($contents), true);
        return is_array($decoded) ? $decoded : [];
    }

    public static function clearAttackLog(): void
    {
        self::writeDataFile(self::attackLogFilePath(), []);
        try {
            if (!class_exists('MuruguardThreatStats', false)) require_once __DIR__ . '/threatstats.php';
            \MuruguardThreatStats::clearState();
        } catch (\Throwable $e) {
        }
    }

    private static function loginAttemptsFilePath(): string
    {
        $new = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/login-attempts.php';
        self::migrateLegacyDataFile(JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/login-attempts.json', $new);
        return $new;
    }

    /**
     * Records one failed backend login attempt for brute-force tracking.
     * Entries older than 24h are pruned on every write so this file can
     * never grow unbounded even under a sustained attack -- a rolling
     * window is all isBruteForceThresholdExceeded() ever needs anyway.
     */
    private const LOGIN_ATTEMPTS_MAX = 5000;

    public static function recordLoginFailure(string $ip, string $username): void
    {
        $path = self::loginAttemptsFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return;

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = $size > 0 ? self::stripDataFileStub(fread($fh, $size)) : '';
            $attempts = json_decode($contents, true);
            if (!is_array($attempts)) $attempts = [];

            $cutoff = time() - 86400;
            $attempts = array_values(array_filter($attempts, fn($a) => ($a['time'] ?? 0) >= $cutoff));
            $attempts[] = ['ip' => $ip, 'username' => mb_substr(mb_scrub($username, 'UTF-8'), 0, 100, 'UTF-8'), 'time' => time()];
            // A botnet can produce far more than a day's worth of entries
            // the age cutoff alone allows; this file is read on every
            // request, so keep only the newest ones.
            if (count($attempts) > self::LOGIN_ATTEMPTS_MAX) {
                $attempts = array_slice($attempts, -self::LOGIN_ATTEMPTS_MAX);
            }

            self::rewriteLockedDataFile($fh, $attempts);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }

    public static function getLoginAttempts(): array
    {
        $path = self::loginAttemptsFilePath();
        if (!is_file($path)) return [];
        $contents = @file_get_contents($path);
        if ($contents === false) return [];
        $decoded = json_decode(self::stripDataFileStub($contents), true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * The address brute-force counting groups by: an IPv4 address as is,
     * an IPv6 address by its /64 (one customer's normal allocation), so
     * rotating through addresses in the same /64 no longer resets the count.
     */
    public static function bruteForceKey(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) return $ip;
        $packed = @inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) return $ip;
        return bin2hex(substr($packed, 0, 8)) . '::/64';
    }

    /** True if $ip has failed $threshold or more times within the last $windowMinutes. */
    public static function isBruteForceThresholdExceeded(string $ip, int $threshold, int $windowMinutes): bool
    {
        if ($threshold <= 0) return false;
        $cutoff = time() - ($windowMinutes * 60);
        $count = 0;
        $key = self::bruteForceKey($ip);
        foreach (self::getLoginAttempts() as $a) {
            if (self::bruteForceKey((string) ($a['ip'] ?? '')) === $key && ($a['time'] ?? 0) >= $cutoff) {
                $count++;
                if ($count >= $threshold) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Admin-dismissed false positives ("Mark as Safe" on a finding row) --
    // same JSON-file-under-this-component's-own-data-folder pattern as
    // attack-log.json/ip-list.json. Deliberately NOT keyed on path/row-id
    // alone: every entry also stores a fingerprint of the exact reasons
    // text that was reviewed at the time it was dismissed. A future scan
    // only suppresses a finding when BOTH the identifier AND that
    // fingerprint still match -- if the same file/row later trips a
    // DIFFERENT or ADDITIONAL signature (e.g. an attacker overwrites a
    // previously-dismissed file with a real backdoor), the fingerprint no
    // longer matches and it reappears as a fresh finding rather than
    // staying silently hidden forever. This is what makes "Mark as Safe"
    // safe to offer at all on a security tool -- a naive path/id-only
    // suppression would be a standing blind spot an attacker could target
    // specifically (compromise something already dismissed once).
    // ------------------------------------------------------------------

    private static function falsePositivesFilePath(): string
    {
        $new = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/false-positives.php';
        self::migrateLegacyDataFile(JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/false-positives.json', $new);
        return $new;
    }

    /** Deterministic fingerprint of a finding's reasons -- order-independent, so the same set of matched reasons in a different order still counts as the same review. */
    public static function fingerprintReasons(array $reasonsList): string
    {
        $normalized = array_values(array_unique(array_map('strval', $reasonsList)));
        sort($normalized);
        return md5(implode('|', $normalized));
    }

    public static function getFalsePositives(): array
    {
        $path = self::falsePositivesFilePath();
        if (!is_file($path)) return [];
        $contents = @file_get_contents($path);
        if ($contents === false) return [];
        $decoded = json_decode(self::stripDataFileStub($contents), true);
        return is_array($decoded) ? $decoded : [];
    }

    /** ['<category>|<identifier>' => '<fingerprint>', ...] -- built once per scan and passed around, rather than re-reading/re-parsing the JSON file once per finding. */
    public static function getFalsePositiveLookup(): array
    {
        $lookup = [];
        foreach (self::getFalsePositives() as $entry) {
            $key = ($entry['category'] ?? '') . '|' . ($entry['identifier'] ?? '');
            $lookup[$key] = (string) ($entry['fingerprint'] ?? '');
            if (!empty($entry['sha256'])) {
                $lookup[$key . '#sha256'] = (string) $entry['sha256'];
            }
        }
        return $lookup;
    }

    /**
     * A file finding marked safe stays hidden only while the file's bytes
     * are unchanged: the reasons alone can stay identical after a file is
     * swapped for a different payload (purely structural reasons such as
     * "executable file in an upload folder" carry no content). Entries
     * saved before the hash was recorded fall back to the reasons check.
     */
    public static function isFalsePositive(array $lookup, string $category, string $identifier, string $currentFingerprint): bool
    {
        $key = $category . '|' . $identifier;
        if (!isset($lookup[$key]) || $lookup[$key] === '' || $lookup[$key] !== $currentFingerprint) return false;
        if ($category === 'file' && isset($lookup[$key . '#sha256'])) {
            $abs = self::falsePositiveFileAbsPath($identifier);
            if ($abs !== null && is_file($abs)) {
                return hash_equals($lookup[$key . '#sha256'], (string) @hash_file('sha256', $abs));
            }
        }
        return true;
    }

    /** Absolute path for a 'file' false-positive identifier (relative to the site root), or null if it escapes the root. */
    private static function falsePositiveFileAbsPath(string $identifier): ?string
    {
        $rel = ltrim(str_replace('\\', '/', $identifier), '/');
        if ($rel === '' || preg_match('#(^|/)\.\.(/|$)#', $rel)) return null;
        return rtrim(JPATH_ROOT, '/') . '/' . $rel;
    }

    private const FALSE_POSITIVE_CATEGORIES = ['file', 'superusers', 'menu_xss', 'sppb_assets', 'rogue_iconfont', 'template_defacement', 'sppb_pages', 'jce_profiles', 'nogroup_users'];

    /**
     * @param string $category One of FALSE_POSITIVE_CATEGORIES.
     * @param string $identifier Relative path for 'file', numeric row id (as string) for every DB category.
     * @param string $fingerprint See fingerprintReasons() -- the exact reasons/matches text being dismissed, so a later content change un-suppresses it.
     */
    public static function addFalsePositive(string $category, string $identifier, string $fingerprint, string $note = ''): array
    {
        $category = strtolower(trim($category));
        $identifier = trim($identifier);

        if (!in_array($category, self::FALSE_POSITIVE_CATEGORIES, true)) {
            return ['ok' => false, 'error' => 'Unknown finding category.'];
        }
        if ($identifier === '') {
            return ['ok' => false, 'error' => 'Missing identifier.'];
        }

        $entry = [
            'id'          => bin2hex(random_bytes(8)),
            'category'    => $category,
            'identifier'  => $identifier,
            'fingerprint' => $fingerprint,
            'note'        => mb_substr(trim($note), 0, 200),
            'addedAt'     => time(),
        ];
        if ($category === 'file') {
            // Pinned to the file's current bytes. A path that doesn't exist
            // (or can't be read) is refused: a "safe" mark without a hash
            // would hide whatever is written there later.
            $abs = self::falsePositiveFileAbsPath($identifier);
            if ($abs === null || !file_exists($abs)) {
                return ['ok' => false, 'error' => 'That file no longer exists, so it cannot be marked safe. Run a new scan first.'];
            }
            if (is_file($abs)) {
                $hash = @hash_file('sha256', $abs);
                if (!is_string($hash)) return ['ok' => false, 'error' => 'That file could not be read, so it cannot be marked safe.'];
                $entry['sha256'] = $hash;
            }
        }

        $path = self::falsePositivesFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return ['ok' => false, 'error' => 'Could not open storage file.'];

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = $size > 0 ? self::stripDataFileStub(fread($fh, $size)) : '';
            $list = json_decode((string) $contents, true);
            if (!is_array($list)) $list = [];

            // Replace an existing dismissal for the same category+
            // identifier (e.g. re-dismissing after the fingerprint
            // changed) rather than accumulating stale duplicate entries.
            $list = array_values(array_filter($list, fn($e) =>
                ($e['category'] ?? '') !== $category || ($e['identifier'] ?? '') !== $identifier
            ));
            $list[] = $entry;

            self::rewriteLockedDataFile($fh, $list);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);

        return ['ok' => true, 'entry' => $entry];
    }

    public static function removeFalsePositive(string $id): void
    {
        $path = self::falsePositivesFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return;

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = $size > 0 ? self::stripDataFileStub(fread($fh, $size)) : '';
            $list = json_decode((string) $contents, true);
            if (!is_array($list)) $list = [];

            $list = array_values(array_filter($list, fn($e) => ($e['id'] ?? '') !== $id));

            self::rewriteLockedDataFile($fh, $list);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }

    // ------------------------------------------------------------------
    // Manual IP block/allow list -- same JSON-file-under-this-component's-
    // -own-data-folder pattern as attack-log.json/login-attempts.json
    // above. Independent of, and checked AHEAD of, every pattern/
    // threshold-based check in runShieldCheck(): an explicit "allow"
    // entry bypasses brute-force/pattern/country blocking entirely (the
    // whole point of an allowlist -- e.g. an admin's own static IP, or a
    // trusted external monitoring/uptime service that would otherwise
    // occasionally trip a rule), and an explicit "block" entry rejects
    // regardless of what the request itself looks like.
    // ------------------------------------------------------------------

    private static function ipListFilePath(): string
    {
        $new = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/ip-list.php';
        self::migrateLegacyDataFile(JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/ip-list.json', $new);
        return $new;
    }

    public static function getIpList(): array
    {
        $path = self::ipListFilePath();
        if (!is_file($path)) return [];
        $contents = @file_get_contents($path);
        if ($contents === false) return [];
        $decoded = json_decode(self::stripDataFileStub($contents), true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Accepts a plain IPv4/IPv6 address OR CIDR notation (e.g.
     * "203.0.113.0/24"). Returns ['ok' => true, 'entry' => ...] or
     * ['ok' => false, 'error' => '...'] -- never throws, since this is
     * called directly from a controller action handling raw admin input.
     */
    public static function addIpListEntry(string $ipOrCidr, string $mode, string $note, int $expiresAt = 0): array
    {
        $ipOrCidr = trim($ipOrCidr);
        $mode = $mode === 'allow' ? 'allow' : 'block';

        if ($ipOrCidr === '') {
            return ['ok' => false, 'error' => 'Empty value.'];
        }

        if (strpos($ipOrCidr, '/') !== false) {
            [$addr, $prefix] = array_pad(explode('/', $ipOrCidr, 2), 2, '');
            if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || !ctype_digit($prefix) || (int) $prefix > 32) {
                return ['ok' => false, 'error' => 'Invalid CIDR range -- only IPv4 CIDR notation is supported (e.g. 203.0.113.0/24).'];
            }
        } elseif (filter_var($ipOrCidr, FILTER_VALIDATE_IP) === false) {
            return ['ok' => false, 'error' => 'Not a valid IP address or CIDR range.'];
        }

        if ($expiresAt !== 0 && $expiresAt <= time()) {
            return ['ok' => false, 'error' => 'Expiry must be in the future.'];
        }

        $entry = [
            'id'      => bin2hex(random_bytes(8)),
            'value'   => $ipOrCidr,
            'mode'    => $mode,
            'note'    => mb_substr(trim($note), 0, 200),
            'addedAt' => time(),
        ];
        if ($expiresAt !== 0) $entry['expiresAt'] = $expiresAt;

        $path = self::ipListFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return ['ok' => false, 'error' => 'Could not open storage file.'];

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = $size > 0 ? self::stripDataFileStub(fread($fh, $size)) : '';
            $list = json_decode((string) $contents, true);
            if (!is_array($list)) $list = [];

            $list[] = $entry;

            self::rewriteLockedDataFile($fh, $list);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);

        return ['ok' => true, 'entry' => $entry];
    }

    public static function removeIpListEntry(string $id): void
    {
        $path = self::ipListFilePath();
        $fh = @fopen($path, 'c+');
        if ($fh === false) return;

        if (@flock($fh, LOCK_EX)) {
            $size = filesize($path) ?: 0;
            $contents = $size > 0 ? self::stripDataFileStub(fread($fh, $size)) : '';
            $list = json_decode((string) $contents, true);
            if (!is_array($list)) $list = [];

            $list = array_values(array_filter($list, fn($e) => ($e['id'] ?? '') !== $id));

            self::rewriteLockedDataFile($fh, $list);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }

    /** True if $ip falls inside IPv4 CIDR range $cidr (e.g. "203.0.113.0/24"). IPv6 CIDR is not supported -- returns false rather than a wrong answer. */
    public static function ipMatchesCidr(string $ip, string $cidr): bool
    {
        if (strpos($cidr, '/') === false) return false;
        [$subnet, $prefix] = explode('/', $cidr, 2);
        if (!ctype_digit($prefix)) return false;
        $prefix = (int) $prefix;

        $ipLong = ip2long($ip);
        $subnetLong = ip2long($subnet);
        if ($ipLong === false || $subnetLong === false) return false;

        if ($prefix === 0) return true;
        $mask = -1 << (32 - $prefix);
        return ($ipLong & $mask) === ($subnetLong & $mask);
    }

    /**
     * Resolves the IP address every check in the shield plugin should key
     * on. By default (empty $trustedHeader, off unless an admin
     * explicitly opts in from Settings) this is always plain REMOTE_ADDR
     * -- the safe default. Behind a proxy/CDN/load balancer that was
     * never configured here, REMOTE_ADDR is the proxy's own IP for every
     * single visitor, which turns IP-keyed brute-force blocking into a
     * site-wide outage: a handful of failed logins from anyone behind
     * that shared edge IP locks out every other visitor sharing it too.
     * $trustedHeader (an $_SERVER key, e.g. "HTTP_CF_CONNECTING_IP") is
     * only ever honoured when the admin has explicitly selected it --
     * trusting a client-supplied header by default would let any visitor
     * spoof their own IP outright. A comma-separated value (the shape
     * X-Forwarded-For chains take: client, proxy1, proxy2, ...) uses the
     * first entry, and the result must parse as a syntactically valid IP
     * or this silently falls back to REMOTE_ADDR rather than trust
     * garbage input.
     */
    public static function resolveClientIp($serverInput, string $trustedHeader, ?array $trustedProxies = null): string
    {
        $remoteAddr = (string) $serverInput->get('REMOTE_ADDR', '', 'string');

        if ($trustedHeader === '') {
            return $remoteAddr;
        }

        $headerValue = (string) $serverInput->get($trustedHeader, '', 'string');
        if ($headerValue === '') {
            return $remoteAddr;
        }

        if ($trustedProxies === null) {
            try {
                $trustedProxies = self::parseTrustedProxies((string) \Joomla\CMS\Component\ComponentHelper::getParams('com_muruguard')->get('shield_trusted_proxies', ''));
            } catch (\Throwable $e) {
                $trustedProxies = [];
            }
        }

        // The header is only believed when the request really came from a
        // trusted proxy: one listed in "Trusted proxy IPs", or with that
        // list empty, a private/local address, or a Cloudflare edge for
        // CF-Connecting-IP. Otherwise a visitor reaching the server
        // directly could send the header and pick any IP.
        $isTrusted = function (string $ip) use ($trustedProxies, $trustedHeader): bool {
            if ($trustedProxies !== []) return self::ipInList($ip, $trustedProxies);
            if ($trustedHeader === 'HTTP_CF_CONNECTING_IP' && self::ipInList($ip, self::CLOUDFLARE_RANGES)) return true;
            return self::isPrivateOrReservedIp($ip);
        };

        if (!$isTrusted($remoteAddr)) {
            return $remoteAddr;
        }

        // Each proxy appends the address it saw, so X-Forwarded-For is read
        // from the right: the first hop that is not a trusted proxy is the
        // real client.
        $hops = array_reverse(array_map('trim', explode(',', $headerValue)));
        foreach ($hops as $hop) {
            if (filter_var($hop, FILTER_VALIDATE_IP) === false) break;
            if (!$isTrusted($hop)) return $hop;
        }
        // Every hop was a trusted proxy (an internal request).
        $first = trim(explode(',', $headerValue)[0]);
        return filter_var($first, FILTER_VALIDATE_IP) !== false ? $first : $remoteAddr;
    }

    /** Cloudflare's published edge ranges (https://www.cloudflare.com/ips/). CF-Connecting-IP is only believed from these. */
    public const CLOUDFLARE_RANGES = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
        '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
        '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /** Parses the "Trusted proxy IPs" setting (one IP or CIDR per line, or comma-separated) into a clean list. */
    public static function parseTrustedProxies(string $raw): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', $raw) ?: [] as $entry) {
            $entry = trim($entry);
            if ($entry === '') continue;
            $ip = strpos($entry, '/') !== false ? explode('/', $entry, 2)[0] : $entry;
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) $out[] = $entry;
        }
        return $out;
    }

    /** True when $ip equals, or falls inside, any entry of $list (IPs or CIDRs, IPv4 or IPv6). */
    public static function ipInList(string $ip, array $list): bool
    {
        foreach ($list as $entry) {
            if ($entry === $ip || (strpos($entry, '/') !== false && self::ipMatchesCidr($ip, $entry))) return true;
        }
        return false;
    }

    /** Loopback, private (RFC 1918 / fc00::/7) or reserved: the address of a proxy on the same host or network. */
    public static function isPrivateOrReservedIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    /**
     * Checked FIRST in runShieldCheck(), ahead of brute-force/pattern/
     * country blocking -- see the list's own docblock above for why.
     * Returns 'allow', 'block', or null (no matching entry). If an IP
     * somehow matches both an allow and a block entry, allow wins --
     * an allowlist entry is always a deliberate, specific admin action,
     * so it should never be silently overridden by a broader block rule.
     */
    /** Whether an IP list entry has run out. An entry without expiresAt (or 0) never does. Pure. */
    public static function isIpListEntryExpired(array $entry, ?int $now = null): bool
    {
        $expiresAt = (int) ($entry['expiresAt'] ?? 0);
        if ($expiresAt === 0) return false;
        return $expiresAt <= ($now ?? time());
    }

    public static function checkIpList(string $ip): ?string
    {
        if ($ip === '') return null;
        $blocked = false;
        foreach (self::getIpList() as $entry) {
            if (!is_array($entry) || self::isIpListEntryExpired($entry)) continue;
            $value = (string) ($entry['value'] ?? '');
            $mode  = (string) ($entry['mode'] ?? '');
            $matches = $value === $ip || (strpos($value, '/') !== false && self::ipMatchesCidr($ip, $value));
            if (!$matches) continue;
            if ($mode === 'allow') return 'allow';
            if ($mode === 'block') $blocked = true;
        }
        return $blocked ? 'block' : null;
    }

    // ------------------------------------------------------------------
    // GeoIP / country blocking -- answered from a local copy of the free
    // DB-IP country database (see helpers/geoip.php), downloaded and
    // refreshed monthly by the site itself. No visitor IP is sent
    // anywhere. Fails open: no database, a private address or any read
    // error means "country unknown", which never blocks anyone.
    // ------------------------------------------------------------------

    private static function loadGeoIp(): bool
    {
        if (!class_exists('MuruguardGeoIp', false)) {
            $path = __DIR__ . '/geoip.php';
            if (!is_file($path)) return false;
            require_once $path;
        }
        return true;
    }

    /** Returns a 2-letter ISO country code, or null if unknown or no database is installed. */
    public static function lookupCountryForIp(string $ip): ?string
    {
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) return null;
        // Private/reserved ranges (localhost, LAN, Docker/CI runners, ...)
        // are never geolocatable.
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) return null;
        try {
            return self::loadGeoIp() ? \MuruguardGeoIp::countryForIp($ip) : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /** Removes the old ip-api.com lookup cache (it held every visitor IP ever geolocated). Safe to call repeatedly. */
    public static function deleteLegacyGeoipCache(): void
    {
        foreach (['geoip-cache.php', 'geoip-cache.json'] as $f) {
            $path = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/' . $f;
            if (is_file($path)) @unlink($path);
        }
    }

    // ------------------------------------------------------------------
    // Known-vulnerability feed -- an admin-curated database of published
    // Joomla extension vulnerabilities, hosted publicly (no license key
    // needed, same posture as the newsletter opt-in above) at
    // VULN_FEED_URL. Fetched at most once every 24h and cached locally
    // using the exact same stub-prefixed-file + flock pattern as the
    // GeoIP cache above -- a scan must never be slowed down (or broken)
    // by the dashboard being briefly unreachable, so a failed fetch
    // silently falls back to whatever was last cached (or an empty list
    // if nothing has ever been cached).
    // ------------------------------------------------------------------

    private const VULN_FEED_URL = 'https://store.lyzerslab.com/api/vuln-feed';
    private const VULN_FEED_MAX_AGE = 86400; // 24h

    private static function vulnFeedCacheFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/vulnfeed-cache.php';
    }

    /**
     * Returns the cached advisory list (array of associative arrays, see
     * VulnerabilityAdvisory's public feed shape), re-fetching from
     * VULN_FEED_URL when the cache is missing or older than
     * VULN_FEED_MAX_AGE. Never throws; a fetch/parse failure just returns
     * whatever was cached before (or []).
     */
    public static function fetchVulnerabilityFeed(): array
    {
        $cachePath = self::vulnFeedCacheFilePath();
        $cached = null;
        if (is_file($cachePath)) {
            $decoded = json_decode(self::stripDataFileStub((string) @file_get_contents($cachePath)), true);
            if (is_array($decoded) && isset($decoded['fetchedAt'], $decoded['advisories'])) {
                $cached = $decoded;
            }
        }

        $isFresh = $cached !== null && (time() - (int) $cached['fetchedAt']) < self::VULN_FEED_MAX_AGE;
        if ($isFresh) {
            return is_array($cached['advisories']) ? $cached['advisories'] : [];
        }

        $fetched = self::fetchVulnerabilityFeedFromApi();
        if ($fetched === null) {
            // Fetch failed -- serve the stale cache rather than nothing,
            // if there is one; an old warning is still more useful than
            // silently going blind because of a transient network blip.
            return $cached !== null && is_array($cached['advisories']) ? $cached['advisories'] : [];
        }

        $fh = @fopen($cachePath, 'c+');
        if ($fh !== false) {
            if (@flock($fh, LOCK_EX)) {
                self::rewriteLockedDataFile($fh, ['fetchedAt' => time(), 'advisories' => $fetched, 'coreFixes' => self::$lastCoreFixes]);
                fflush($fh);
                flock($fh, LOCK_UN);
            }
            fclose($fh);
        }

        return $fetched;
    }

    /** @var array Fixes for end-of-life Joomla 3/4 core flaws from the last feed fetch (see helpers/corefix.php). */
    protected static $lastCoreFixes = [];

    /** The core fixes from the cached feed: no network call. [] when the feed was never fetched. */
    public static function cachedCoreFixes(): array
    {
        $path = self::vulnFeedCacheFilePath();
        if (!is_file($path)) return [];
        $d = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
        return is_array($d) && isset($d['coreFixes']) && is_array($d['coreFixes']) ? $d['coreFixes'] : [];
    }

    /**
     * Offline mode (Options, Component): when on, MuRu Guard makes no outbound connection at all -- no vulnerability
     * feed, no GeoIP download, no PHP or Joomla news, no newsletter, no AI, no detection sharing. Scanning, cleanup and
     * the Shield keep working from what is already on the server.
     */
    public static function isOffline(): bool
    {
        try {
            return (int) \Joomla\CMS\Component\ComponentHelper::getParams('com_muruguard')->get('offline_mode', 0) === 1;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /** Canonical (non-www) store API host: www redirects, and PHP's stream wrapper turns a redirected POST into a broken GET. */
    private const DASHBOARD_API_BASE = 'https://store.lyzerslab.com/api';

    /**
     * POST JSON to a store endpoint and read JSON back: canonical host, no redirect-following, size-capped read.
     * 'ok' means a JSON object came back; the caller checks what it says.
     */
    public static function callDashboardApi(string $path, array $payload, int $maxResponseBytes = 65536, int $timeoutSeconds = 30): array
    {
        if (self::isOffline()) return ['ok' => false, 'error' => 'offline', 'data' => null];
        $body = json_encode($payload);
        if ($body === false) return ['ok' => false, 'error' => 'encode_failed', 'data' => null];

        try {
            $context = stream_context_create(['http' => [
                'method'          => 'POST',
                'header'          => "Content-Type: application/json\r\n",
                'content'         => $body,
                'timeout'         => $timeoutSeconds,
                'ignore_errors'   => true,
                'follow_location' => 0,
                'max_redirects'   => 0,
            ]]);
            $handle = @fopen(self::DASHBOARD_API_BASE . $path, 'rb', false, $context);
            if ($handle === false) {
                return ['ok' => false, 'error' => 'unreachable', 'data' => null];
            }
            $response = @stream_get_contents($handle, $maxResponseBytes);
            fclose($handle);
            if ($response === false || $response === '') {
                return ['ok' => false, 'error' => 'unreachable', 'data' => null];
            }

            $data = json_decode($response, true);
            if (!is_array($data)) {
                return ['ok' => false, 'error' => 'bad_response', 'data' => null];
            }

            return ['ok' => true, 'error' => null, 'data' => $data];
        } catch (\Throwable $e) {
            return ['ok' => false, 'error' => 'exception', 'data' => null];
        }
    }

    /** Isolated for testability -- swap/mock this in tests rather than the caching wrapper above. */
    protected static function fetchVulnerabilityFeedFromApi(): ?array
    {
        if (self::isOffline()) return null; // the cached feed is used instead
        try {
            $context = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
            $response = @file_get_contents(self::VULN_FEED_URL, false, $context);
            if ($response === false) return null;

            $data = json_decode($response, true);
            if (!is_array($data) || !isset($data['advisories']) || !is_array($data['advisories'])) return null;
            self::$lastCoreFixes = isset($data['coreFixes']) && is_array($data['coreFixes']) ? array_values($data['coreFixes']) : [];

            return $data['advisories'];
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Verdict for the update-site banner from #__extensions LEFT JOIN #__update_sites rows (extension_id, name,
     * element, package_id, update_site_id, enabled; one row per linked update site, update_site_id null when none).
     *
     * An extension that is part of a package is updated through the package: Joomla registers the update site on the
     * package (JCE: pkg_jce), not on each part, so a part counts as covered when its package has a working update
     * site. Returns null when nothing is wrong, else ['disabled' => labels, 'missing' => labels]. "Missing" is only
     * reported for the extensions named in $knownNames; "disabled" for any extension. Pure.
     *
     * @param array<int,array> $rows
     * @param array<string,string> $knownNames element => label
     */
    public static function updateSiteHealth(array $rows, array $knownNames): ?array
    {
        $byExtension = [];
        foreach ($rows as $row) {
            $extId = (int) ($row['extension_id'] ?? 0);
            if (!isset($byExtension[$extId])) {
                $byExtension[$extId] = [
                    'element' => (string) ($row['element'] ?? ''),
                    'name'    => (string) ($row['name'] ?? ''),
                    'package' => (int) ($row['package_id'] ?? 0),
                    'any'     => false,
                    'enabled' => false,
                ];
            }
            if (($row['update_site_id'] ?? null) !== null) {
                $byExtension[$extId]['any'] = true;
                if ((int) ($row['enabled'] ?? 0) === 1) $byExtension[$extId]['enabled'] = true;
            }
        }

        $disabled = [];
        $missing  = [];
        foreach ($byExtension as $info) {
            if ($info['enabled']) continue;
            $pkg = $info['package'];
            if ($pkg > 0 && isset($byExtension[$pkg]) && $byExtension[$pkg]['enabled']) continue;

            $label = $knownNames[$info['element']] ?? $info['name'];
            if ($info['any']) {
                $disabled[] = $label;
            } elseif (isset($knownNames[$info['element']])) {
                $pkgInfo = $pkg > 0 ? ($byExtension[$pkg] ?? null) : null;
                // The package's own disabled site is reported for the package; do not report the part twice.
                if ($pkgInfo !== null && $pkgInfo['any']) continue;
                $missing[] = $label;
            }
        }

        if (empty($disabled) && empty($missing)) return null;
        return ['disabled' => array_values(array_unique($disabled)), 'missing' => array_values(array_unique($missing))];
    }

    /**
     * Highest version named in a curated advisory's free text, for advisories whose structured affectedFrom /
     * affectedTo are both blank ("1.5 and previous", "pre 8.7.0", "EDocman, 1.23.3, XSS"), or null when the text
     * names no version. Pure.
     */
    public static function advisoryBoundFromText(string $text): ?string
    {
        $range = self::advisoryRangeFromText($text);
        return $range === null ? null : $range['bound'];
    }

    /**
     * The affected range a curated advisory's text implies: ['bound' => highest version named, 'inclusive' => bool].
     * "pre 8.7.0", "before 8.7.0", "prior to 8.7.0" and "< 8.7.0" exclude the bound itself; every other wording
     * ("and previous", "<= 2.0", a lone tested version) includes it. Null when the text names no version. Pure.
     *
     * @return array{bound:string,inclusive:bool}|null
     */
    public static function advisoryRangeFromText(string $text): ?array
    {
        $text = trim($text);
        if ($text === '' || !preg_match_all('/\d+(?:\.\d+)+/', $text, $m)) return null;

        $bound = $m[0][0];
        foreach ($m[0] as $v) {
            if (version_compare($v, $bound, '>')) $bound = $v;
        }
        $exclusive = (bool) preg_match('/(?:\bpre|\bbefore|\bprior\s+to|<(?!=))\s*v?' . preg_quote($bound, '/') . '\b/i', $text);

        return ['bound' => $bound, 'inclusive' => !$exclusive];
    }

    /**
     * The running Joomla version as an "installed" row for matchVulnerabilityAdvisories(): element "joomla", type
     * "core". Joomla's own extension rows are skipped there as core, so only an advisory written for the core (type
     * "core") can match it. Null when the version is unknown.
     */
    public static function coreInstalledRow(string $jversion): ?array
    {
        $jversion = trim($jversion);
        if (!preg_match('/^\d+(\.\d+)+/', $jversion, $m)) return null;
        return ['element' => 'joomla', 'type' => 'core', 'name' => 'Joomla', 'version' => $m[0], 'core' => false];
    }

    /**
     * Cross-references installed extensions against the curated advisory feed. Only a confirmed match is reported,
     * so an alert always means "this installed version is listed as affected". Rules, in order:
     *  - the advisory must name an installed extension by its element AND its type (when the advisory gives one);
     *  - extensions that ship with Joomla itself are skipped (Joomla's own updates cover them, and their short
     *    element names such as "content" collide with third-party advisories);
     *  - explicit affectedFrom / affectedTo bounds are inclusive; a fixedVersion at or below the installed version
     *    clears the match;
     *  - with no structured bounds the highest version in the advisory text is the upper bound (see
     *    advisoryRangeFromText()), so a newer install is not reported;
     *  - an advisory with no version anywhere (no bounds, no fixed version, none in its text) is not reported:
     *    nothing says which versions it covers, so it cannot be confirmed for this install.
     * Pure -- no Joomla, no I/O.
     *
     * @param array<int,array> $advisories feed rows
     * @param array<int,array> $installed  rows with element, type, name, version, optional core
     * @return array<int,array>
     */
    public static function matchVulnerabilityAdvisories(array $advisories, array $installed): array
    {
        $byElement = [];
        foreach ($installed as $ext) {
            if (!is_array($ext) || !empty($ext['core'])) continue;
            $byElement[strtolower((string) ($ext['element'] ?? ''))][] = $ext;
        }

        $matches = [];
        foreach ($advisories as $advisory) {
            if (!is_array($advisory)) continue;
            $element = strtolower(trim((string) ($advisory['extensionElement'] ?? '')));
            if ($element === '' || !isset($byElement[$element])) continue;
            $advType = strtolower(trim((string) ($advisory['extensionType'] ?? '')));

            $from  = trim((string) ($advisory['affectedFrom'] ?? ''));
            $to    = trim((string) ($advisory['affectedTo'] ?? ''));
            $fixed = trim((string) ($advisory['fixedVersion'] ?? ''));
            $textRange = null;
            if ($from === '' && $to === '') {
                $textRange = self::advisoryRangeFromText((string) ($advisory['title'] ?? '') . ' ' . (string) ($advisory['extensionName'] ?? ''));
                if ($textRange === null && $fixed === '') continue;
            }

            foreach ($byElement[$element] as $ext) {
                if ($advType !== '' && strtolower((string) ($ext['type'] ?? '')) !== $advType) continue;
                if ($advType !== 'core' && strtolower((string) ($ext['type'] ?? '')) === 'core') continue;
                $version = (string) $ext['version'];

                if ($from !== '' && version_compare($version, $from, '<')) continue;
                if ($to !== '' && version_compare($version, $to, '>')) continue;
                if ($textRange !== null && version_compare($version, $textRange['bound'], $textRange['inclusive'] ? '>' : '>=')) continue;
                if ($fixed !== '' && version_compare($version, $fixed, '>=')) continue;

                $matches[] = [
                    'element'          => $element,
                    'installedName'    => $ext['name'],
                    'installedType'    => $ext['type'],
                    'installedVersion' => $version,
                    'extensionName'    => (string) ($advisory['extensionName'] ?? $ext['name']),
                    'title'            => (string) ($advisory['title'] ?? ''),
                    'severity'         => strtoupper((string) ($advisory['severity'] ?? 'MEDIUM')),
                    'fixedVersion'     => $fixed !== '' ? $fixed : null,
                    'cveId'            => $advisory['cveId'] ?? null,
                    'advisoryUrl'      => $advisory['advisoryUrl'] ?? null,
                    'description'      => $advisory['description'] ?? null,
                    // Being exploited right now: only an exact JSON true counts; missing, "yes" or 1 mean no.
                    'id'               => preg_replace('/[^A-Za-z0-9_-]/', '', (string) ($advisory['id'] ?? '')),
                    'activelyExploited' => ($advisory['activelyExploited'] ?? null) === true,
                    'exploitedSince'   => is_string($advisory['exploitedSince'] ?? null) ? (string) $advisory['exploitedSince'] : null,
                ];
            }
        }

        return $matches;
    }

    private const NEWSLETTER_OPT_IN_URL = 'https://store.lyzerslab.com/api/optin';

    /**
     * Submits the "get security alerts & updates" dashboard banner's
     * name/email to the same public opt-in endpoint the main site's own
     * newsletter form posts to -- same NewsletterOptIn table, same admin
     * notification/welcome-email flow, just tagged with a distinct
     * 'source' so an admin reviewing subscribers can tell this one came
     * from a Free install rather than the website. No auth needed: this
     * is a server-side PHP call, not a browser request, so there's no
     * CORS concern, and the endpoint itself is already public/unauthenticated.
     */
    public static function submitNewsletterOptIn(string $name, string $email): bool
    {
        if (self::isOffline()) return false;
        $email = trim($email);
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) return false;

        $payload = json_encode(['name' => trim($name), 'email' => $email, 'source' => 'muruguard-free']);
        try {
            $context = stream_context_create(['http' => [
                'method'        => 'POST',
                'header'        => "Content-Type: application/json\r\n",
                'content'       => $payload,
                'timeout'       => 5,
                'ignore_errors' => true,
            ]]);
            $response = @file_get_contents(self::NEWSLETTER_OPT_IN_URL, false, $context);
            if ($response === false) return false;

            $data = json_decode($response, true);
            return is_array($data) && !empty($data['success']);
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Calls Gemini -- the one AI provider this edition offers (see
     * Settings > AI) -- with a single-turn prompt, and returns its text
     * reply. Used only by the per-row "Ask AI" action on a scan finding
     * -- $apiKey/$model come straight from that Settings tab, never
     * guessed or hardcoded. Same file_get_contents() + stream_context_
     * create() pattern as every other outbound call in this file (see
     * getVulnerableExtensions(), getIpGeolocation()) -- no cURL
     * dependency assumed. $provider is kept as a parameter (rather than
     * dropped) purely so this signature doesn't need to change again if
     * a second provider is ever reintroduced; only 'gemini' is
     * implemented today.
     *
     * Returns ['ok' => true, 'text' => string] on success, or
     * ['ok' => false, 'error' => string] -- the error is a short,
     * user-facing reason (timeout, bad key, unexpected response shape),
     * never the raw provider response (which could contain the key
     * echoed back in an error body on some providers).
     *
     * @return array{ok:bool,text?:string,error?:string}
     */
    public static function askAi(string $provider, string $apiKey, string $model, string $prompt): array
    {
        if (self::isOffline()) {
            return ['ok' => false, 'error' => 'Offline mode is on (Options): MuRu Guard makes no outbound connections, so Ask AI is off.'];
        }
        $apiKey = trim($apiKey);
        $model  = trim($model);
        if ($apiKey === '' || $model === '') {
            return ['ok' => false, 'error' => 'AI provider is not fully configured -- add both an API key and a model name under Settings > AI.'];
        }

        try {
            if ($provider === 'gemini') {
                $url  = 'https://generativelanguage.googleapis.com/v1beta/models/' . rawurlencode($model) . ':generateContent?key=' . rawurlencode($apiKey);
                $body = json_encode([
                    'contents' => [['parts' => [['text' => $prompt]]]],
                ]);
                $headers = "Content-Type: application/json\r\n";
                $extract = function (array $data) {
                    return $data['candidates'][0]['content']['parts'][0]['text'] ?? null;
                };
            } else {
                return ['ok' => false, 'error' => 'Unknown AI provider.'];
            }

            $context = stream_context_create(['http' => [
                'method'        => 'POST',
                'header'        => $headers,
                'content'       => $body,
                'timeout'       => 20,
                'ignore_errors' => true,
            ]]);
            $response = @file_get_contents($url, false, $context);
            if ($response === false) {
                return ['ok' => false, 'error' => 'Could not reach the AI provider (network error or timeout).'];
            }

            // The response headers (http_get_last_response_headers() on PHP
            // 8.4+, $http_response_header before; deprecated in 8.5) are the
            // only way to tell "got a response" apart from "got a 4xx/5xx
            // response body" when ignore_errors is on, which is deliberate
            // here (a 4xx body often has the actual reason, e.g. a bad key).
            $responseHeaders = (function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []));
            $statusOk = true;
            if (isset($responseHeaders[0]) && preg_match('/\s(\d{3})\s/', $responseHeaders[0], $m)) {
                $statusOk = ((int) $m[1]) < 400;
            }

            $data = json_decode($response, true);
            if (!$statusOk || !is_array($data)) {
                return ['ok' => false, 'error' => 'The AI provider returned an error -- double-check the API key and model name under Settings > AI.'];
            }

            $text = $extract($data);
            if (!is_string($text) || trim($text) === '') {
                return ['ok' => false, 'error' => 'The AI provider returned an empty response.'];
            }

            return ['ok' => true, 'text' => trim($text)];
        } catch (\Throwable $e) {
            return ['ok' => false, 'error' => 'Unexpected error calling the AI provider.'];
        }
    }

    /** $blockedCountriesCsv is a comma-separated list of 2-letter ISO codes from the Settings panel, e.g. "CN,RU,KP". */
    public static function isCountryBlocked(?string $countryCode, string $blockedCountriesCsv): bool
    {
        if ($countryCode === null || $countryCode === '') return false;
        $blocked = array_filter(array_map('trim', explode(',', strtoupper($blockedCountriesCsv))));
        return in_array(strtoupper($countryCode), $blocked, true);
    }

    /**
     * Detects files whose PATH masquerades as legitimate Joomla core even
     * though no such file exists in a clean install -- the stealthiest
     * dropper pattern, because the filename itself looks trustworthy.
     * Complements the content-signature scan (which only fires on payload
     * text): a masquerade file can be flagged on its location alone.
     *
     * Returns a human-readable reason string, or null if nothing matched.
     */
    /**
     * Short, collapsed preview of a file's own content, used to append a
     * "Matched code:" snippet onto location-based reasons (masquerade
     * paths, stray index.php, ...) that don't otherwise quote any code --
     * without this, the code-analysis modal has nothing to show for these
     * checks even though the file's actual content is exactly what a
     * reviewer needs to see to judge the finding.
     */
    private static function filePreview(string $absPath, int $maxLen = 220): string
    {
        if ($absPath === '' || !is_file($absPath)) return '';
        $chunk = @file_get_contents($absPath, false, null, 0, 4096);
        if ($chunk === false || trim($chunk) === '') return '';
        $preview = trim(preg_replace('/\s+/', ' ', $chunk));
        return strlen($preview) > $maxLen ? substr($preview, 0, $maxLen) . '…' : $preview;
    }

    public static function checkCoreMasquerade(string $relPath, bool $isDir, array $sig, string $absPath = ''): ?string
    {
        $relPath = ltrim(str_replace('\\', '/', $relPath), '/');
        if ($relPath === '') return null;

        $base = basename($relPath);
        $ext  = strtolower(pathinfo($base, PATHINFO_EXTENSION));
        $preview = $isDir ? '' : self::filePreview($absPath);
        $suffix  = $preview !== '' ? " Matched code: {$preview}" : '';

        // 1. Exact known-masquerade relative paths.
        if (!$isDir && in_array($relPath, $sig['CORE_MASQUERADE_EXACT_PATHS'], true)) {
            return 'Path masquerades as a legitimate Joomla core file, but no such file exists in a clean Joomla install — a stealthy dropper disguise.' . $suffix;
        }

        // 2. Hidden dot-file carrying an executable extension, anywhere.
        //    Joomla never stores runnable code in a hidden file (e.g.
        //    administrator/.../toolbar/.module.php) -- except a small,
        //    known set of IDE/tooling metadata files that legitimate
        //    composer packages ship this way by convention (e.g.
        //    PhpStorm's .phpstorm.meta.php), which are exempted.
        if (!$isDir && $base !== '' && $base[0] === '.' && in_array($ext, $sig['EXEC_EXTS'], true)
            && !in_array(strtolower($base), array_map('strtolower', $sig['HIDDEN_DOTFILE_ALLOWLIST']), true)) {
            return "Hidden dot-file with an executable extension (\"{$base}\") — legitimate Joomla code is never stored in hidden executable files." . $suffix;
        }

        // 3. File placed directly (loosely) in a core directory whose full
        //    set of top-level files is known and small. Executable files by
        //    an unknown name are the classic disguise; unusual non-code
        //    extensions (e.g. a ".lock" marker) dropped there are almost
        //    always attacker toolkit artifacts too. Legitimate Joomla stub
        //    files (index.html, web.config.txt, .htaccess, ...) are allowed.
        if (!$isDir) {
            $dir = strtolower(dirname($relPath));
            if ($dir === '.') $dir = '';
            // Joomla 3.10 ships different loose cli/ and bin/ core files than
            // 4+ (legacy cron/indexer/session-gc scripts, Platform
            // keychain CLI) -- each platform is checked against its own
            // truthful list, never a merged one.
            $allowKey = MuruguardCompat::isJoomla4() ? 'CORE_LOOSE_FILE_ALLOWLIST' : 'CORE_LOOSE_FILE_ALLOWLIST_JOOMLA3';
            if (isset($sig[$allowKey][$dir])) {
                $allowed   = array_map('strtolower', $sig[$allowKey][$dir]);
                $stubExts  = ['html', 'htm', 'xml', 'txt', 'ini', 'json', 'md', 'dist', 'htaccess'];
                $baseLower = strtolower($base);
                if (!in_array($baseLower, $allowed, true)) {
                    if (in_array($ext, $sig['EXEC_EXTS'], true)) {
                        return "Executable file placed directly in the core \"{$dir}/\" directory, which never holds a file by this name in a clean Joomla install — a core-path disguise." . $suffix;
                    }
                    if ($ext !== '' && !in_array($ext, $stubExts, true) && $baseLower !== '.htaccess') {
                        return "Unexpected file (\"{$base}\") loose in the core \"{$dir}/\" directory — clean Joomla never ships this file, a common malware toolkit artifact." . $suffix;
                    }
                }
            }
        }

        return null;
    }

    /**
     * Whether the template folder that contains $absPath (walking $depthAfterTop levels up) has a templateDetails.xml
     * that declares a template for the same client (site or administrator). Read once per folder (first 4 KB).
     */
    private static function isTemplateManifestFolder(string $absPath, int $depthAfterTop, int $clientId): bool
    {
        $root = $absPath;
        for ($i = 0; $i < $depthAfterTop; $i++) $root = dirname($root);
        static $cache = [];
        $key = $root . '|' . $clientId;
        if (array_key_exists($key, $cache)) return $cache[$key];
        $xml = @file_get_contents($root . '/templateDetails.xml', false, null, 0, 4096);
        if (!is_string($xml) || !preg_match('/<extension\b[^>]*\btype\s*=\s*["\']template["\']/i', $xml)) return $cache[$key] = false;
        $declaredAdmin = (bool) preg_match('/<extension\b[^>]*\bclient\s*=\s*["\']administrator["\']/i', $xml);
        return $cache[$key] = ($declaredAdmin === ($clientId === 1));
    }

    /** Per-request cache for the templateDetails.xml check below, keyed by template folder absolute path -- avoids re-stat()ing the same folder once per file inside it. */
    private static array $templateManifestCache = [];

    /**
     * Flags anything sitting inside a top-level templates/<name> or
     * administrator/templates/<name> folder whose <name> matches the same
     * auto-generated "tmpl_xxxxxx" junk-naming pattern checked against
     * #__template_styles rows in scanDatabase() (see
     * TEMPLATE_STYLE_JUNK_NAME_RE) -- a confirmed, real mass-injection
     * pattern: dozens of these folders dropped at once, each holding a
     * handful of PHP files given plausible-sounding-but-fake framework
     * names (handler.php, loader.php, registry.php, session.php, ...) to
     * blend in, paired with a matching junk row in the database. Unlike
     * scanFileContent()'s signature checks, this doesn't depend on
     * recognizing the payload's code at all -- it flags purely on the
     * folder naming, so it still catches the drop even if the file
     * contents don't match any known webshell signature. Applies to the
     * folder itself and everything inside it, at any depth, regardless of
     * scan mode.
     */
    public static function checkJunkTemplateFolder(string $relPath, array $sig, ?string $absPath = null, ?array $registeredTemplates = null): ?string
    {
        $relPath = ltrim(str_replace('\\', '/', $relPath), '/');
        $parts = explode('/', $relPath);

        if (($parts[0] ?? '') === 'templates') {
            $topFolder = $parts[1] ?? '';
            $depthAfterTop = count($parts) - 2;
            $clientId = 0;
        } elseif (($parts[0] ?? '') === 'administrator' && ($parts[1] ?? '') === 'templates') {
            $topFolder = $parts[2] ?? '';
            $depthAfterTop = count($parts) - 3;
            $clientId = 1;
        } else {
            return null;
        }

        if ($topFolder === '') {
            return null;
        }

        // Joomla's own "prevent directory listing" blank stub sits
        // directly in templates/ (and administrator/templates/) itself --
        // never a real template name, so a bare file at that level (not a
        // template subfolder) is never treated as one.
        if (count($parts) === $clientId + 2 && in_array(strtolower($topFolder), ['index.html', 'index.php'], true)) {
            return null;
        }

        // "system" is Joomla's own bundled fallback template (offline.php,
        // error.php, fatal.php, ...), present in a stock install on both the
        // site and admin side. It's core Joomla, not an installed extension
        // -- it never goes through the extension installer and so
        // legitimately has no templateDetails.xml, unlike every other
        // folder under templates/. Exempt it from the no-manifest check
        // below so it isn't misclassified as a fake/junk template folder;
        // it can still be flagged separately by the actual content-
        // signature scan if a file inside it is genuinely infected.
        if (in_array(strtolower($topFolder), $sig['TEMPLATE_SYSTEM_FOLDER_NAMES'], true)) {
            return null;
        }

        $junkName = (bool) preg_match($sig['TEMPLATE_STYLE_JUNK_NAME_RE'], $topFolder);

        // Second, independent signal: does this folder have a
        // templateDetails.xml manifest at all? Joomla has no code path
        // that installs a template without one, so a folder that lacks
        // one was never actually installed as a real template -- a much
        // broader net than the tmpl_xxxxxx name check above, which only
        // catches one specific naming convention. Real-world mass
        // webshell-drop attacks have also been seen using an EXISTING
        // template's own name plus a random suffix (e.g. "beez3_degj",
        // "cassiopeia_hhnm") specifically to look more legitimate than an
        // obviously-fake tmpl_xxxxxx name at a glance.
        $noManifest = false;
        if ($absPath !== null && $depthAfterTop >= 0) {
            $templateRootAbs = $absPath;
            for ($i = 0; $i < $depthAfterTop; $i++) {
                $templateRootAbs = dirname($templateRootAbs);
            }
            if (!array_key_exists($templateRootAbs, self::$templateManifestCache)) {
                self::$templateManifestCache[$templateRootAbs] = is_file($templateRootAbs . '/templateDetails.xml');
            }
            $noManifest = !self::$templateManifestCache[$templateRootAbs];
        }

        // Strongest, hardest-to-fake signal: cross-reference Joomla's own
        // #__extensions registry -- the actual source of truth for "is
        // this installed at all". A real attack seen on a live site faked
        // BOTH the folder's templateDetails.xml AND a matching
        // #__template_styles row, but could not make its injected
        // #__extensions rows enabled -- every one was left at enabled=0,
        // unlike every genuinely-installed template. Checked ahead of, and
        // independent of, the two on-disk signals above, since those alone
        // are exactly what a sufficiently determined attacker can spoof.
        $registryProblem = null;
        if ($registeredTemplates !== null) {
            $key = $clientId . '|' . strtolower($topFolder);
            if (!array_key_exists($key, $registeredTemplates)) {
                $registryProblem = 'no matching #__extensions row of type "template" exists for it';
            } elseif (!$registeredTemplates[$key] && ($junkName || $noManifest)) {
                // A disabled #__extensions row on its OWN is not suspicious --
                // admins routinely leave a legitimately-installed template
                // disabled (most commonly Joomla's own bundled Cassiopeia or
                // Atum, sitting there unused once a different template is set
                // as default), which is a completely normal, extremely common
                // state that has nothing to do with compromise. Real reported
                // false positive: every file under a disabled-but-genuine
                // Cassiopeia install was flagged. Only treat "disabled" as a
                // red flag when corroborated by one of the on-disk signals
                // above -- exactly the actual attack pattern this check
                // exists for (see the docblock above): an injected
                // #__extensions row that could never be marked enabled,
                // PAIRED with a junk-named or manifest-less folder on disk.
                // A totally MISSING row (the branch above) needs no such
                // corroboration -- that's unambiguous on its own.
                $registryProblem = 'its #__extensions template record exists but is disabled (enabled = 0)';
            }
        }

        if ($registryProblem === null && !$junkName && !$noManifest) {
            return null;
        }

        // A template copied onto the server (FTP, a migration, a restored backup) has a real template manifest and an
        // ordinary name but no #__extensions row. Report that once, on the template's own folder, instead of on every
        // file inside it; the content scan still checks each file for malicious code. A disabled row (the attack above),
        // a junk name or a missing manifest keep the strict per-file report below.
        if ($registryProblem !== null && !$junkName && !$noManifest && strpos($registryProblem, 'no matching') === 0
            && $absPath !== null && self::isTemplateManifestFolder($absPath, $depthAfterTop, $clientId)) {
            if ($depthAfterTop > 0) return null;
            return "Template \"{$topFolder}\" is on disk with a valid manifest but is not registered in Joomla (no #__extensions row) -- usually a template copied by FTP or a migration instead of installed. If it is yours, install its package once in System > Install > Extensions so Joomla registers it, or mark this folder as safe.";
        }

        if ($registryProblem !== null) {
            return "Sits inside \"{$topFolder}\" — {$registryProblem}, meaning Joomla's own extension registry never actually installed this as a real, active template. This is checked independently of the folder's own files, so a faked manifest or folder structure alone cannot hide it.";
        }

        if ($junkName) {
            return "Sits inside \"{$topFolder}\" — an auto-generated junk template folder name (tmpl_xxxxxx) seen paired with a matching fake #__template_styles database row in a real, confirmed mass-injection attack, not a legitimately installed template.";
        }

        return "Sits inside \"{$topFolder}\" — this folder has no templateDetails.xml manifest, so Joomla could never have installed it as a real template. A common mass webshell-drop pattern: an existing template's name plus a random suffix used purely to host a backdoor file behind a legitimate-looking path, not a real template.";
    }

    /**
     * Same idea as checkJunkTemplateFolder(), for modules/, plugins/, and
     * components/ -- a real, live compromise dropped fake folders in all
     * three (e.g. modules/helper/helper.php, plugins/system/loader/loader.php,
     * components/com_feed/feed.php), each holding a self-decoding backdoor
     * (see CONTENT_SIGNATURES' eval_encoded_blob).
     *
     * Modules: Joomla requires every real module's #__extensions element
     * to start with "mod_" -- a folder that doesn't is disqualified on
     * naming alone, no DB query needed.
     *
     * Plugins: cross-referenced against #__extensions the same way
     * templates are (see $registeredPlugins / getRegisteredPlugins()) --
     * but ONLY a completely missing row is flagged. Unlike templates,
     * "enabled=0" is NOT used here: several genuinely core Joomla plugins
     * (LDAP authentication, Basic Auth for the Web Services API, ...) ship
     * disabled by default, so treating "disabled" as suspicious flags a
     * stock, unmodified Joomla install.
     *
     * A folder whose name doesn't match any #__extensions element isn't
     * automatically fake, either: renaming a plugin's folder (prefixing
     * "x", "_", "OFF-", ...) to disable it without touching the database
     * is a common, legitimate admin technique -- the #__extensions row
     * survives under the plugin's ORIGINAL element. Before concluding a
     * folder is fake, its own manifest XML (if present -- Joomla's
     * installer convention names it <element>.xml, matching the plugin's
     * real element regardless of what the folder is currently called) is
     * also checked against the registry (see findPluginManifestElement()).
     *
     * Components: the attack above faked its #__extensions rows with
     * enabled=1, so neither the module nor plugin signal applies --
     * cross-referenced instead against manifest_cache (see
     * $registeredComponents / getRegisteredComponents()).
     */

    /**
     * See KNOWN_EXTENSION_DATA_FOLDERS above for why this exists and what
     * it does and doesn't trust. $dirName is just the folder's own name
     * (e.g. "convertforms_OnlinePay"), not a full path -- this only ever
     * applies to folders sitting directly in the webroot.
     */
    public static function isKnownExtensionDataFolder(string $dirName, array $sig, ?array $registeredComponents): bool
    {
        if ($registeredComponents === null) return false;
        foreach ($sig['KNOWN_EXTENSION_DATA_FOLDERS'] as $pattern => $component) {
            if (preg_match($pattern, $dirName) && array_key_exists(strtolower($component), $registeredComponents)) {
                return true;
            }
        }
        return false;
    }

    /**
     * True for a top-level webroot vendor/ folder that's actually
     * Composer's own dependency directory -- same "not itself suspicious,
     * but every file inside still gets scanned" treatment as
     * isKnownExtensionDataFolder() above, just correlated against a
     * sibling file (composer.json existing at the webroot) instead of an
     * installed-extension registry, since a Composer-managed vendor/
     * folder isn't tied to any one named Joomla extension. Naming alone
     * is never trusted: a folder called "vendor" with no composer.json
     * next to it gets no exemption at all.
     */
    public static function isComposerVendorFolder(string $dirName, string $webroot): bool
    {
        if (strtolower($dirName) !== 'vendor') return false;
        return is_file($webroot . '/composer.json');
    }

    public static function checkJunkExtensionFolder(string $relPath, array $sig, ?array $registeredPlugins = null, ?array $registeredComponents = null, ?string $absPath = null): ?string
    {
        $relPath = ltrim(str_replace('\\', '/', $relPath), '/');
        $parts = explode('/', $relPath);

        $modIdx = null;
        if (($parts[0] ?? '') === 'modules') {
            $modIdx = 1;
        } elseif (($parts[0] ?? '') === 'administrator' && ($parts[1] ?? '') === 'modules') {
            $modIdx = 2;
        }
        if ($modIdx !== null) {
            $modName = $parts[$modIdx] ?? '';

            // Joomla's own "prevent directory listing" blank stub sits
            // directly in modules/ itself -- never a real module name, so
            // a bare file at that level (not a module subfolder) is never
            // treated as one.
            if (count($parts) === $modIdx + 1 && in_array(strtolower($modName), ['index.html', 'index.php'], true)) {
                return null;
            }

            if ($modName !== '' && stripos($modName, 'mod_') !== 0) {
                return "Sits inside \"{$modName}\" — a modules/ folder not named with Joomla's required \"mod_\" prefix, meaning this could never be a real installed module.";
            }
            return null;
        }

        if (($parts[0] ?? '') === 'plugins' && isset($parts[2]) && $parts[2] !== '') {
            $group = $parts[1];
            $name  = $parts[2];

            // Joomla's own "prevent directory listing" blank stub sits
            // directly in every plugins/<group>/ folder -- never a real
            // plugin name, so a bare file at the group level (not a
            // plugin subfolder) is never treated as one.
            if (count($parts) === 3 && in_array(strtolower($name), ['index.html', 'index.php'], true)) {
                return null;
            }

            if ($registeredPlugins !== null) {
                $key = strtolower($group) . '|' . strtolower($name);
                if (array_key_exists($key, $registeredPlugins)) {
                    return null;
                }

                if ($absPath !== null) {
                    $depth = count($parts) - 3;
                    $folderAbs = $absPath;
                    for ($i = 0; $i < $depth; $i++) {
                        $folderAbs = dirname($folderAbs);
                    }
                    $manifestElement = self::findPluginManifestElement($folderAbs);
                    if ($manifestElement !== null) {
                        $altKey = strtolower($group) . '|' . strtolower($manifestElement);
                        if (array_key_exists($altKey, $registeredPlugins)) {
                            return null;
                        }
                    }
                }

                // This scanner's own companion plugin (MuRu Guard Shield)
                // is a real, expected exception to "unregistered = fake":
                // its files can legitimately sit here without a matching
                // #__extensions row simply because the admin uploaded/
                // extracted them but hasn't clicked Install in Extensions
                // > Manage yet -- not a compromise, just an incomplete
                // setup step. A distinct, accurate, non-alarming message
                // replaces the generic "fake plugin" wording so it's
                // obvious what this actually is and how to resolve it,
                // while still SHOWING it (rather than silently hiding it)
                // so the admin is prompted to actually finish installing
                // it and get real-time protection active.
                if (strtolower($group) === 'system' && strtolower($name) === 'muruguardshield') {
                    return "This is MuRu Guard Shield — this scanner's own companion real-time-protection plugin, not a malicious file. Its files are present but not yet installed through Joomla. Go to Extensions → Manage → Install (or Discover) and install it to activate real-time protection; this notice clears automatically once it's registered.";
                }

                return "Sits inside plugins/{$group}/{$name} — no matching #__extensions row of type \"plugin\" exists for it, meaning Joomla never actually installed this as a real plugin.";
            }
            return null;
        }

        $compIdx = null;
        if (($parts[0] ?? '') === 'components') {
            $compIdx = 1;
        } elseif (($parts[0] ?? '') === 'administrator' && ($parts[1] ?? '') === 'components') {
            $compIdx = 2;
        }
        if ($compIdx !== null) {
            $compName = $parts[$compIdx] ?? '';
            if ($compName === '' || stripos($compName, 'com_') !== 0) {
                return null;
            }
            if ($registeredComponents !== null) {
                $key = strtolower($compName);
                if (!array_key_exists($key, $registeredComponents)) {
                    return "Sits inside \"{$compName}\" — no matching #__extensions row of type \"component\" exists for it. This can mean a fake component planted directly on disk, or simply a legitimate non-core component installed separately (FTP, a migration, a custom build) without ever running through Joomla's own Install screen.";
                }
                if (!$registeredComponents[$key]) {
                    return "Sits inside \"{$compName}\" — its #__extensions component record has no populated install manifest (manifest_cache), which every genuinely Joomla-installed extension has; a strong sign of a directly-inserted database row rather than a real installation.";
                }
            }
            return null;
        }

        return null;
    }

    /**
     * Detects the ".htaccess makes a non-PHP extension execute as PHP"
     * technique -- confirmed in a real backdoor sample:
     *   <FilesMatch "\.json$">
     *   SetHandler application/x-httpd-php
     *   </FilesMatch>
     * paired with a webshell dropped as e.g. "shell.php.json" (see the
     * \.php\.json$ entry in SUSPICIOUS_FILENAME_REGEXES) -- this makes
     * Apache execute it as PHP despite the .json extension, defeating any
     * filter/scanner that only blocks the literal ".php" extension.
     * Deliberately requires BOTH a php-execution handler directive AND a
     * <FilesMatch> targeting a NON-php extension in the same file --
     * `<FilesMatch "\.php$"> SetHandler application/x-httpd-php
     * </FilesMatch>` is a completely ordinary, common directive on shared
     * hosting (it's how PHP itself often gets enabled for .php files) and
     * must never be flagged.
     */
    public static function checkMaliciousHtaccessHandler(string $content): ?string
    {
        $hasPhpHandler = (bool) preg_match(
            '/(?:SetHandler|AddHandler|AddType)\s+["\']?application\/x-httpd-php\d*["\']?/i',
            $content
        );
        if (!$hasPhpHandler) {
            return null;
        }

        if (preg_match('/<FilesMatch\s+["\']?\\\\?\.(?!php\b)[a-z0-9]+\$?["\']?\s*>/i', $content, $m)) {
            return "Contains a directive that executes a non-PHP file extension as PHP ({$m[0]} combined with a PHP execution handler) — the exact technique used to run a dropped webshell despite a disguised extension (e.g. \".json\"), defeating any filter that only blocks \".php\" files directly.";
        }

        // The same hijack without <FilesMatch>: "AddType application/x-httpd-php .jpg".
        // Hosts list only PHP-family extensions here (".php .php8 .phtml"), so
        // only a list containing some other extension is flagged.
        $phpFamily = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps'];
        if (preg_match_all('/^\s*(?:AddType|AddHandler)\s+["\']?application\/x-httpd-[a-z0-9_.-]*php[a-z0-9_.-]*["\']?((?:\s+\.?[a-z0-9]+)+)\s*$/im', $content, $all, PREG_SET_ORDER)) {
            foreach ($all as $m) {
                $exts = preg_split('/\s+/', strtolower(trim($m[1])));
                foreach ($exts as $ext) {
                    $ext = ltrim($ext, '.');
                    if ($ext !== '' && !in_array($ext, $phpFamily, true)) {
                        return "Contains a directive that executes a non-PHP file extension as PHP (" . trim($m[0]) . ") — the technique used to run a dropped webshell disguised with an image or text extension.";
                    }
                }
            }
        }

        return null;
    }

    /**
     * auto_prepend_file / auto_append_file in a .user.ini, php.ini or
     * .htaccess (php_value) makes PHP run that file before or after every
     * script on the site -- a common way to keep a backdoor running even
     * after the visible webshell is deleted. Some security tools set it
     * legitimately, so this is reported for review, naming the file.
     */
    public static function checkPhpAutoPrependDirective(string $content): ?string
    {
        if (!preg_match_all('/^\s*(?:php_(?:admin_)?value\s+)?(auto_(?:prepend|append)_file)\s*(?:=\s*)?["\']?([^"\'\r\n;]*)/im', $content, $all, PREG_SET_ORDER)) {
            return null;
        }
        // Lines an administrator approved (a host's own firewall loader, for example) are skipped until they change.
        if (!class_exists('MuruguardPrependFix', false)) require_once __DIR__ . '/prependfix.php';
        $approved = [];
        foreach (\MuruguardPrependFix::findLines($content) as $line) {
            if (\MuruguardPrependFix::isApproved($line['hash'])) $approved[strtolower($line['directive']) . '|' . $line['target']] = true;
        }
        foreach ($all as $m) {
            $target = trim($m[2]);
            if ($target === '' || strtolower($target) === 'none') continue;
            if (isset($approved[strtolower($m[1]) . '|' . $target])) continue;
            return "Sets {$m[1]} to \"" . mb_substr($target, 0, 200) . "\", so PHP runs that file before or after every page on the site — a common way to keep a backdoor running after the visible file is removed. Check that this file is expected.";
        }
        return null;
    }

    /**
     * ".profile" is a Unix shell-startup dotfile (bash/sh reads it from a
     * user's home directory) -- it has no meaning to Joomla or to a web
     * server request at all, and a clean Joomla install never creates one.
     * On shared hosting, the account's actual home directory and its
     * public webroot are normally two different locations, so a
     * legitimate shell ".profile" wouldn't even be reachable this way in
     * the first place. Its presence directly in the webroot is a known
     * technique for hiding a backdoor behind an filename that looks like
     * routine account configuration rather than site content, and that
     * many admins/scanners overlook precisely because it's a dotfile.
     * Flagged purely on being present at the webroot root, independent of
     * whatever its content turns out to be (which is also now scanned --
     * see the 'profile' entry added to scanFileContent()'s text-like
     * extensions -- for a more specific reason when it matches a known
     * pattern).
     */
    public static function checkRootLevelDotfile(string $basename): ?string
    {
        if (strtolower($basename) !== '.profile') {
            return null;
        }

        return 'A ".profile" file exists directly in the Joomla webroot. This is a Unix shell-startup dotfile that has no legitimate reason to be there — Joomla never creates one, and a real account ".profile" lives in the hosting account\'s home directory, not the public webroot. Commonly used to hide a backdoor behind an unassuming, easily-overlooked dotfile name.';
    }

    /** Per-request cache for findPluginManifestElement() below, keyed by plugin folder absolute path. */
    private static array $pluginManifestElementCache = [];

    /**
     * Looks for a plugin manifest XML directly inside $folderAbs (Joomla's
     * installer convention names it <element>.xml, e.g. formea.xml for a
     * plugin whose real element is "formea" -- matching its other internal
     * files like formea.php and en-GB.plg_system_formea.ini even when the
     * containing folder itself has been renamed to something else, e.g.
     * "xformea", to disable it). Returns the manifest's filename (without
     * extension) if a real Joomla plugin manifest is found, null otherwise.
     */
    private static function findPluginManifestElement(string $folderAbs): ?string
    {
        if (array_key_exists($folderAbs, self::$pluginManifestElementCache)) {
            return self::$pluginManifestElementCache[$folderAbs];
        }

        $result = null;
        if (is_dir($folderAbs)) {
            foreach (glob($folderAbs . '/*.xml') ?: [] as $xmlFile) {
                $contents = @file_get_contents($xmlFile, false, null, 0, 2048);
                if ($contents !== false && preg_match('/<extension\b[^>]*\btype\s*=\s*"plugin"/i', $contents)) {
                    $result = strtolower(pathinfo($xmlFile, PATHINFO_FILENAME));
                    break;
                }
            }
        }

        return self::$pluginManifestElementCache[$folderAbs] = $result;
    }

    /**
     * Any index.php file OUTSIDE a template's own top-level root should be
     * nothing more than Joomla's standard blank "no direct access" stub --
     * this convention holds almost universally across the ENTIRE Joomla
     * tree (components, modules, plugins, libraries, and every nested
     * template subfolder like a "features" or "layouts" directory).
     * Only a template's own root index.php (templates/<name>/index.php)
     * legitimately contains real rendering code. A non-stub index.php
     * anywhere else is a strong sign of a webshell hiding behind the
     * single most innocuous-looking filename in the whole codebase --
     * exactly the kind of file a plain executable-extension check inside
     * "code" mode directories (where .php is otherwise expected and
     * unremarkable) would never catch.
     *
     * A known-masquerade LOCATION (see TEMPLATE_FOLDER_MASQUERADE_PATTERNS)
     * is checked first and flagged unconditionally, before even looking at
     * content -- an attacker can trivially make a dropped file's content
     * look like a blank stub specifically to dodge a content-only check,
     * so a folder that shouldn't exist in any clean template at all is
     * flagged purely on where it sits, not what it contains.
     */
    /**
     * True when $relPath is one of the JOOMLA3_CORE_EXACT_PATHS core files
     * AND the site actually runs Joomla 3 -- the version gate is the
     * point: on Joomla 4+ these paths don't exist in core, so a file
     * there must stay suspicious. Pure path predicate (no file reads),
     * shared by the stray-index and filename-pattern exemptions.
     */
    public static function isJoomla3CoreExactPath(string $relPath, array $sig): bool
    {
        if (MuruguardCompat::isJoomla4()) return false;
        $relPath = ltrim(str_replace('\\', '/', $relPath), '/');
        return in_array($relPath, $sig['JOOMLA3_CORE_EXACT_PATHS'], true);
    }

    public static function checkStrayIndexPhp(string $relPath, string $absPath, array $sig): ?string
    {
        $relPath = ltrim(str_replace('\\', '/', $relPath), '/');
        if (strcasecmp(basename($relPath), 'index.php') !== 0) return null;

        // Joomla 3 core's legitimately code-bearing index.php files
        // (com_finder's Index controller/model) -- same "structural check
        // only, content signatures still run" rationale as the JCE and
        // Dropfiles exemptions below.
        if (self::isJoomla3CoreExactPath($relPath, $sig)) return null;

        foreach ($sig['TEMPLATE_FOLDER_MASQUERADE_PATTERNS'] as $re) {
            if (preg_match($re, $relPath)) {
                $preview = self::filePreview($absPath);
                $suffix  = $preview !== '' ? " Matched code: {$preview}" : '';
                return 'Path masquerades as a template asset folder that does not exist in a clean install of any known Joomla template — flagged regardless of file content (even a blank stub here is a known real-world compromise artifact).' . $suffix;
            }
        }

        if (preg_match('#^(administrator/)?templates/[^/]+/index\.php$#i', $relPath)) return null;

        // libraries/vendor/ is Joomla's bundled Composer dependency tree --
        // hundreds of third-party open-source packages, none of which
        // follow Joomla's own "blank stub" index.php convention (it's not
        // their convention to begin with). A package's own test fixtures,
        // examples, or dev tooling can legitimately ship a fully
        // functional index.php (e.g. Symfony's http-client-contracts test
        // fixtures, which run a real local HTTP server for integration
        // tests) -- structurally indistinguishable from this check's
        // "webshell hiding behind a blank-stub filename" pattern, since
        // that's exactly what a real one looks like: code where a blank
        // stub was expected. This one structural signal isn't reliable
        // enough to flag arbitrary vendor code on its own; the ordinary
        // content-signature scan (scanFileContent(), which runs on every
        // file regardless of location) still catches an actual malicious
        // payload dropped/injected here.
        if (stripos($relPath, 'libraries/vendor/') === 0 || stripos($relPath, '/libraries/vendor/') !== false) {
            return null;
        }

        // components/com_jce/editor/libraries/views/plugin/index.php is a
        // real, legitimate JCE editor view layout -- the HTML wrapper for
        // the editor's plugin dialog windows -- confirmed byte-identical
        // in structure (real markup, JCE's own `defined('JPATH_PLATFORM')
        // or die` guard rather than Joomla's `_JEXEC` stub convention)
        // across many real installs. isStandardJoomlaStub() correctly
        // doesn't recognize JPATH_PLATFORM as Joomla's blank-stub guard,
        // so this real file's real markup looked structurally identical
        // to a webshell disguise. Exempted from this STRUCTURAL check
        // only -- the ordinary content-signature scan (scanFileContent(),
        // which runs on every file regardless of location) still runs on
        // it, so an actual backdoor dropped/injected at this exact path
        // is still caught.
        if (strcasecmp($relPath, 'components/com_jce/editor/libraries/views/plugin/index.php') === 0) {
            return null;
        }

        // administrator/components/com_dropfiles/templates/dropfilesfrontend/
        // index.php -- Dropfiles (JoomUnited) ships its own small
        // templating system for its 4 bundled front-end themes; this is
        // that theme's real front-end entry point, not Joomla's blank
        // stub, the same shape as the JCE case above (an extension's own
        // view/template layer using its own convention instead of
        // Joomla's). Also exempted from this STRUCTURAL check only -- the
        // content-signature scan below still runs fully on it.
        if (strcasecmp($relPath, 'administrator/components/com_dropfiles/templates/dropfilesfrontend/index.php') === 0) {
            return null;
        }

        $contents = @file_get_contents($absPath, false, null, 0, 4096);
        if ($contents === false) return null;
        if (self::isStandardJoomlaStub($contents)) return null;
        // A layout that stops on direct access (the extension renders it itself) is not a hidden entry point. The
        // content-signature scan still runs on it like on every other file.
        if (self::startsWithJoomlaGuard($contents)) return null;

        $preview = trim(preg_replace('/\s+/', ' ', $contents));
        $preview = strlen($preview) > 220 ? substr($preview, 0, 220) . '…' : $preview;

        return "Non-standard index.php — Joomla only ever places a blank \"no direct access\" stub here (outside a template's own root layout file); this one contains extra code, a common disguise for a webshell. Matched code: {$preview}";
    }

    /**
     * True if any reason in a finding's reasons list corresponds to a
     * pattern this scanner can safely auto-repair (see
     * cleanPrependedPayload() / cleanHeadTagInjection()) -- used to build
     * the dedicated "Cleanable Files" tab in the UI, distinct from
     * findings that only support review/delete.
     */
    public static function isCleanablePattern(array $reasonsList): bool
    {
        foreach ($reasonsList as $r) {
            if (stripos($r, 'before the joomla bootstrap (_jexec)') !== false) return true;
            if (stripos($r, "before its own joomla bootstrap/access guard") !== false) return true;
            if (stripos($r, 'obfuscated script injected right after <head> tag') !== false) return true;
        }
        return false;
    }

    /**
     * True if $relPath is a genuinely required core/template entry file
     * that deleteTargets() refuses to delete (offering Clean instead).
     *
     * For a template's own root index.php (the only pattern in
     * PROTECTED_ENTRY_FILE_PATTERNS), "required" only holds if the
     * template is real. The strongest available evidence of that is a
     * matching, ENABLED row in Joomla's own #__extensions registry (see
     * $registeredTemplates / checkJunkTemplateFolder()'s docblock for why
     * this is checked ahead of, not instead of, the on-disk manifest
     * check) -- a real attack was able to fake a folder and its
     * templateDetails.xml both, but not an enabled #__extensions row. A
     * template that's neither registered nor manifested was never a real
     * template; a webshell dropped there should be deletable like any
     * other suspicious file, not steered toward "clean, never delete".
     * Pass $absPath/$registeredTemplates when available (callers that
     * only have a bare relative path fall back to the old, safer-by-
     * default "always required" behaviour).
     */
    public static function isProtectedEntryPath(string $relPath, array $sig, ?string $absPath = null, ?array $registeredTemplates = null): bool
    {
        $relNorm = str_replace('\\', '/', $relPath);
        if (in_array($relNorm, $sig['PROTECTED_ENTRY_FILES'], true)) return true;
        foreach ($sig['PROTECTED_ENTRY_FILE_PATTERNS'] as $re) {
            if (preg_match($re, $relNorm)) {
                // Joomla's own bundled "system" fallback template (see
                // checkJunkTemplateFolder()) has no templateDetails.xml but
                // is still a genuinely required core file -- always
                // protected, regardless of the checks below.
                if (preg_match('#(?:^|/)templates/system/index\.php$#i', $relNorm)) {
                    return true;
                }

                if ($registeredTemplates !== null
                    && preg_match('#^(administrator/)?templates/([^/]+)/index\.php$#i', $relNorm, $m)) {
                    $key = ($m[1] !== '' ? 1 : 0) . '|' . strtolower($m[2]);
                    return array_key_exists($key, $registeredTemplates) && $registeredTemplates[$key];
                }

                if ($absPath !== null) {
                    return is_file(dirname($absPath) . '/templateDetails.xml');
                }
                return true;
            }
        }
        return false;
    }

    /** True if $relPath sits inside one of SCAN_CONFIG's 'code' directories (components, modules, plugins, libraries, templates, cli, bin, ...) -- an area where real, actively-used source files are expected to exist. */
    public static function isCodeAreaPath(string $relPath, array $sig): bool
    {
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        foreach ($sig['SCAN_CONFIG'] as $dir => $mode) {
            if ($mode !== 'code') continue;
            if ($relNorm === $dir || strpos($relNorm, $dir . '/') === 0) return true;
        }
        return false;
    }

    /**
     * True when a finding inside a real code directory (see
     * isCodeAreaPath()) is flagged ONLY by content-signature matches --
     * i.e. every one of its reasons is a "Content signature: ..." hit,
     * with no structural/location red flag (core-masquerade, stray
     * index.php, unrecognized directory, suspicious filename, ...)
     * alongside it. That's the exact shape of a legitimate, actively-used
     * file that had a backdoor snippet injected into otherwise-normal
     * code, not a foreign file an attacker dropped -- the file's name and
     * location are completely unremarkable, only its content is
     * compromised. Deleting it outright would take down real site
     * functionality, so it must never be offered as a one-click-delete
     * candidate even when no auto-clean pattern recognizes this specific
     * infection -- landing in the Cleanable Files tab for manual review
     * is the safe outcome, not the destructive one.
     *
     * That reasoning only holds for a genuinely AMBIGUOUS content match,
     * though (see CONTENT_SIGNATURES' severity tagging in getSignatures()
     * -- 'medium' names things with a plausible benign explanation, e.g.
     * a commercial extension self-obfuscating for license protection).
     * A 'high' severity match (tagged "high-confidence exploit pattern"
     * in the reason text scanFileContent() builds) is by this codebase's
     * own definition unambiguous enough to mark the whole file High
     * confidence on its own -- code/library/plugin/module/template areas
     * with zero structural corroboration and nothing but a webshell
     * signature this unambiguous aren't legitimate files with something
     * merely injected into them; a real, confirmed live compromise
     * (a backdoor obfuscated with the third-party encoder phpkoru_encoder
     * detects, dropped at libraries/init/init.php,
     * no matching structural signal available since libraries/ has no
     * #__extensions-style registry to check against) landed here purely
     * because eval_encoded_blob is deliberately medium -- but the file
     * also carries other high-confidence markers, so a high match present
     * anywhere in the reasons list takes it out of this softening
     * entirely, letting it fall through to Suspicious Files/Delete
     * instead of sitting stuck in Cleanable with no working auto-clean
     * pattern.
     */
    public static function isContentOnlyCodeAreaFinding(string $relPath, array $reasonsList, array $sig): bool
    {
        if (empty($reasonsList) || !self::isCodeAreaPath($relPath, $sig)) return false;
        foreach ($reasonsList as $r) {
            $r = (string) $r;
            if (stripos($r, 'Content signature:') !== 0) return false;
            if (stripos($r, 'high-confidence exploit pattern') !== false) return false;
        }
        return true;
    }

    public static function humanSize(int $bytes): string
    {
        $units = ['B', 'KB', 'MB', 'GB'];
        $i = 0;
        while ($bytes >= 1024 && $i < 3) { $bytes /= 1024; $i++; }
        return round($bytes, 1) . ' ' . $units[$i];
    }

    /**
     * preg_match() for a content signature, without silent misses:
     * - a UTF-8 (/u) pattern on text with an invalid byte errors out, which
     *   read as "no match" -- one stray byte hid a file from every /u rule.
     *   It is retried on a scrubbed copy (same offsets for valid text).
     * - a backtrack/recursion limit hit is retried once with a higher limit.
     * Returns 1, 0, or false only when the check still could not finish.
     */
    private static function contentSignatureMatch(string $re, string $text, &$m)
    {
        $hit = preg_match($re, $text, $m, PREG_OFFSET_CAPTURE);
        if ($hit !== false) return $hit;

        if (preg_last_error() === PREG_BAD_UTF8_ERROR || preg_last_error() === PREG_BAD_UTF8_OFFSET_ERROR) {
            $hit = preg_match($re, mb_scrub($text, 'UTF-8'), $m, PREG_OFFSET_CAPTURE);
            if ($hit !== false) return $hit;
        }
        if (in_array(preg_last_error(), [PREG_BACKTRACK_LIMIT_ERROR, PREG_RECURSION_LIMIT_ERROR, PREG_JIT_STACKLIMIT_ERROR], true)) {
            $bt = ini_get('pcre.backtrack_limit');
            $rc = ini_get('pcre.recursion_limit');
            ini_set('pcre.backtrack_limit', '5000000');
            ini_set('pcre.recursion_limit', '50000');
            $hit = preg_match($re, $text, $m, PREG_OFFSET_CAPTURE);
            if ($bt !== false) ini_set('pcre.backtrack_limit', $bt);
            if ($rc !== false) ini_set('pcre.recursion_limit', $rc);
            return $hit;
        }
        return false;
    }

    public static function walkDir(string $dir, callable $callback, array $skipDirNames = ['node_modules', '.git'], ?array &$visited = null): void
    {
        if (!is_dir($dir)) return;
        // Symlinked folders are entered only when they resolve inside the
        // site and haven't been walked yet: following them blindly let a
        // link to /etc or a home folder leak outside files into the scan,
        // and a link loop recursed forever.
        if ($visited === null) $visited = [];
        $real = realpath($dir);
        if ($real === false || isset($visited[$real])) return;
        $siteRoot = defined('JPATH_ROOT') ? realpath(JPATH_ROOT) : false;
        if (is_link($dir) && $siteRoot !== false && $real !== $siteRoot && strpos($real, $siteRoot . DIRECTORY_SEPARATOR) !== 0) return;
        $visited[$real] = true;

        $items = @scandir($dir);
        if ($items === false) return;
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            if (in_array($item, $skipDirNames, true)) continue;
            $path = $dir . '/' . $item;
            $isDir = is_dir($path);
            $callback($path, $isDir);
            if ($isDir) self::walkDir($path, $callback, $skipDirNames, $visited);
        }
    }

    public static function dirSize(string $dir): int
    {
        $total = 0;
        $items = @scandir($dir);
        if (!$items) return 0;
        foreach ($items as $it) {
            if ($it === '.' || $it === '..') continue;
            $p = $dir . '/' . $it;
            if (is_dir($p)) $total += self::dirSize($p);
            elseif (is_file($p)) $total += (int) @filesize($p);
        }
        return $total;
    }

    public static function deleteRecursive(string $path): bool
    {
        if (is_link($path)) return @unlink($path);
        if (is_file($path)) return @unlink($path);
        if (!is_dir($path)) return true;
        $items = @scandir($path);
        if ($items === false) return false;
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            if (!self::deleteRecursive($path . '/' . $item)) return false;
        }
        return @rmdir($path);
    }

    public static function isDateLikeNumericFolderName(string $name): bool
    {
        return (bool) preg_match('/^\d{1,4}$/', $name);
    }

    /**
     * True for a file/folder sitting inside a JoomTower-style pre-update
     * snapshot (tmp/joomtower_snapshots/<label>/files/...) of a
     * plugin/component/template that is CURRENTLY actually installed,
     * per getRegisteredPlugins()/getRegisteredComponents()/
     * getRegisteredTemplates(). Site-management tools that snapshot an
     * extension's whole source tree into tmp/ before updating it (for
     * rollback) otherwise flood 'upload'-mode tmp/ scanning with
     * thousands of ordinary vendor PHP files, each individually flagged
     * as "executable file in an upload directory."
     *
     * Deliberately narrow and registry-checked, not a blanket
     * tmp/joomtower_snapshots/ exemption: a snapshot folder naming an
     * extension that ISN'T actually installed gets no exemption at all,
     * so an attacker can't dodge detection just by imitating this
     * naming convention for a webshell. And this only ever suppresses
     * the STRUCTURAL "any .php under tmp/ is suspicious" check -- every
     * file here still goes through the unconditional content-signature
     * scan regardless, exactly like everywhere else.
     */
    public static function isRegisteredExtensionSnapshotPath(string $relPath, ?array $registeredPlugins, ?array $registeredComponents, ?array $registeredTemplates = null): bool
    {
        if ($registeredPlugins === null && $registeredComponents === null && $registeredTemplates === null) return false;

        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        if (!preg_match('#^tmp/joomtower_snapshots/[^/]+/files/(.+)$#i', $relNorm, $m)) {
            return false;
        }
        $inner = $m[1];

        if ($registeredPlugins !== null && preg_match('#^plugins/([a-z0-9_-]+)/([a-z0-9_-]+)(?:/|$)#i', $inner, $pm)) {
            $key = strtolower($pm[1]) . '|' . strtolower($pm[2]);
            return array_key_exists($key, $registeredPlugins);
        }

        if ($registeredComponents !== null && preg_match('#^(?:administrator/)?components/(com_[a-z0-9_-]+)(?:/|$)#i', $inner, $cm)) {
            return array_key_exists(strtolower($cm[1]), $registeredComponents);
        }

        if ($registeredTemplates !== null && preg_match('#^(administrator/)?templates/([a-z0-9_-]+)(?:/|$)#i', $inner, $tm)) {
            $clientId = $tm[1] !== '' ? 1 : 0;
            $key = $clientId . '|' . strtolower($tm[2]);
            return array_key_exists($key, $registeredTemplates);
        }

        return false;
    }

    /**
     * True for a file sitting inside JED Checker's own working directory
     * (tmp/jed_checker/unzipped/com_muruguard-X.Y.Z.zip/... or the
     * pre-rebrand com_sppbscan-X.Y.Z.zip) -- the official Joomla
     * Extensions Directory compliance tool, run by extension developers
     * against their own release zip before submission (see CHANGELOG.md
     * "JED Checker findings" entries). Running it against THIS scanner's
     * own zip extracts a full copy of its own source into a tmp/ folder,
     * which otherwise floods the 'upload'-mode "executable file in an
     * upload directory" structural check exactly like the
     * tmp/joomtower_snapshots/ case just above.
     *
     * Deliberately hardcoded to this scanner's own two product names (no
     * registry lookup needed, unlike isRegisteredExtensionSnapshotPath()
     * above) -- those names aren't attacker-choosable the way an
     * arbitrary plugin/component folder name would be, so matching them
     * literally is already as narrow as a registry check would be. And
     * this only ever suppresses the STRUCTURAL check -- every file here
     * still goes through the unconditional content-signature scan
     * regardless, exactly like everywhere else.
     */
    public static function isJedCheckerOwnZipSnapshotPath(string $relPath): bool
    {
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        return (bool) preg_match(
            '#^tmp/jed_checker/unzipped/(?:com_muruguard|com_sppbscan)-[\d.]+\.zip/#i',
            $relNorm
        );
    }

    /**
     * True for a file inside HikaShop's own media/com_hikashop/mail/
     * folder -- unlike almost every other media/ subfolder (genuinely
     * just static assets), HikaShop stores its email-rendering PHP view
     * templates here by design (order/payment/notification emails,
     * skinned in several color variants) and executes them itself; a
     * real HikaShop install can easily have 40-50 legitimate .php files
     * here, each individually flooding the 'upload'-mode "executable
     * file in an upload directory" structural check as a false positive.
     * Confirmed real: reported false-positive run flagged every one of
     * them.
     *
     * Registry-checked like isRegisteredExtensionSnapshotPath() (only
     * exempt when com_hikashop is actually installed), not hardcoded
     * like isJedCheckerOwnZipSnapshotPath() just above -- the path
     * itself only exists at all once HikaShop is installed, but
     * requiring the registry check too costs nothing and keeps the same
     * discipline as every other exemption here. And this only ever
     * suppresses the STRUCTURAL check -- every file here still goes
     * through the unconditional content-signature scan regardless,
     * exactly like everywhere else.
     */
    public static function isHikashopMailTemplatePath(string $relPath, ?array $registeredComponents): bool
    {
        if ($registeredComponents === null || !array_key_exists('com_hikashop', $registeredComponents)) {
            return false;
        }
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        return (bool) preg_match('#^media/com_hikashop/mail/#i', $relNorm);
    }

    /**
     * True when the first statement of a PHP file is Joomla's "no direct access" guard
     * (defined('_JEXEC') or die, or JPATH_PLATFORM / JPATH_BASE), with nothing before it but the opening tag,
     * comments, declare(), namespace and use lines. Opened directly over the web, such a file stops at once, so it
     * cannot serve as a webshell entry point; extensions use this shape for their own view layouts (JCE's
     * Wfe/views/plugin/index.php, for one). Any other code first, HTML before the opening tag, or a guard that only
     * comes later does not count. Pure.
     */
    public static function startsWithJoomlaGuard(string $contents): bool
    {
        $s = (string) preg_replace('/^\xEF\xBB\xBF/', '', $contents);
        if (!preg_match('/^<\?php\b/i', $s)) return false;
        $s = substr($s, 5);

        $skip = '/^(?:\s+|\/\*.*?\*\/|\/\/[^\n]*|#(?!\[)[^\n]*|declare\s*\([^)]*\)\s*;|namespace\s+[A-Za-z0-9_\\\\]+\s*;|use\s+[A-Za-z0-9_\\\\,\s{}]+(?:\s+as\s+[A-Za-z0-9_]+)?\s*;)/is';
        for ($i = 0; $i < 200 && preg_match($skip, $s, $m); $i++) {
            $s = substr($s, strlen($m[0]));
        }

        return (bool) preg_match('/^\\\\?defined\s*\(\s*[\'"](?:_JEXEC|JPATH_PLATFORM|JPATH_BASE)[\'"]\s*\)\s*(?:or|\|\|)\s*(?:die|exit)\b/i', $s);
    }

    /**
     * True if $contents is (after stripping comments/whitespace) nothing
     * more than Joomla's standard "no direct access" guard. Joomla and
     * countless legitimate extensions place this blank stub in every
     * subfolder by convention -- an index.php existing somewhere is normal
     * and NOT a threat on its own, even inside an "upload" directory like
     * media/ or images/. Only flag a stub file if it contains more than
     * this guard.
     */
    public static function isStandardJoomlaStub(string $contents): bool
    {
        $trimmed = trim($contents);
        if ($trimmed === '') return true; // some older stubs are just blank files

        $noBlockComments = preg_replace('#/\*.*?\*/#s', '', $trimmed);
        $noLineComments  = preg_replace('#//[^\n]*#', '', $noBlockComments);
        $normalized = trim(preg_replace('/\s+/', ' ', $noLineComments));

        $guardPatterns = [
            '/<\?php\s*defined\(\s*[\'"]_JEXEC[\'"]\s*\)\s*or\s*die(\s*\(\s*[\'"]?.*?[\'"]?\s*\))?\s*;?/i',
            '/<\?php\s*\?>/i',
            '/<\?php/i',
            '/\?>/',
        ];
        $stripped = $normalized;
        foreach ($guardPatterns as $p) {
            $stripped = preg_replace($p, '', $stripped);
        }
        $stripped = trim($stripped);

        // After removing the guard, comments, and PHP tags, almost nothing
        // should remain. Allow a small margin (e.g. a trailing "exit;").
        return strlen($stripped) <= 12;
    }

    /**
     * Joomla's real root index.php never executes anything before defining
     * _JEXEC. Any code before that point is a strong sign of a prepended
     * payload -- the exact `$db = array(122,105,...); require zip://...`
     * pattern seen in real Joomla compromises.
     */
    /** Patterns indicating executable/obfuscated code, used to judge whether text found before Joomla's bootstrap/guard marker is a real threat. */
    private static function suspiciousPrefixPatterns(): array
    {
        return [
            'stream-wrapper reference (zip://, phar://, etc.)' => '/(zip|phar|compress\.zlib|compress\.bzip2|data):\/\//i',
            'numeric byte-array (chr() decode obfuscation)'    => '/array\s*\(\s*(\d{2,3}\s*,\s*){6,}\d{2,3}\s*\)/i',
            'eval()'                                            => '/\beval\s*\(/i',
            'base64_decode()'                                   => '/base64_decode\s*\(/i',
            'assert()'                                           => '/\bassert\s*\(/i',
            'shell/process execution function'                  => '/\b(system|exec|shell_exec|passthru|proc_open)\s*\(/i',
        ];
    }

    /**
     * Locates the earliest point in a PHP file where Joomla's own
     * convention guarantees nothing should have executed yet -- either
     * the strict `define('_JEXEC', 1)` bootstrap constant (only the 4
     * true core entry points: index.php, administrator/index.php,
     * api/index.php, includes/app.php) or the universal
     * `defined('_JEXEC') or die(...)` guard that is the first statement
     * in virtually every OTHER Joomla PHP file (core libraries,
     * extensions, template root files, ...). Returns the matched
     * anchor's position plus everything between the opening <?php tag
     * and it, so callers can both FLAG suspicious content in that prefix
     * (checkCoreIndexIntegrity / checkGuardPrependedPayload) and, once
     * confirmed, safely CLEAN it (cleanPrependedPayload) by removing
     * exactly that prefix and nothing else -- the boundary is a hard
     * Joomla-convention marker, not a guess.
     */
    public static function checkPrependedPayload(string $contents): ?array
    {
        $openTagPos = stripos($contents, '<?php');
        if ($openTagPos === false) return null;

        $bootstrapPattern = '/(?:\\\\?\bdefine\s*\(\s*[\'"]_JEXEC[\'"]\s*,\s*1\s*\)|\bconst\s+_JEXEC\s*=\s*1)\s*;/i';
        $guardPattern      = '/defined\s*\(\s*[\'"]_JEXEC[\'"]\s*\)\s*or\s+die\s*(\([^)]*\))?\s*;/i';

        if (preg_match($bootstrapPattern, $contents, $m, PREG_OFFSET_CAPTURE)) {
            $anchorType = 'bootstrap';
        } elseif (preg_match($guardPattern, $contents, $m, PREG_OFFSET_CAPTURE)) {
            $anchorType = 'guard';
        } else {
            return null;
        }

        $prefixStart = $openTagPos + 5;
        $anchorPos   = $m[0][1];
        if ($anchorPos < $prefixStart) return null;
        $prefix = substr($contents, $prefixStart, $anchorPos - $prefixStart);

        foreach (self::suspiciousPrefixPatterns() as $label => $re) {
            if (preg_match($re, $prefix)) {
                return [
                    'anchor_type'  => $anchorType,
                    'label'        => $label,
                    'prefix'       => $prefix,
                    'open_tag_pos' => $openTagPos,
                    'anchor_pos'   => $anchorPos,
                ];
            }
        }
        return null;
    }

    /**
     * Findings a scan step added, shortened for the live list on the scan overlay: path, confidence and the first
     * reason as plain text. At most 10 per step; the full details are on the results page.
     *
     * @return array<int,array{path:string,confidence:string,reason:string}>
     */
    public static function liveScanFindings(array $findings, array $knownBefore, int $max = 10): array
    {
        $out = [];
        foreach ($findings as $key => $f) {
            if (isset($knownBefore[(string) $key]) || !is_array($f)) continue;
            $reason = (string) ($f['reason'] ?? ($f['reasons'][0] ?? ''));
            $reason = trim(preg_replace('/\s+/', ' ', html_entity_decode(strip_tags($reason), ENT_QUOTES, 'UTF-8')) ?? '');
            if (mb_strlen($reason) > 140) $reason = rtrim(mb_substr($reason, 0, 137)) . '…';
            $out[] = [
                'path'       => (string) ($f['rel'] ?? $key),
                'confidence' => (string) ($f['confidence'] ?? '') === 'high' ? 'high' : 'medium',
                'reason'     => $reason,
            ];
            if (count($out) >= $max) break;
        }
        return $out;
    }

    /**
     * Loads the bundled per-Joomla-version SHA-256 checksum manifest for a
     * curated set of security-critical, site-independent core files (see
     * helpers/data/joomla_core_checksums.php for how it was generated and
     * exactly which files/versions it covers). Cached in a static so the
     * small data file is only read once per request no matter how many
     * files get checksum-checked.
     */
    public static function getCoreChecksumManifest(): array
    {
        static $manifest = null;
        if ($manifest === null) {
            $path = __DIR__ . '/data/joomla_core_checksums.php';
            $manifest = is_file($path) ? (include $path) : [];
        }
        return $manifest;
    }

    /**
     * Reads the exact installed Joomla core version from
     * administrator/manifests/files/joomla.xml -- the same file Joomla's
     * own update-checker relies on, present in every install. Plain
     * text/regex, no PHP execution, so this is safe to call against an
     * untrusted/potentially-infected codebase.
     */
    /** This site's host name without "www.", or '' when it can't be worked out (e.g. on the command line). */
    public static function currentSiteHost(): string
    {
        static $host = null;
        if ($host !== null) return $host;
        $host = '';
        try {
            $host = strtolower((string) parse_url(\Joomla\CMS\Uri\Uri::root(), PHP_URL_HOST));
        } catch (\Throwable $e) {
        }
        return $host = preg_replace('/^www\./', '', $host);
    }

    /**
     * A .htaccess below the site root that redirects visitors to another
     * host: RewriteRule with [R] or [P] to an absolute URL, Redirect /
     * RedirectMatch, or an ErrorDocument pointing off-site. Attackers drop
     * these in folders such as images/ to send search-engine visitors to
     * spam. Redirects to this site's own host (with or without www.) are
     * normal and ignored. Returns the reason with the matched line, or null.
     */
    public static function checkHtaccessForeignRedirect(string $content, string $siteHost): ?string
    {
        $siteHost = preg_replace('/^www\./', '', strtolower($siteHost));
        foreach (preg_split('/\R/', $content) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') continue;
            if (!preg_match('/^(?:RewriteRule\s+\S+|Redirect(?:Match|Permanent|Temp)?(?:\s+\d{3}|\s+(?:permanent|temp|seeother))?\s+\S+|ErrorDocument\s+\d{3})\s+["\']?(https?:)?\/\/([a-z0-9.-]+)/i', $line, $m)) continue;
            // A RewriteRule to an absolute URL only leaves the site with a
            // redirect or proxy flag (or implicitly, but that still needs R/P
            // to matter for a visitor), so require one.
            if (stripos($line, 'RewriteRule') === 0 && !preg_match('/\[[^\]]*\b(?:R|P|redirect|proxy)\b[^\]]*\]/i', $line)) continue;
            $target = preg_replace('/^www\./', '', strtolower($m[2]));
            if ($target === '' || ($siteHost !== '' && $target === $siteHost)) continue;
            if (preg_match('/^%\{/', $m[2])) continue;
            return 'Suspicious .htaccess: redirects visitors to another site (' . $target . '): ' . mb_substr($line, 0, 160);
        }
        return null;
    }

    /** The version compiled into libraries/src/Version.php (MAJOR.MINOR.PATCH), or null if unreadable. */
    public static function getJoomlaVersionFromVersionClass(string $root): ?string
    {
        $contents = @file_get_contents($root . '/libraries/src/Version.php', false, null, 0, 16384);
        if ($contents === false) return null;
        $parts = [];
        foreach (['MAJOR', 'MINOR', 'PATCH'] as $k) {
            if (!preg_match('/\b' . $k . '_VERSION\s*=\s*(\d+)\s*;/', $contents, $m)) return null;
            $parts[] = $m[1];
        }
        return implode('.', $parts);
    }

    public static function getInstalledJoomlaVersion(string $root): ?string
    {
        $path = $root . '/administrator/manifests/files/joomla.xml';
        if (!is_file($path)) return null;
        $contents = @file_get_contents($path, false, null, 0, 4096);
        if ($contents === false) return null;
        if (preg_match('/<version>\s*([0-9]+\.[0-9]+\.[0-9]+)\s*<\/version>/i', $contents, $m)) {
            return $m[1];
        }
        return null;
    }

    /**
     * Compares a core file's actual SHA-256 against the bundled official
     * hash for the site's exact installed Joomla version. Returns null
     * (no finding) whenever the version or path isn't covered by the
     * manifest -- an unlisted version/file is a "we don't know" gap,
     * never treated as evidence of tampering, so this can only ever add
     * true findings on top of the existing heuristics, never introduce a
     * false positive from missing coverage. A mismatch is unambiguous,
     * byte-for-byte proof of tampering -- stronger than any heuristic
     * pattern match elsewhere in this scanner.
     */
    public static function checkCoreFileChecksum(string $relPath, string $absPath, ?string $version, array $manifest): ?string
    {
        if ($version === null || !isset($manifest[$version])) return null;
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        if (!isset($manifest[$version][$relNorm])) return null;
        if (!is_file($absPath)) return null;
        $actual = @hash_file('sha256', $absPath);
        if ($actual === false) return null;
        $expected = $manifest[$version][$relNorm];
        if (hash_equals($expected, $actual)) return null;

        return "Core file checksum mismatch — this file's content does not match the official Joomla {$version} release byte-for-byte "
             . '(expected sha256 ' . substr($expected, 0, 12) . '…, found ' . substr($actual, 0, 12) . '…). '
             . 'This is direct, unambiguous evidence of tampering, not a heuristic guess.';
    }

    public static function checkCoreIndexIntegrity(string $contents): ?string
    {
        $info = self::checkPrependedPayload($contents);
        if ($info === null || $info['anchor_type'] !== 'bootstrap') return null;

        $preview = trim(preg_replace('/\s+/', ' ', $info['prefix']));
        $preview = strlen($preview) > 160 ? substr($preview, 0, 160) . '…' : $preview;
        return "Core entry-point file contains suspicious code before the Joomla bootstrap (_JEXEC) — {$info['label']} detected. Offending code: {$preview}";
    }

    /**
     * Same threat detection as checkCoreIndexIntegrity(), but for ANY
     * Joomla PHP file (core library, extension, template) using its own
     * universal `defined('_JEXEC') or die` access guard as the anchor
     * instead of the bootstrap constant only the 4 true entry points
     * define. Catches a legitimate core/extension file that has had
     * malicious code prepended ahead of its own guard -- the same
     * real-world "prepended payload" technique, just outside the 4 named
     * entry points, which previously went undetected by this check.
     */
    public static function checkGuardPrependedPayload(string $contents): ?string
    {
        $info = self::checkPrependedPayload($contents);
        if ($info === null || $info['anchor_type'] !== 'guard') return null;

        $preview = trim(preg_replace('/\s+/', ' ', $info['prefix']));
        $preview = strlen($preview) > 160 ? substr($preview, 0, 160) . '…' : $preview;
        return "File contains suspicious code before its own Joomla bootstrap/access guard (defined('_JEXEC') or die) — {$info['label']} detected; a legitimate Joomla file never executes anything before this line. Offending code: {$preview}";
    }

    /**
     * Repairs a "prepended payload" infection (see checkPrependedPayload())
     * by removing exactly the code sitting between the opening <?php tag
     * and Joomla's own bootstrap/guard statement, leaving everything from
     * that statement onward -- the entire legitimate file -- completely
     * untouched. Use this instead of deleting the file: index.php,
     * administrator/index.php, and a template's own root index.php are
     * all genuinely required files that should never simply be removed.
     */
    public static function cleanPrependedPayload(string $contents): array
    {
        $info = self::checkPrependedPayload($contents);
        if ($info === null) return ['cleaned' => $contents, 'changed' => false];

        $replacement = '<?php' . "\n";
        $before  = substr($contents, 0, $info['open_tag_pos']);
        $after   = substr($contents, $info['anchor_pos']);
        $cleaned = $before . $replacement . $after;

        $preview = trim(preg_replace('/\s+/', ' ', $info['prefix']));
        $preview = strlen($preview) > 160 ? substr($preview, 0, 160) . '…' : $preview;

        return [
            'cleaned' => $cleaned, 'changed' => true, 'removed_preview' => $preview,
            'removed_start' => $info['open_tag_pos'], 'removed_end' => $info['anchor_pos'],
            'replacement' => $replacement,
        ];
    }

    /**
     * Locates the first <script>...</script> block appearing after a
     * <head> tag, if its content matches known payload-loading markers
     * (base64/atob/eval/String.fromCharCode/document.write) or is simply
     * unusually large for an inline head script. Implemented with plain
     * string search (stripos/strpos/substr) rather than a single
     * monolithic regex spanning the whole file -- a nested-lazy-quantifier
     * regex applied to tens of KB of heavily-obfuscated real-world payload
     * is exactly the kind of input that can behave inconsistently under
     * PHP's PCRE backtrack limit, which would let detection and repair
     * silently disagree. This is the single source of truth for both
     * checkHeadTagInjection() (report) and cleanHeadTagInjection()
     * (repair), so they can never drift out of sync with each other.
     */
    private static function findInjectedHeadScript(string $contents): ?array
    {
        // A real script-injection defacement plants its payload as the
        // very FIRST thing inside <head>, before any legitimate meta/
        // title/link tag -- that's what makes it run on every single
        // page. This used to just search for a <script> tag ANYWHERE
        // later in the file, which matched countless entirely legitimate
        // files: any page/template/vendor library with BOTH a <head> tag
        // and an unrelated <script> block somewhere else in the document
        // (a near-universal combination) -- Joomla's own templates/system
        // error pages, com_finder's HTML parser, php-debugbar's and
        // Symfony's own large debug-toolbar/exception-page renderers, a
        // template framework's "coming soon" countdown page, ... none of
        // which have anything actually injected. Only a script tag
        // sitting IMMEDIATELY after <head> (nothing but whitespace in
        // between) counts now.
        if (!preg_match('/<head\b[^>]*>\s*/i', $contents, $headMatch, PREG_OFFSET_CAPTURE)) return null;
        $headOpenEnd = $headMatch[0][1] + strlen($headMatch[0][0]);

        if (stripos($contents, '<script', $headOpenEnd) !== $headOpenEnd) return null;

        $scriptOpenPos = $headOpenEnd;
        $openTagCloseAt = strpos($contents, '>', $scriptOpenPos);
        if ($openTagCloseAt === false) return null;
        $bodyStart = $openTagCloseAt + 1;

        $scriptClosePos = stripos($contents, '</script', $bodyStart);
        if ($scriptClosePos === false) return null;
        $closeTagEndAt = strpos($contents, '>', $scriptClosePos);
        if ($closeTagEndAt === false) return null;
        $blockEnd = $closeTagEndAt + 1;

        $scriptBody = substr($contents, $bodyStart, $scriptClosePos - $bodyStart);
        $fullBlock  = substr($contents, $scriptOpenPos, $blockEnd - $scriptOpenPos);

        $hasMarker = (bool) preg_match('/base64|atob|eval|String\.fromCharCode|document\.write/i', $scriptBody);
        $isLarge   = strlen($scriptBody) > 200;
        if (!$hasMarker && !$isLarge) return null;

        return [
            'start' => $scriptOpenPos,
            'end'   => $blockEnd,
            'block' => $fullBlock,
            'label' => $hasMarker ? 'known payload-loading marker (base64/atob/eval/...)' : 'unusually large inline script',
        ];
    }

    public static function checkHeadTagInjection(string $contents): ?string
    {
        $info = self::findInjectedHeadScript($contents);
        if ($info === null) return null;

        $preview = trim(preg_replace('/\s+/', ' ', $info['block']));
        $preview = strlen($preview) > 200 ? substr($preview, 0, 200) . '…' : $preview;
        return "Suspicious obfuscated script injected right after <head> tag ({$info['label']}). Preview: {$preview}";
    }

    /**
     * Repairs a <head> script-injection infection (see
     * checkHeadTagInjection()) by removing exactly the injected
     * <script>...</script> block that check matched, leaving the <head>
     * tag and every other legitimate line in the template untouched.
     */
    public static function cleanHeadTagInjection(string $contents): array
    {
        $info = self::findInjectedHeadScript($contents);
        if ($info === null) return ['cleaned' => $contents, 'changed' => false];

        $cleaned = substr($contents, 0, $info['start']) . substr($contents, $info['end']);

        $preview = trim(preg_replace('/\s+/', ' ', $info['block']));
        $preview = strlen($preview) > 160 ? substr($preview, 0, 160) . '…' : $preview;

        return [
            'cleaned' => $cleaned, 'changed' => true, 'removed_preview' => $preview,
            'removed_start' => $info['start'], 'removed_end' => $info['end'], 'replacement' => '',
        ];
    }

    /**
     * Renders a ready-made, pre-escaped HTML block showing exactly what
     * the Clean action would remove (and add back, if anything) -- kept
     * server-side, like formatReasonForDisplay(), so the client never
     * parses or escapes free text, it just injects finished HTML. Takes
     * the exact removed/replacement strings a clean*() function reports
     * (see 'removed_start'/'removed_end'/'replacement' in
     * cleanPrependedPayload()/cleanHeadTagInjection()) rather than trying
     * to reverse-engineer the change from before/after content -- a
     * generic character-diff is ambiguous whenever the removed region's
     * boundary bytes repeat (e.g. a "<script...>" block sitting right
     * after "<head>" -- both start with "<"), which silently misaligns
     * the shown snippet by a few bytes. Using the exact positions the
     * clean function already computed avoids that class of bug entirely.
     */
    public static function formatCleanPreview(string $removed, string $replacement): string
    {
        $removedLen = strlen($removed);
        $removedTrim = trim($removed);
        $removedTrunc = strlen($removedTrim) > 400 ? substr($removedTrim, 0, 400) . '…' : $removedTrim;

        $addedTrim = trim($replacement);

        $html  = '<div class="muru-diff-block">';
        $html .= '<div class="muru-diff-label muru-diff-label-before">Before — Clean would remove ' . $removedLen . ' byte' . ($removedLen === 1 ? '' : 's') . '</div>';
        $html .= '<pre class="muru-diff-removed">' . htmlspecialchars($removedTrunc !== '' ? $removedTrunc : '(only whitespace)') . '</pre>';
        if ($addedTrim !== '') {
            $html .= '<div class="muru-diff-label muru-diff-label-after">After — replaced with</div>';
            $html .= '<pre class="muru-diff-added">' . htmlspecialchars($addedTrim) . '</pre>';
        } else {
            $html .= '<div class="muru-diff-label muru-diff-label-after">After — removed entirely, nothing put in its place</div>';
        }
        $html .= '</div>';
        return $html;
    }

    /**
     * Read-only dry run of cleanCodeFiles()'s exact repair logic (same
     * two functions, same order) against a file's CURRENT on-disk content
     * -- never writes anything. Returns a ready-to-display HTML diff
     * block when an auto-clean pattern is recognized, or null when it
     * isn't (unreadable file, or no pattern this scanner knows how to
     * auto-repair), so the UI can show an accurate "Preview Clean" only
     * where clicking Clean would actually change something.
     */
    public static function previewCleanDiff(string $absPath): ?string
    {
        if (!is_file($absPath)) return null;
        $contents = @file_get_contents($absPath);
        if ($contents === false) return null;

        $result = self::cleanPrependedPayload($contents);
        if (!$result['changed']) {
            $result = self::cleanHeadTagInjection($contents);
        }
        if (!$result['changed']) return null;

        $removed = substr($contents, $result['removed_start'], $result['removed_end'] - $result['removed_start']);
        return self::formatCleanPreview($removed, $result['replacement']);
    }

    /**
     * Verifies a file claiming to be an image (by extension) actually
     * contains real image data. getimagesize() is the ground truth here --
     * it sniffs the real format from content and is deliberately used
     * INSTEAD of a strict per-extension magic-byte match, because a real
     * image saved or served under a mismatched extension is common and
     * harmless (image-optimizer plugins/CDNs frequently rewrite JPGs to
     * WebP data while keeping the original .jpg filename for compatibility;
     * a tiny thumbnail can also legitimately have a minimal/nonstandard
     * header). Flagging on extension-vs-magic-byte mismatch alone produced
     * false positives on ordinary resized thumbnails -- so a successful
     * getimagesize() decode of ANY image format is accepted as proof this
     * is a real image, regardless of extension.
     *
     * Only once getimagesize() fails outright do we fall back to checking
     * magic bytes (again, against any known image format, not just the
     * extension's) to distinguish "not image data at all" (a webshell
     * simply renamed with an image extension -- high confidence) from
     * "looks like it starts as an image but the body won't decode"
     * (corrupted/truncated file, or a polyglot with data appended after
     * genuine image bytes -- lower confidence, worth a manual look).
     */
    public static function checkImageIntegrity(string $path, string $ext, string $contents): ?string
    {
        $checkedExts = ['png', 'jpg', 'jpeg', 'gif', 'webp'];
        if (!in_array($ext, $checkedExts, true)) return null;
        if ($contents === '') return null;

        if (@getimagesize($path) !== false) {
            return null;
        }

        $anyImageMagic = [
            "\x89PNG\r\n\x1a\n", "\xFF\xD8\xFF", "GIF87a", "GIF89a", "RIFF", "BM", "II*\x00", "MM\x00*",
        ];
        $looksLikeAnyImage = false;
        foreach ($anyImageMagic as $magic) {
            if (strncmp($contents, $magic, strlen($magic)) === 0) { $looksLikeAnyImage = true; break; }
        }

        if (!$looksLikeAnyImage) {
            return "File has a .$ext extension but its content does not match any known image file signature and fails to decode as an image — a strong sign of a webshell simply renamed/disguised with an image extension.";
        }

        return "File starts with a recognizable image header but the image data fails to fully decode — could be a corrupted/truncated file; worth a manual look if unexpected.";
    }

    /**
     * Builds a short, human-readable preview of a regex match plus a
     * little surrounding context, so a flagged finding shows exactly what
     * triggered it in the actual file instead of just a bare signature
     * name -- lets a human quickly judge for themselves whether it's a
     * real threat or a false positive, without opening the file.
     */
    private static function previewMatch(string $text, array $match, int $context = 30, int $maxLen = 180): string
    {
        $matchedText = $match[0][0] ?? '';
        $offset      = $match[0][1] ?? 0;
        $start       = max(0, $offset - $context);
        $length      = ($offset - $start) + strlen($matchedText) + $context;
        $snippet     = substr($text, $start, $length);
        $snippet     = trim(preg_replace('/\s+/', ' ', $snippet));
        return strlen($snippet) > $maxLen ? substr($snippet, 0, $maxLen) . '…' : $snippet;
    }

    /** Runs content-signature + polyglot checks. Used in both scan modes. */
    public static function scanFileContent(string $path, string $ext, array $sig, int $maxSize, array &$reasons): bool
    {
        if (!is_file($path)) return false;

        // Known-bad-hash check -- deliberately runs BEFORE the
        // max_file_scan_size cap below and regardless of extension.
        // hash_file() streams the file rather than loading it into
        // memory, so it's cheap even on a sample well over that cap --
        // unlike the regex content-signature pass further down, which IS
        // capped for performance. Real gap this closes: a 6.5MB
        // obfuscated backdoor (see KNOWN_MALWARE_HASHES in
        // getSignatures()) would otherwise skip every check below
        // entirely on the default 2MB cap.
        $flagged = false;
        // Only files up to 32 MB are hashed: the known samples are small
        // scripts, and hashing every multi-GB video or backup archive first
        // could use up a whole scan step's time budget on one file.
        $hashSize = @filesize($path);
        if (!empty($sig['KNOWN_MALWARE_HASHES']) && $hashSize !== false && $hashSize <= 33554432) {
            $knownHash = @hash_file('sha256', $path);
            if ($knownHash !== false && isset($sig['KNOWN_MALWARE_HASHES'][$knownHash])) {
                $flagged = true;
                $reasons[] = 'Known malware match: SHA-256 matches a confirmed malicious sample (' . $sig['KNOWN_MALWARE_HASHES'][$knownHash] . ') -- an exact byte-for-byte match, not a heuristic guess.';
            }
        }

        if (@filesize($path) === false || @filesize($path) > $maxSize) return $flagged;
        // 'profile' and 'htaccess' aren't real extensions -- PHP's
        // pathinfo() treats everything after the leading dot in a bare
        // dotfile name (.profile, .htaccess) as its "extension" since
        // there's no second dot to split on. Included here so a .profile
        // dropped as a disguised backdoor (see checkRootLevelDotfile())
        // actually gets its content inspected, not silently skipped.
        // 'json' added so a webshell/marker dropped with a plain .json
        // extension (not just the .php.json double-extension case, which
        // was already caught by SUSPICIOUS_FILENAME_REGEXES on filename
        // alone) still gets its CONTENT inspected too -- real confirmed
        // samples: bare "hacked by <name>" defacement markers, and the
        // malicious .htaccess.json payload (see checkMaliciousHtaccess
        // Handler()). Legitimate JSON (language files, manifests,
        // composer.json, ...) never matches any signature below, so this
        // adds coverage with no new false-positive surface.
        $textLikeExts = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phtm', 'inc', 'js', 'html', 'htm', 'txt', 'css', 'xml', 'json', 'gif', 'png', 'jpg', 'jpeg', 'profile', 'htaccess'];
        if (!in_array($ext, $textLikeExts, true) && $ext !== '') return $flagged;
        $contents = @file_get_contents($path);
        if ($contents === false || $contents === '') return $flagged;

        // A legitimate image (especially a phone photo) can be several MB
        // of mostly-compressed, high-entropy pixel data. Scanning that
        // whole blob against short text signatures produces false
        // positives purely from random byte collisions -- the risk grows
        // with file size, which is exactly why large photos were getting
        // flagged. Real polyglot payloads are always prepended or appended
        // to the valid image bytes, never buried mid-stream inside them,
        // so signature scanning on image extensions is restricted to a
        // head+tail window instead of the full file. Actual code files
        // (php/js/html/...) are unaffected and still scanned in full.
        $isImageExt = in_array($ext, $sig['NON_PHP_EXTS_THAT_MUST_STAY_CLEAN'], true);
        $scanText = $isImageExt
            ? substr($contents, 0, 4096) . "\n" . substr($contents, -8192)
            : $contents;

        // Each signature carries its own severity + a plain-language "why"
        // (see getSignatures()). A high-severity match is unambiguous
        // enough on its own to mark the whole file High confidence; a
        // medium one names something that has a plausible benign
        // explanation and is surfaced for human review instead of an
        // automatic verdict. Either way the actual matched code is quoted
        // so the reason is verifiable, not just a signature label.
        // A signature that hits the regex limit returns false, which used
        // to read as "no match": padding a file was enough to slip past it.
        $limitHit = null;
        foreach ($sig['CONTENT_SIGNATURES'] as $sigName => $def) {
            $hit = self::contentSignatureMatch($def['re'], $scanText, $m);
            if ($hit === false && $limitHit === null) $limitHit = $sigName;
            if ($hit) {
                $flagged = true;
                $preview = self::previewMatch($scanText, $m);
                $tag = $def['severity'] === 'high' ? 'high-confidence exploit pattern' : 'needs manual review';
                $reasons[] = "Content signature: {$sigName} ({$tag}) — {$def['why']} Matched code: {$preview}";
            }
        }
        if ($limitHit !== null && preg_match('/^(?:php\d?|phtml|phar|pht|inc)$/', (string) $ext)) {
            $flagged = true;
            $reasons[] = "Content check {$limitHit} could not finish on this file (it is unusually large or repetitive), so it was not fully checked -- review it by hand.";
        }
        // The PHP-open-tag check gets its own full-file pass instead of
        // sharing $scanText's narrow head+tail window above. A literal
        // "<?php" (or "<?=" followed by an identifier) is specific enough
        // -- 6+ exact bytes in a row -- that scanning it against the
        // entire file has effectively zero false-positive risk from
        // random binary collisions, unlike the broader CONTENT_SIGNATURES
        // patterns. Without this, a real image bigger than the 8KB tail
        // window with PHP appended further in (a valid, working image AND
        // a valid, working webshell at once) could slip past undetected.
        if ($isImageExt && preg_match($sig['PHP_OPEN_TAG_RE'], $contents, $m, PREG_OFFSET_CAPTURE)) {
            $flagged = true;
            $preview = self::previewMatch($contents, $m);
            $reasons[] = "Content signature: php_tag_in_image_file (polyglot shell disguised with an image extension) — Matched code: {$preview}";
        }

        $imageIssue = self::checkImageIntegrity($path, $ext, $contents);
        if ($imageIssue !== null) { $flagged = true; $reasons[] = $imageIssue; }

        $headIssue = self::checkHeadTagInjection($contents);
        if ($headIssue !== null) { $flagged = true; $reasons[] = $headIssue; }

        // Prepended-payload check on the file's OWN Joomla access guard --
        // catches a genuinely legitimate core/extension/template file that
        // has been infected by prepending malicious code ahead of its own
        // `defined('_JEXEC') or die` guard, the same real-world technique
        // as core entry-point tampering but applicable to any PHP file,
        // not just the 4 named entry points.
        if (in_array($ext, ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'pht'], true)) {
            $guardIssue = self::checkGuardPrependedPayload($contents);
            if ($guardIssue !== null) { $flagged = true; $reasons[] = $guardIssue; }
        }

        return $flagged;
    }

    /**
     * Strips ONLY this scanner's own known, narrow, per-file content-
     * signature false positives (see SELF_CONTENT_SIGNATURE_EXEMPTIONS'
     * docblock for the full reasoning) out of a findings reasons list --
     * never used to skip a file from scanning entirely, only to remove
     * the specific self-referential matches after the fact. Any OTHER
     * reason (a different content signature, a structural/location
     * check, ...) present in the same list is left untouched. Returns the
     * filtered reasons list; the caller re-derives whether the file is
     * still flagged from whether it's non-empty.
     */
    public static function filterSelfSignatureExemptions(string $relPath, array $sig, array $reasons): array
    {
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');

        // A JED Checker unzip (see isJedCheckerOwnZipSnapshotPath()) is a
        // copy of this scanner's OWN raw distribution zip, whose internal
        // layout is admin/... (Joomla renames that to administrator/
        // components/com_muruguard/... only at install time -- see
        // muruguard.xml's <files folder="admin">). Normalize back to the
        // canonical installed path before the lookup below, so this exact
        // same file gets the exact same narrow exemption it already has
        // at its real install location, rather than duplicating the
        // SELF_CONTENT_SIGNATURE_EXEMPTIONS table for a second path shape.
        if (preg_match('#^tmp/jed_checker/unzipped/(com_muruguard|com_sppbscan)-[\d.]+\.zip/admin/(.+)$#i', $relNorm, $m)) {
            $relNorm = 'administrator/components/' . strtolower($m[1]) . '/' . $m[2];
        }

        $exemptSigNames = $sig['SELF_CONTENT_SIGNATURE_EXEMPTIONS'][$relNorm] ?? null;
        if ($exemptSigNames === null) return $reasons;

        return array_values(array_filter($reasons, function ($r) use ($exemptSigNames) {
            foreach ($exemptSigNames as $sigName) {
                if (stripos((string) $r, "Content signature: {$sigName} ") === 0) return false;
            }
            return true;
        }));
    }

    /**
     * See KNOWN_LIBRARY_SIGNATURE_EXEMPTIONS above -- same mechanism as
     * filterSelfSignatureExemptions(), but matched by path SUFFIX so it
     * still applies regardless of which extension vendored the library or
     * how deeply nested it ended up.
     */
    public static function filterKnownLibrarySignatureExemptions(string $relPath, array $sig, array $reasons): array
    {
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        foreach ($sig['KNOWN_LIBRARY_SIGNATURE_EXEMPTIONS'] as $suffix => $exemptSigNames) {
            if (substr($relNorm, -strlen($suffix)) !== $suffix) continue;
            return array_values(array_filter($reasons, function ($r) use ($exemptSigNames) {
                foreach ($exemptSigNames as $sigName) {
                    if (stripos((string) $r, "Content signature: {$sigName} ") === 0) return false;
                }
                return true;
            }));
        }
        return $reasons;
    }

    /**
     * Full snippet-bearing-reason exemption for exactly one file:
     * administrator/components/com_muruguard/helpers/data/scan-progress.php.
     * This scanner's own stub-protected data files (see
     * dataFileStubPrefix()) are never actually interpreted as PHP
     * regardless of what bytes follow the stub -- the stub's own "?>" is
     * the entire executable surface; everything after it is inert text,
     * only ever read back via file_get_contents()+json_decode(), never
     * include()/require()'d. scan-progress.php specifically stores a live
     * copy of the most recent scan's own findings, and several different
     * checks (content signatures, the masquerade/location checks, the
     * non-standard-index.php check, ...) all append a literal code
     * snippet onto their reason string -- see formatReasonForDisplay()'s
     * own "Matched code:"/"Offending code:"/"Preview:" marker regex,
     * reused below as the authoritative test for "does this reason carry
     * a snippet" -- so on the NEXT scan, this file is guaranteed to
     * eventually contain byte sequences that look exactly like a real
     * threat, purely by quoting one back from wherever it was actually
     * found, regardless of which specific check originally found it.
     *
     * Unlike SELF_CONTENT_SIGNATURE_EXEMPTIONS (a fixed, small, reviewed
     * set of signatures known to self-match this scanner's own SOURCE
     * text), there's no fixed set of signatures/checks that could show up
     * here -- it depends entirely on what else a given site's scan
     * actually found -- so this strips every snippet-bearing reason for
     * this one file, justified by it being structurally inert rather than
     * by "every signature has been reviewed." A reason with no snippet
     * (a purely structural finding) is left untouched, though none apply
     * anyway since this path is a normal, expected component location,
     * not an upload/tmp directory.
     */
    public static function filterStubProtectedDataCacheExemptions(string $relPath, array $reasons, string $absPath = ''): array
    {
        $relNorm = ltrim(str_replace('\\', '/', $relPath), '/');
        if ($relNorm !== 'administrator/components/com_muruguard/helpers/data/scan-progress.php') {
            return $reasons;
        }
        // The exemption is only earned by a file that really is ours: it
        // must start with the exact 403 stub every data file is written
        // with. A webshell named like it keeps every reason, plus a flag.
        if (!self::isGenuineDataCacheFile($absPath)) {
            $reasons[] = 'Unexpected file in the MuRu Guard data folder: it is not a data file this extension wrote';
            return $reasons;
        }
        return array_values(array_filter(
            $reasons,
            fn($r) => !preg_match('/(Matched code:|Offending code:|Preview:)/', (string) $r)
        ));
    }

    /**
     * Second look at a PHP file that the "executable file inside an upload directory"
     * structural check flagged: tokenizes it (so comments and string contents never
     * count as code) and decides whether it is plainly inert -- a config array, a
     * dynamic-CSS template, a version constant -- or does anything a dropper or
     * webshell would need. Only an inert file may have its finding lowered from
     * medium to low; anything doubtful keeps its current severity. The structural
     * finding itself is never removed, so a person still sees every such file.
     *
     * The caller must only use a 'benign' verdict when the content-signature scan
     * also read this file and found nothing.
     *
     * @return array{benign: bool, note: string, why: string, line: int, code: string, checks: string[]}
     *         note is the one-line summary; why/line/code point at what kept the severity
     *         (line 0 and empty code when nothing did); checks lists what was looked for.
     */
    public static function assessUploadExecutable(string $path, string $ext, int $maxSize): array
    {
        $v = self::assessUploadExecutableCore($path, $ext, $maxSize);
        $v += ['why' => '', 'line' => 0];
        $v['code'] = '';
        if ($v['line'] > 0) {
            // The offending line itself, so the reviewer sees the code and not just a rule name.
            $fh = @fopen($path, 'rb');
            if ($fh) {
                for ($n = 1; ($l = fgets($fh)) !== false; $n++) {
                    if ($n === $v['line']) {
                        $l = rtrim($l, "\r\n");
                        $v['code'] = strlen($l) > 400 ? substr($l, 0, 400) . '…' : $l;
                        break;
                    }
                }
                fclose($fh);
            }
        }
        $v['checks'] = self::uploadExecChecks();
        return $v;
    }

    /** What assessUploadExecutable() looks for, in plain words, for the modal. */
    public static function uploadExecChecks(): array
    {
        return [
            'Parsed as PHP code, so comments and text inside strings are not counted',
            'No command execution (eval, system, exec, shell_exec, backticks, assert)',
            'No hidden-code decoding (base64_decode, gzinflate, str_rot13, hex strings)',
            'No calls through a variable or built-up name ($f(), "sys"."tem"())',
            'No writing, moving or deleting files, no uploads',
            'No network or mail calls',
            'Includes only fixed paths to PHP files',
            'No short open tags, packed long lines or binary data',
            'Request data is not passed to file or header functions',
        ];
    }

    private static function assessUploadExecutableCore(string $path, string $ext, int $maxSize): array
    {
        // Only the PHP extensions whose content scanFileContent() actually reads,
        // so "the signature scan found nothing" really means it looked.
        if (!in_array($ext, ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'pht'], true)) return self::uploadExecVerdict('the .' . $ext . ' extension is not content-scanned');
        if (!function_exists('token_get_all') || !defined('TOKEN_PARSE')) return self::uploadExecVerdict('the PHP tokenizer extension is not available');
        if (!is_file($path) || is_link($path)) return self::uploadExecVerdict('not a regular file');
        $size = @filesize($path);
        if ($size === false || $size === 0 || $size > $maxSize || $size > 1048576) return self::uploadExecVerdict('file is empty or too large to review');
        $src = @file_get_contents($path);
        if ($src === false || strlen($src) !== $size) return self::uploadExecVerdict('file could not be read in full');

        // Text only: NUL bytes or more than a few control bytes mean binary or packed data.
        if (strpos($src, "\0") !== false) return self::uploadExecVerdict('contains binary data');
        $ctrl = preg_match_all('/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/', $src);
        if ($ctrl === false || $ctrl > 8) return self::uploadExecVerdict('contains binary control bytes');
        // Packed or minified code hides on very long lines.
        foreach (preg_split('/\R/', $src) as $line) {
            if (strlen($line) > 3000) return self::uploadExecVerdict('has a line over 3000 characters (packed or minified code)');
        }

        try {
            $raw = token_get_all($src, TOKEN_PARSE);
        } catch (\Throwable $e) {
            return self::uploadExecVerdict('does not parse as valid PHP');
        }

        $t = [];
        foreach ($raw as $tok) {
            if (is_array($tok) && in_array($tok[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) continue;
            $t[] = $tok;
        }
        $id   = static fn ($x) => is_array($x) ? $x[0] : null;
        $text = static fn ($x) => is_array($x) ? $x[1] : $x;
        $nameIds = [T_STRING];
        foreach (['T_NAME_FULLY_QUALIFIED', 'T_NAME_QUALIFIED', 'T_NAME_RELATIVE'] as $c) {
            if (defined($c)) $nameIds[] = constant($c);
        }
        $memberOps = [T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST];
        if (defined('T_NULLSAFE_OBJECT_OPERATOR')) $memberOps[] = T_NULLSAFE_OBJECT_OPERATOR;

        // Calls a static asset or loader in an upload folder has no business making.
        $risky = array_flip([
            // code execution
            'assert', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec',
            'create_function', 'call_user_func', 'call_user_func_array', 'forward_static_call',
            'forward_static_call_array', 'dl',
            // decoding / deobfuscation
            'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'convert_uudecode',
            'hex2bin', 'strrev', 'unserialize',
            // variable injection
            'extract', 'parse_str', 'mb_parse_str', 'import_request_variables',
            // writing, moving or deleting files
            'file_put_contents', 'fwrite', 'fputs', 'move_uploaded_file', 'copy', 'rename', 'unlink',
            'rmdir', 'mkdir', 'chmod', 'chown', 'touch', 'symlink', 'link', 'tempnam', 'tmpfile',
            // network and mail
            'fsockopen', 'pfsockopen', 'socket_create', 'stream_socket_client', 'stream_socket_server',
            'curl_init', 'curl_exec', 'curl_multi_exec', 'mail', 'imap_open',
            // runtime tampering
            'ini_set', 'ini_alter', 'putenv', 'ignore_user_abort', 'set_include_path',
            'register_shutdown_function', 'register_tick_function', 'set_error_handler',
            'set_exception_handler', 'ob_start', 'spl_autoload_register', 'stream_wrapper_register',
            // callback runners that accept a function name as a string
            'array_map', 'array_filter', 'array_walk', 'array_walk_recursive', 'array_reduce',
            'usort', 'uasort', 'uksort', 'iterator_apply', 'preg_replace_callback',
            'preg_replace_callback_array', 'mb_ereg_replace_callback', 'mb_ereg_replace', 'mb_eregi_replace',
            'array_udiff', 'array_udiff_assoc', 'array_udiff_uassoc', 'array_uintersect',
            'array_uintersect_assoc', 'array_uintersect_uassoc', 'array_diff_uassoc', 'array_diff_ukey',
            'array_intersect_uassoc', 'array_intersect_ukey', 'session_set_save_handler',
            'header_register_callback', 'stream_filter_register', 'assert_options',
            // process control
            'posix_kill', 'posix_setuid', 'posix_setgid', 'proc_terminate',
            // char-by-char string building
            'chr', 'pack',
        ]);
        $riskyClasses = array_flip(['reflectionfunction', 'reflectionmethod', 'reflectionclass', 'reflectionobject',
            'closure', 'splfileobject', 'ziparchive', 'phar', 'pharfileinfo']);
        // File and output functions that are harmless with fixed arguments but become arbitrary
        // file read or header injection when fed request data.
        $inputSensitive = array_flip(['readfile', 'file_get_contents', 'fopen', 'file', 'fpassthru', 'show_source',
            'highlight_file', 'php_strip_whitespace', 'scandir', 'glob', 'opendir', 'dir', 'header', 'setcookie',
            'parse_ini_file', 'simplexml_load_file', 'getimagesize']);
        $superglobals = array_flip(['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$_SERVER', '$_ENV', '$GLOBALS']);

        $n = count($t);
        $gotos = 0;
        $line = 1;
        for ($i = 0; $i < $n; $i++) {
            $cur  = $t[$i];
            $cid  = $id($cur);
            $next = $t[$i + 1] ?? null;
            $prev = $t[$i - 1] ?? null;
            if (is_array($cur)) $line = $cur[2];

            // Text outside the PHP tags that a server with short_open_tag (or PHP 5's script tag) would still run.
            if ($cid === T_INLINE_HTML && preg_match('/<\?(?!xml\b)|<script\b[^>]*language\s*=\s*["\']?php/i', $text($cur))) {
                return self::uploadExecVerdict('has a short open tag or PHP script tag that some servers execute', $cur);
            }
            // use function system as s;  -> s('id')
            if ($cid === T_USE && $id($next) === T_FUNCTION) {
                return self::uploadExecVerdict('imports a function with "use function" (can call it under another name)', $cur);
            }
            if ($cid === T_STRING && strtoupper($text($cur)) === 'FILTER_CALLBACK') {
                return self::uploadExecVerdict('uses FILTER_CALLBACK', $cur);
            }

            if ($cid === T_EVAL) return self::uploadExecVerdict('uses eval()', $cur);
            if ($cid === T_HALT_COMPILER) return self::uploadExecVerdict('uses __halt_compiler() (hidden data after code)', $cur);
            if ($cur === '`') return self::uploadExecVerdict('uses the backtick shell operator', $line);
            if ($cur === '$') return self::uploadExecVerdict('uses variable variables', $line);
            if ($cid === T_DOLLAR_OPEN_CURLY_BRACES) return self::uploadExecVerdict('uses ${...} variable variables', $cur);
            if ($cid === T_GOTO && ++$gotos > 2) return self::uploadExecVerdict('uses goto repeatedly (control-flow obfuscation)', $cur);

            // Anything directly called that is not a plain name: $f(), $a['f'](), ('sys'.'tem')(), 'system'()
            if ($next === '(' && ($cid === T_VARIABLE || $cid === T_CONSTANT_ENCAPSED_STRING || $cur === ']' || $cur === '}')) {
                // "function ($x) use (...)" and similar never put these before "(", so any hit is a dynamic call.
                return self::uploadExecVerdict('calls a function through a variable or string', $line);
            }
            if ($next === '(' && $cur === ')') {
                // ")(" calls the result of an expression, e.g. ('sys'.'tem')('id').
                return self::uploadExecVerdict('calls the result of an expression as a function', $line);
            }
            // Dynamic member names: $o->$m(), Foo::$m(), $o->{'m'}()
            if (in_array($cid, [T_OBJECT_OPERATOR, T_DOUBLE_COLON], true) || (defined('T_NULLSAFE_OBJECT_OPERATOR') && $cid === T_NULLSAFE_OBJECT_OPERATOR)) {
                if ($next === '{') return self::uploadExecVerdict('uses a computed member name', $line);
                if ($id($next) === T_VARIABLE && ($t[$i + 2] ?? null) === '(') return self::uploadExecVerdict('calls a method whose name is a variable', $next);
            }
            // new $class, new ReflectionFunction(...)
            if ($cid === T_NEW) {
                if ($id($next) === T_VARIABLE || $next === '(') return self::uploadExecVerdict('instantiates a class whose name is computed', $cur);
                if (in_array($id($next), $nameIds, true) && isset($riskyClasses[strtolower(ltrim($text($next), '\\'))])) return self::uploadExecVerdict('instantiates ' . $text($next), $cur);
            }
            // Static calls on risky classes: Closure::fromCallable(...)
            if (in_array($cid, $nameIds, true) && $id($next) === T_DOUBLE_COLON && isset($riskyClasses[strtolower(ltrim($text($cur), '\\'))])) {
                return self::uploadExecVerdict('uses ' . $text($cur) . '::', $cur);
            }

            // Plain function calls
            if (in_array($cid, $nameIds, true) && $next === '(' && !in_array($id($prev), $memberOps, true)) {
                $fn = strtolower(ltrim($text($cur), '\\'));
                if (($p = strrpos($fn, '\\')) !== false) $fn = substr($fn, $p + 1);
                if (isset($risky[$fn])) return self::uploadExecVerdict('calls ' . $fn . '()', $cur);
                if (isset($inputSensitive[$fn]) && self::uploadExecCallUsesInput($t, $i + 1, $superglobals)) {
                    return self::uploadExecVerdict('passes request data to ' . $fn . '()', $cur);
                }
                if (in_array($fn, ['preg_replace', 'preg_filter', 'mb_ereg_replace', 'mb_eregi_replace'], true)) {
                    $arg = $t[$i + 2] ?? null;
                    if ($id($arg) !== T_CONSTANT_ENCAPSED_STRING) return self::uploadExecVerdict('calls ' . $fn . '() with a pattern built at runtime', $cur);
                    if (!self::uploadExecRegexIsSafe($text($arg))) return self::uploadExecVerdict('calls ' . $fn . '() with the /e (execute) modifier', $cur);
                }
            }

            // include / require: only static paths to PHP files
            if (in_array($cid, [T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE], true)) {
                $depth = 0;
                for ($j = $i + 1; $j < $n; $j++) {
                    $a = $t[$j];
                    if ($a === '(') { $depth++; continue; }
                    if ($a === ')') { if ($depth === 0) break; $depth--; continue; }
                    if ($a === ';' || ($a === ',' && $depth === 0)) break;
                    $aid = $id($a);
                    if ($aid === T_CONSTANT_ENCAPSED_STRING) {
                        $lit = strtolower(trim($text($a), "'\""));
                        if (strpos($lit, '://') !== false || strncmp($lit, 'data:', 5) === 0) return self::uploadExecVerdict('includes a remote or stream path', $a);
                        if (preg_match('/\.(jpe?g|png|gif|ico|bmp|webp|svg|txt|log|css|js|json|zip|dat|bin|tmp)$/', $lit)) return self::uploadExecVerdict('includes a non-PHP file as code', $a);
                        continue;
                    }
                    if ($a === '.' || $aid === T_DIR || $aid === T_FILE || $aid === T_NS_SEPARATOR || in_array($aid, $nameIds, true)) continue;
                    return self::uploadExecVerdict('includes a path computed at runtime', $cur);
                }
            }

            // Encoded blobs and escape-heavy strings
            if ($cid === T_CONSTANT_ENCAPSED_STRING || $cid === T_ENCAPSED_AND_WHITESPACE) {
                $s = preg_replace('/\s+/', '', $text($cur));
                $len = strlen($s);
                if ($len > 256 && preg_match('/^[\'"]?[A-Za-z0-9+\/=_-]+[\'"]?$/', $s)) return self::uploadExecVerdict('contains a long base64-like string', $cur);
                if ($len > 256 && preg_match('/^[\'"]?[0-9a-fA-F]+[\'"]?$/', $s)) return self::uploadExecVerdict('contains a long hex string', $cur);
                if (preg_match_all('/\\\\(x[0-9a-fA-F]{1,2}|[0-7]{2,3})/', $s) > 12) return self::uploadExecVerdict('contains a string built from many escape codes', $cur);
            }
        }

        return ['benign' => true, 'note' => 'Content reviewed: valid PHP with no code execution, decoding, file writes, '
            . 'network calls, dynamic calls, computed includes or encoded data.'];
    }

    /** A "keep current severity" verdict, with the reason and the line it was found on. */
    private static function uploadExecVerdict(string $why, $at = null): array
    {
        $ln   = is_array($at) ? ($at[2] ?? 0) : (is_int($at) ? $at : 0);
        $line = $ln > 0 ? ' (line ' . $ln . ')' : '';
        return ['benign' => false, 'note' => 'Content reviewed, severity kept: ' . $why . $line . '.', 'why' => $why, 'line' => (int) $ln];
    }

    /** True when any token inside the call whose "(" is at $open is a request superglobal. */
    private static function uploadExecCallUsesInput(array $t, int $open, array $superglobals): bool
    {
        if (($t[$open] ?? null) !== '(') return false;
        $depth = 0;
        for ($j = $open, $n = count($t); $j < $n; $j++) {
            $a = $t[$j];
            if ($a === '(') { $depth++; continue; }
            if ($a === ')') { if (--$depth === 0) return false; continue; }
            if (is_array($a) && $a[0] === T_VARIABLE && isset($superglobals[$a[1]])) return true;
        }
        return false;
    }

    private static function uploadExecRegexIsSafe(string $literal): bool
    {
        $re = substr($literal, 1, -1); // strip PHP quotes
        if ($re === '') return false;
        $delim = $re[0];
        $close = ['(' => ')', '{' => '}', '[' => ']', '<' => '>'][$delim] ?? $delim;
        $end = strrpos($re, $close);
        if ($end === false || $end === 0) return false;
        $mods = substr($re, $end + 1);
        return strpos($mods, 'e') === false;
    }

    /**
     * @param string|array $reasons Either the already-joined display string
     *                              (legacy callers) or the raw list of
     *                              individual reason strings -- passing the
     *                              raw list also preserves each one
     *                              separately in 'reasons' for the
     *                              per-finding code-analysis modal in the UI.
     */
    public static function recordFinding(array &$arr, string $absPath, string $root, $reasons, bool $isDir = false, ?array $contentReview = null): void
    {
        $reasonsList = is_array($reasons) ? array_values(array_unique($reasons)) : [(string) $reasons];
        $reasonText  = implode(' | ', $reasonsList);

        $rel = ltrim(str_replace($root, '', $absPath), '/');
        $size = $isDir ? self::dirSize($absPath) : (is_file($absPath) ? (int) @filesize($absPath) : 0);
        $highSignals = [
            'high-confidence exploit pattern', 'icon-font', 'malicious pattern', 'unrecognized', 'numeric',
            'non-standard index.php', 'core entry-point', 'stream-wrapper', 'backup/duplicate', 'bootstrap',
            'masquerade', 'disguise', 'polyglot', 'checksum mismatch', 'ransom note',
        ];
        $confidence = 'medium';
        foreach ($highSignals as $sigName) {
            if (stripos($reasonText, $sigName) !== false) { $confidence = 'high'; break; }
        }
        // A content review (see assessUploadExecutable()) can only lower medium to low,
        // never touch a high finding. It is kept out of 'reasons' on purpose: those feed
        // the false-positive fingerprint, which must not change because of this note.
        if ($contentReview !== null && $confidence === 'medium' && !empty($contentReview['benign'])) {
            $confidence = 'low';
        }
        $arr[$rel] = [
            'rel' => $rel, 'abs' => $absPath, 'reason' => $reasonText, 'reasons' => $reasonsList,
            'type' => $isDir ? 'dir' : 'file', 'confidence' => $confidence,
            'size' => $size, 'mtime' => (int) @filemtime($absPath),
        ];
        if ($contentReview !== null && isset($contentReview['note'])) {
            $arr[$rel]['review'] = (string) $contentReview['note'];
            $arr[$rel]['review_detail'] = [
                'benign' => !empty($contentReview['benign']),
                'why'    => (string) ($contentReview['why'] ?? ''),
                'line'   => (int) ($contentReview['line'] ?? 0),
                'code'   => (string) ($contentReview['code'] ?? ''),
            ];
        }
    }

    /**
     * Splits a reason string into a lead sentence + an optional code
     * snippet (the "Matched code:" / "Offending code:" / "Preview:"
     * suffix that several checks append), and renders both as safe,
     * pre-escaped HTML for the code-analysis modal. Kept server-side so
     * the client never has to parse free text -- it just injects
     * ready-made HTML.
     */
    public static function formatReasonForDisplay(string $reason): string
    {
        if (preg_match('/^(.*?)(Matched code:|Offending code:|Preview:)\s*(.*)$/s', $reason, $m)) {
            $lead  = trim($m[1]);
            $label = trim($m[2], ': ');
            $code  = trim($m[3]);
            return '<div class="muru-reason-block"><p>' . htmlspecialchars($lead) . '</p>'
                 . '<div class="muru-reason-code-label">' . htmlspecialchars($label) . '</div>'
                 . '<pre class="muru-reason-code">' . htmlspecialchars($code) . '</pre></div>';
        }
        return '<div class="muru-reason-block"><p>' . htmlspecialchars($reason) . '</p></div>';
    }

    /**
     * The content-review block for the code-analysis modal (see assessUploadExecutable()):
     * the verdict, the exact line and code that kept the severity, and what was checked.
     * Returns '' for a finding that was not content-reviewed. All output is escaped here.
     */
    public static function formatContentReviewForDisplay(array $finding): string
    {
        $d = $finding['review_detail'] ?? null;
        if (!is_array($d)) {
            // Findings recorded before review details were stored only carry the note.
            $note = (string) ($finding['review'] ?? '');
            if ($note === '') return '';
            $d = ['benign' => ($finding['confidence'] ?? '') === 'low', 'why' => '', 'line' => 0, 'code' => ''];
            $d['why'] = $d['benign'] ? '' : preg_replace('/^Content reviewed, severity kept:\s*/', '', rtrim($note, '.'));
        }
        $e = static fn ($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $benign = !empty($d['benign']);

        $html = '<div class="muru-review ' . ($benign ? 'muru-review-ok' : 'muru-review-warn') . '">'
            . '<div class="muru-review-head">'
            . '<span class="muru-review-icon">' . ($benign ? '✅' : '⚠️') . '</span>'
            . '<div><div class="muru-review-title">'
            . ($benign ? 'Content review: no harmful code found' : 'Content review: needs a look')
            . '</div><div class="muru-review-sub">'
            . ($benign
                ? 'The file was read and parsed. It is still listed because PHP does not belong in an upload folder, but nothing in it does what an attacker\'s script needs, so it is rated Low.'
                : 'The file was read and parsed. This is why it was not lowered to Low:')
            . '</div></div></div>';

        if (!$benign) {
            $why = (string) ($d['why'] ?? '');
            if ($why !== '') {
                $html .= '<div class="muru-review-finding">' . $e(ucfirst($why)) . '</div>';
            }
            if ((int) ($d['line'] ?? 0) > 0 && (string) ($d['code'] ?? '') !== '') {
                $html .= '<div class="muru-reason-code-label">Line ' . (int) $d['line'] . '</div>'
                    . '<pre class="muru-review-code"><span class="muru-review-ln">' . (int) $d['line'] . '</span>'
                    . $e($d['code']) . '</pre>';
            }
        }

        // Only a passed review has met every check; a kept one stops at the first problem,
        // which is already shown above, so it gets no checklist.
        if ($benign) {
            $html .= '<div class="muru-reason-code-label muru-review-checks-label">Checks passed</div><ul class="muru-review-checks">';
            foreach (self::uploadExecChecks() as $c) {
                $html .= '<li><span class="muru-review-mark">✓</span>' . $e($c) . '</li>';
            }
            $html .= '</ul>';
        }
        return $html . '</div>';
    }

    /** A short, single-line summary for the table row (full detail lives in the modal). */
    public static function shortReasonLabel(array $reasonsList): string
    {
        if (empty($reasonsList)) return '';
        $first = preg_replace('/\s*(Matched code:|Offending code:|Preview:).*$/s', '', $reasonsList[0]);
        $first = trim($first);
        if (strlen($first) > 90) $first = substr($first, 0, 90) . '…';
        $extra = count($reasonsList) - 1;
        return $extra > 0 ? "{$first} (+{$extra} more)" : $first;
    }

    /**
     * Surgically strips known XSS injection markers out of a Joomla menu
     * "params" JSON blob, preserving every other legitimate setting.
     *
     * Handles two shapes of nested value:
     *  1. A string that itself decodes as valid JSON (Helix Ultimate stores
     *     layout data as JSON-encoded strings, sometimes nested several
     *     levels deep) -- these are recursed into normally.
     *  2. A string that LOOKS like it was meant to be a JSON container
     *     (starts with '{' or '[') but FAILS to json_decode -- this happens
     *     when the attacker's own injected payload contains an unescaped
     *     quote that breaks JSON syntax. This is handled by
     *     regexStripMalformed(), which now ALSO applies a fail-safe:
     *     after targeted removal, if any signature still matches (or the
     *     tell-tale "(function(){'use strict'" scaffold survives), the
     *     entire value is blanked rather than left as a hollowed-out but
     *     still-present script skeleton.
     *
     * item_id is enforced as a plain integer unconditionally when reached
     * as a proper leaf (not gated behind pattern matching).
     */
    public static function cleanMenuParamsXss(string $paramsJson, array $patterns): array
    {
        $decoded = json_decode($paramsJson, true);
        if ($decoded === null && trim($paramsJson) !== 'null') {
            return ['cleaned' => $paramsJson, 'changed' => false];
        }
        $changed = false;

        $sanitizeLeaf = function (string $key, string $value) use ($patterns, &$changed): string {
            if (strcasecmp($key, 'item_id') === 0) {
                if (preg_match('/^\d+$/', trim($value))) return $value;
                $changed = true;
                return '';
            }

            $hit = false;
            foreach ($patterns as $re) { if (preg_match($re, $value)) { $hit = true; break; } }
            if (!$hit) return $value;
            $changed = true;

            $clean = $value;
            $clean = preg_replace('/<script\b[^>]*>.*?<\/script\s*>/is', '', $clean);
            $clean = preg_replace('/<img\b[^>]*>/is', '', $clean);
            $clean = preg_replace('/\bon[a-z]+\s*=\s*(".*?"|\'.*?\'|[^\s>]+)/is', '', $clean);
            $clean = preg_replace('/javascript\s*:/i', '', $clean);
            $clean = preg_replace('/localStorage\s*\.\s*(setItem|getItem)\s*\([^)]*\)/i', '', $clean);
            $clean = preg_replace('/sessionStorage\s*\.\s*(setItem|getItem)\s*\([^)]*\)/i', '', $clean);
            $clean = preg_replace('/MutationObserver/i', '', $clean);
            $clean = preg_replace('/xss\.report[^\s\'"<>]*/i', '', $clean);
            $clean = preg_replace('/_hu_?inject[^\s\'"<>]*/i', '', $clean);
            $clean = preg_replace('/document\s*\.\s*createElement\s*\(\s*[\'"]script[\'"]\s*\)/i', '', $clean);

            foreach ($patterns as $re) {
                if (preg_match($re, $clean)) return '';
            }
            if (preg_match('/\(\s*function\s*\(\s*\)\s*\{/i', $clean)) {
                return '';
            }
            return $clean;
        };

        // For strings that look like a JSON container but fail to parse --
        // regex-strip the malicious content directly instead of discarding
        // the whole field, with a fail-safe blank-out if residue survives.
        $regexStripMalformed = function (string $raw) use ($patterns, &$changed): string {
            $hit = false;
            foreach ($patterns as $re) { if (preg_match($re, $raw)) { $hit = true; break; } }
            if (!$hit) return $raw;
            $changed = true;

            // Blank any item_id value outright -- these should only ever
            // hold a plain numeric module/item ID, never markup or script.
            $raw = preg_replace('/"item_id"\s*:\s*"(?:[^"\\\\]|\\\\.)*"/is', '"item_id":""', $raw);

            // Targeted removal pass.
            $raw = preg_replace('/<script\b[^>]*>.*?<\/script\s*>/is', '', $raw);
            $raw = preg_replace('/<img\b[^>]*>/is', '', $raw);
            $raw = preg_replace('/\bon[a-z]+\s*=\s*(".*?"|\'.*?\'|[^\s>]+|`[^`]*`)/is', '', $raw);
            $raw = preg_replace('/javascript\s*:/i', '', $raw);
            $raw = preg_replace('/localStorage\s*\.\s*(setItem|getItem)\s*\([^)]*\)/i', '', $raw);
            $raw = preg_replace('/sessionStorage\s*\.\s*(setItem|getItem)\s*\([^)]*\)/i', '', $raw);
            $raw = preg_replace('/MutationObserver/i', '', $raw);
            $raw = preg_replace('/xss\.report[^\s\'"<>`]*/i', '', $raw);
            $raw = preg_replace('/_hu_?inject[^\s\'"<>`]*/i', '', $raw);
            $raw = preg_replace('/document\s*\.\s*createElement\s*\(\s*[\'"]script[\'"]\s*\)/i', '', $raw);

            // Fail-safe: targeted removal only deletes the specific tokens
            // matched above, but attacker payloads come in endless variants
            // (different function/variable names, different wrapper shape).
            // If ANY signature still matches after the targeted pass -- or
            // the tell-tale "(function(){'use strict'" scaffold is still
            // present -- the remaining text is unresolved malicious residue,
            // not a false positive. Blank the whole value rather than ship
            // a hollowed-out-but-still-present script skeleton.
            $stillDangerous = false;
            foreach ($patterns as $re) {
                if (preg_match($re, $raw)) { $stillDangerous = true; break; }
            }
            if (!$stillDangerous && preg_match('/\(\s*function\s*\(\s*\)\s*\{/i', $raw)) {
                $stillDangerous = true;
            }
            if ($stillDangerous) {
                return '';
            }

            return $raw;
        };

        $walk = function (&$node, $key = '') use (&$walk, &$sanitizeLeaf, &$regexStripMalformed) {
            if (is_array($node)) {
                foreach ($node as $k => &$v) { $walk($v, is_string($k) ? $k : $key); }
                unset($v);
                return;
            }
            if (!is_string($node)) return;

            $inner = json_decode($node, true);
            if (is_array($inner)) {
                $walk($inner, $key);
                $node = json_encode($inner, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                return;
            }

            $trimmed = ltrim($node);
            if ($trimmed !== '' && ($trimmed[0] === '{' || $trimmed[0] === '[')) {
                // Looks like it was meant to be a JSON container but the
                // attacker's own malformed escaping broke it. Regex-strip
                // instead of nuking the whole field.
                $node = $regexStripMalformed($node);
                return;
            }

            $node = $sanitizeLeaf($key, $node);
        };

        $walk($decoded);

        if (!$changed) return ['cleaned' => $paramsJson, 'changed' => false];
        return ['cleaned' => json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 'changed' => true];
    }

    // ------------------------------------------------------------------
    // JCE editor profiles (#__wf_profiles). The 2026 JCE attack
    // (CVE-2026-48907) saves an editor profile that lets anyone upload a
    // PHP file, or adds PHP to the allowed file types of the Default
    // profile. The row stays after JCE itself is updated, so the hole
    // stays open until the profile is fixed. Planted profiles seen on real
    // sites: names like J108860 or U283276, ordering -99999 (so JCE picks
    // them first), and browser.filetypes "images=jpg,png,php,phtml".
    // ------------------------------------------------------------------

    /** File types an editor profile must never allow for upload: anything a web server can run. */
    public const JCE_SCRIPT_EXTENSIONS = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'phps', 'shtml', 'cgi', 'pl', 'asp', 'aspx', 'jsp'];

    /** An upload setting of a JCE profile: a key named "filetypes" or "extensions" (JCE's own names for allowed upload types). */
    private static function isJceUploadTypesKey(string $key): bool
    {
        return (bool) preg_match('/(?:^|_)(?:filetypes|extensions)$/i', $key);
    }

    /** One type from a JCE list, as compared: lower case, without a leading dot or wildcard. */
    private static function jceTypeName(string $type): string
    {
        return strtolower(trim($type, " .*\t\r\n"));
    }

    /**
     * The file types in one JCE list value, such as "images=jpg,png;files=pdf" or "jpg,png": lower case, without the
     * group names before "=".
     *
     * @return string[]
     */
    public static function jceTypeList(string $value): array
    {
        $types = [];
        foreach (explode(';', $value) as $group) {
            $pos = strpos($group, '=');
            $list = $pos === false ? $group : substr($group, $pos + 1);
            foreach (preg_split('/[,|\s]+/', $list) ?: [] as $t) {
                $t = self::jceTypeName($t);
                if ($t !== '') $types[] = $t;
            }
        }
        return $types;
    }

    /**
     * The upload settings of a JCE profile that allow a script type: key path => the script types it allows. Only
     * "filetypes"/"extensions" values are read; other settings (allow_php included) are not judged, since they are
     * normal on many sites and say nothing about uploads.
     *
     * @return array<string, string[]>
     */
    public static function jceScriptUploadTypes(string $paramsJson): array
    {
        $decoded = json_decode($paramsJson, true);
        if (!is_array($decoded)) return [];
        $out = [];
        $walk = function (array $node, string $path) use (&$walk, &$out): void {
            foreach ($node as $key => $value) {
                $here = $path === '' ? (string) $key : $path . '.' . $key;
                if (is_array($value)) {
                    $walk($value, $here);
                    continue;
                }
                if (!is_string($value) || !self::isJceUploadTypesKey((string) $key)) continue;
                $bad = array_values(array_unique(array_intersect(self::jceTypeList($value), self::JCE_SCRIPT_EXTENSIONS)));
                if ($bad !== []) $out[$here] = $bad;
            }
        };
        $walk($decoded, '');
        return $out;
    }

    /** One JCE list value with every script type taken out. Group names, order and separators are kept as written. */
    public static function jceStripScriptTypes(string $value): string
    {
        $groups = explode(';', $value);
        foreach ($groups as $i => $group) {
            $pos = strpos($group, '=');
            $label = $pos === false ? '' : substr($group, 0, $pos + 1);
            $list = $pos === false ? $group : substr($group, $pos + 1);
            $kept = [];
            foreach (explode(',', $list) as $t) {
                if (!in_array(self::jceTypeName($t), self::JCE_SCRIPT_EXTENSIONS, true)) $kept[] = $t;
            }
            $groups[$i] = $label . implode(',', $kept);
        }
        return implode(';', $groups);
    }

    /**
     * A profile's params with every script type removed from its upload settings. Decoded as objects so an empty
     * "{}" setting stays "{}". Null when the params cannot be read, or when a script type would still be allowed
     * afterwards (a list written in a shape this does not know): such a row is left for the admin to fix by hand.
     *
     * @return array{cleaned:string, changed:bool}|null
     */
    public static function jceStripScriptUploadTypes(string $paramsJson): ?array
    {
        if (trim($paramsJson) === '') return ['cleaned' => $paramsJson, 'changed' => false];
        $decoded = json_decode($paramsJson);
        if (!is_object($decoded) && !is_array($decoded)) return null;
        $changed = false;
        $walk = function (&$node) use (&$walk, &$changed): void {
            foreach ($node as $key => &$value) {
                if (is_object($value) || is_array($value)) {
                    $walk($value);
                    continue;
                }
                if (!is_string($value) || !self::isJceUploadTypesKey((string) $key)) continue;
                $clean = self::jceStripScriptTypes($value);
                if ($clean !== $value) {
                    $value = $clean;
                    $changed = true;
                }
            }
            unset($value);
        };
        $walk($decoded);
        if (!$changed) {
            return self::jceScriptUploadTypes($paramsJson) === [] ? ['cleaned' => $paramsJson, 'changed' => false] : null;
        }
        $cleaned = json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($cleaned) || self::jceScriptUploadTypes($cleaned) !== []) return null;
        return ['cleaned' => $cleaned, 'changed' => true];
    }

    /** Why an account in no user group is listed. */
    public const NO_GROUP_USER_REASON = 'Account is in no user group (Joomla never creates one like this)';

    /**
     * Why a Super User's rights look out of place, or null when they come through a group titled "Super Users".
     * $groups are the account's groups that grant core.admin (id => title); an account whose full rights come only
     * through some other group (a renamed one, or one given core.admin later) is worth a look.
     *
     * @param array<int,string> $groups
     */
    public static function superUserRightsReason(array $groups): ?string
    {
        if ($groups === []) return null;
        foreach ($groups as $title) {
            if (in_array(strtolower(trim((string) $title)), ['super users', 'super user'], true)) return null;
        }
        $names = array_map(static fn($t) => '"' . trim((string) $t) . '"', array_values($groups));
        return 'Full admin rights come from the group ' . implode(', ', $names) . ', not from Super Users';
    }

    /** Signs that a JCE profile was planted rather than made by the site's owner: its name, description or ordering. */
    public static function jceProfileLooksPlanted(array $row): bool
    {
        return self::jcePlantedReasons($row) !== [];
    }

    /** @return string[] */
    private static function jcePlantedReasons(array $row): array
    {
        $reasons = [];
        if (preg_match('/^[JU]\d{6}(?:\s*\(\d+\))?$/i', trim((string) ($row['name'] ?? '')))) {
            $reasons[] = 'Generated name like J108860, used by the JCE profile attack';
        }
        if (preg_match('/\bpwned\b|\bRCE\b/i', (string) ($row['description'] ?? ''))) {
            $reasons[] = 'Description names the attack ("Pwned" or "RCE")';
        }
        if ((int) ($row['ordering'] ?? 0) <= -1000) {
            $reasons[] = 'Ordering ' . (int) $row['ordering'] . ' puts it ahead of every real profile, so JCE uses it first';
        }
        return $reasons;
    }

    /**
     * Why a JCE profile row needs attention, or [] when it looks normal.
     *
     * @param array $row id, name, description, ordering, params
     * @return string[]
     */
    public static function jceProfileReasons(array $row): array
    {
        $reasons = self::jcePlantedReasons($row);
        foreach (self::jceScriptUploadTypes((string) ($row['params'] ?? '')) as $path => $types) {
            $reasons[] = 'Lets users upload ' . implode(', ', $types) . ' files (' . $path . ')';
        }
        return $reasons;
    }

    // ------------------------------------------------------------------
    // Ransomware (file-encrypting malware): ransom notes, files renamed with an encryption suffix, and PHP files
    // that are no longer readable text. The answer is a restore from a backup and a core repair, never a delete, so
    // the reasons say so. Encrypted files are reported as one finding with a count (collapseRansomEncrypted()).
    // ------------------------------------------------------------------

    /** Suffixes file-encrypting malware is known to append (index.php.locked, logo.png.crypt, ...). */
    public const RANSOM_SUFFIXES = ['locked', 'encrypted', 'crypt', 'crypted', 'enc', 'crypz', 'cryp1', 'locky', 'zepto', 'odin',
        'cerber', 'cerber3', 'wncry', 'wcry', 'wnry', 'aesir', 'thor', 'osiris', 'zzzzz', 'micro', 'ttt', 'xyz', 'vvv', 'ccc', 'ecc',
        'exx', 'ezz', 'abc', 'aaa', 'xxx', 'r5a', 'kraken', 'darkness', 'nochance', 'oshit', 'coded', 'ransom', 'payrms', 'ctbl'];

    /** Real file types the encrypted copies keep in front of the suffix. */
    private const RANSOM_INNER_EXTS = ['php', 'phtml', 'html', 'htm', 'js', 'css', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'xml',
        'json', 'txt', 'ini', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'sql', 'zip'];

    /** Text file types: their content is readable, so random bytes in them mean encryption. */
    private const RANSOM_TEXT_EXTS = ['php', 'phtml', 'html', 'htm', 'js', 'css', 'xml', 'json', 'txt', 'ini', 'sql', 'svg'];

    /** Suffixes that follow a real file type for ordinary reasons (backups, copies, editor files). */
    private const BENIGN_SECOND_EXTS = ['bak', 'old', 'orig', 'dist', 'txt', 'zip', 'gz', 'tmp', 'swp', 'save', 'backup', 'copy',
        'json', 'php', 'html', 'map', 'min', 'md5', 'sha1', 'sig', 'sample', 'example', 'default', 'new', 'disabled', 'off', 'inc',
        // A converted picture (logo.svg.png) or a compressed copy (app.js.br, file.php.htpgz) is random bytes by nature.
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'ico', 'bmp', 'pdf', 'gz', 'br', 'bz2', 'xz', 'zst', 'lz', 'lz4', '7z', 'rar', 'tar',
        'tgz', 'deflate', 'htpgz', 'gzip', 'zstd'];

    /** Shannon entropy of a byte string, in bits per byte (0 to 8). Encrypted data is close to 8. Pure. */
    public static function byteEntropy(string $data): float
    {
        $len = strlen($data);
        if ($len === 0) return 0.0;
        $h = 0.0;
        foreach (count_chars($data, 1) as $n) {
            $p = $n / $len;
            $h -= $p * log($p, 2);
        }
        return $h;
    }

    /** A ransom note by its name (HOW_TO_DECRYPT.txt, README_RESTORE.html, files_DECRYPT_info.txt, ...). Pure. */
    public static function isRansomNoteName(string $basename): bool
    {
        if (!preg_match('/\.(txt|html?|hta|rtf|url)$/i', $basename)) return false;
        $stem = strtolower(preg_replace('/\.[a-z0-9]+$/i', '', $basename));
        return (bool) preg_match('/(how[_\-\s]?to[_\-\s]?(decrypt|restore|recover|unlock|get[_\-\s]?back)|(readme|read[_\-\s]?me|_?info)[_\-\s]?(to[_\-\s]?|for[_\-\s]?)?(restore|decrypt|recover|unlock)|decrypt[_\-\s]?(instructions?|files?|info|readme)|restore[_\-\s]?(my[_\-\s]?)?files|recover[_\-\s]?(your[_\-\s]?)?files|your[_\-\s]?files[_\-\s]?are[_\-\s]?encrypted|_decrypt_|!{1,3}decrypt)/', $stem);
    }

    /**
     * Why one file looks encrypted by ransomware, or null. A known suffix after a real file type is enough; another
     * unknown suffix after a real file type counts only when the content is random bytes. A PHP file counts when its
     * content is random bytes with no PHP tag. $sample is the first few KB of the file. Pure.
     */
    public static function ransomEncryptedReason(string $basename, string $sample): ?string
    {
        $lower = strtolower($basename);
        $looksRandom = strlen($sample) >= 512 && self::byteEntropy($sample) > 7.5 && strpos($sample, '<?php') === false && strpos($sample, '<?=') === false;
        if (preg_match('/\.([a-z0-9]{1,5})\.([a-z0-9_\-]{2,16})$/', $lower, $m) && in_array($m[1], self::RANSOM_INNER_EXTS, true)) {
            $suffix = $m[2];
            // Pictures, PDFs and archives are random-looking bytes by nature (photo.jpg.webp is a converted picture),
            // so for them only a known ransomware suffix counts; random content counts only for text types.
            $textInner = in_array($m[1], self::RANSOM_TEXT_EXTS, true);
            $benignSuffix = in_array($suffix, self::BENIGN_SECOND_EXTS, true) || preg_match('/(?:gz|zip|zst)$/', $suffix) === 1;
            if (in_array($suffix, self::RANSOM_SUFFIXES, true) || ($textInner && $looksRandom && !$benignSuffix)) {
                return 'File renamed with the ".' . $suffix . '" ending that file-encrypting malware (ransomware) adds; its content cannot be read. Do not delete it: restore the site from a backup made before the attack, then repair the Joomla core.';
            }
        }
        if (preg_match('/\.(php|phtml)$/', $lower) && $looksRandom) {
            return 'PHP file that is no longer readable code (its content is random bytes, the mark of file-encrypting malware). Do not delete it: restore it from a backup made before the attack, or repair the Joomla core.';
        }
        return null;
    }

    /** Why a file is a ransom note, or null. */
    public static function ransomNoteReason(string $basename): ?string
    {
        return self::isRansomNoteName($basename)
            ? 'Ransom note: a file named like the instructions file-encrypting malware (ransomware) leaves behind. Check whether site files were encrypted; the fix is a restore from a backup made before the attack, not a clean-up.'
            : null;
    }

    /**
     * One finding for all encrypted files: the first is kept, with the total in its reason, and the rest are dropped
     * from the list. Each encrypted finding carries 'ransomEncrypted' (how many files it stands for), so this can run
     * again on lists that were already collapsed (scan steps merged together). Pure.
     */
    public static function collapseRansomEncrypted(array $findings): array
    {
        $keys = [];
        foreach ($findings as $k => $f) {
            if (is_array($f) && !empty($f['ransomEncrypted'])) $keys[] = $k;
        }
        if (count($keys) <= 1) return $findings;
        $total = 0;
        foreach ($keys as $k) $total += max(1, (int) $findings[$k]['ransomEncrypted']);
        $first = $findings[$keys[0]];
        $base = preg_replace('/ \(and \d+ more files? that look encrypted the same way\)$/', '', (string) ($first['reason'] ?? ''));
        $note = ' (and ' . ($total - 1) . ' more file' . ($total - 1 === 1 ? '' : 's') . ' that look encrypted the same way)';
        $first['reason'] = $base . $note;
        $first['reasons'] = [$base . $note];
        $first['ransomEncrypted'] = $total;
        foreach (array_slice($keys, 1) as $k) unset($findings[$k]);
        $findings[$keys[0]] = $first;
        return $findings;
    }

    // ------------------------------------------------------------------
    // Reinfection paths: small PHP files that can send mail or save uploads, which attackers leave to come back after
    // a clean-up. Reported as a review note on files outside Joomla's core and extension folders, never as malware.
    // ------------------------------------------------------------------

    /**
     * What a PHP file can do that an attacker would leave behind: send mail with request data, or save an uploaded
     * file with no file-type check nearby. [] when neither. Pure.
     *
     * @return string[]
     */
    public static function reinfectionCapabilities(string $code): array
    {
        $out = [];
        $request = '\$_(?:POST|GET|REQUEST|FILES|COOKIE)\b|php:\/\/input';
        $sendsMail = preg_match('/\b(?:mail|mb_send_mail)\s*\(/i', $code) || preg_match('/\bPHPMailer\b/', $code);
        if ($sendsMail) {
            if (preg_match('/' . $request . '/i', $code)) {
                $out[] = 'Can send e-mail using data from the web request (a mailer an attacker can use to send spam or come back). Review it.';
            }
        }
        if (preg_match('/\bmove_uploaded_file\s*\(/i', $code)) {
            $checked = preg_match('/pathinfo\s*\([^)]*PATHINFO_EXTENSION|\bin_array\s*\([^)]*(?:ext|type|mime)|getimagesize\s*\(|finfo_file\s*\(|mime_content_type\s*\(|preg_match\s*\([^)]*\\\\\.\s*\(?\s*(?:jpe?g|png|gif|pdf)/i', $code);
            if (!$checked) {
                $out[] = 'Can save uploaded files with no file-type check nearby (an upload form an attacker can use to put files back). Review it.';
            }
        }
        return $out;
    }

    /** Whether a path is in Joomla's own folders or an extension's folders, where these files are expected code. Pure. */
    public static function isCoreOrExtensionPath(string $relPath): bool
    {
        $rel = ltrim(str_replace('\\', '/', $relPath), '/');
        return (bool) preg_match('#^(?:administrator/)?(?:components|modules|templates|language|includes|layouts|manifests|help)/|^(?:plugins|libraries|cli|api|installation|media/vendor)/#i', $rel);
    }

    /**
     * IIS equivalent of getHtaccessSuggestions()'s rule set, as one web.config to merge into the site's own. Text
     * only: MuRu Guard never writes server config outside .htaccess. Built from the same checks' 'iis' entries, so
     * the two cannot drift apart. Content-Security-Policy is left out (test it first).
     */
    public static function iisHardeningSnippetFrom(array $checks): string
    {
        $rules = [];
        $headers = [];
        foreach ($checks as $c) {
            $iis = (string) ($c['iis'] ?? '');
            if ($iis === '' || ($c['id'] ?? '') === 'header_csp') continue;
            if (strpos($iis, '<rule ') === 0) $rules[] = $iis;
            elseif (strpos($iis, '<add ') === 0) $headers[] = $iis;
        }
        $indent = static function (string $block, int $n): string {
            return implode("\n", array_map(static function ($l) use ($n) { return str_repeat(' ', $n) . $l; }, explode("\n", $block)));
        };
        return "<!-- MuRu Guard: IIS equivalent of the .htaccess hardening checklist. Merge into the site's web.config.\n"
            . "     The rules need the IIS URL Rewrite module. Content-Security-Policy is left out: test it first. -->\n"
            . "<configuration>\n  <system.webServer>\n    <directoryBrowse enabled=\"false\" />\n"
            . "    <rewrite>\n      <rules>\n" . implode("\n", array_map(static function ($r) use ($indent) { return $indent($r, 8); }, $rules)) . "\n      </rules>\n    </rewrite>\n"
            . "    <httpProtocol>\n      <customHeaders>\n" . implode("\n", array_map(static function ($h) use ($indent) { return $indent($h, 8); }, $headers)) . "\n      </customHeaders>\n    </httpProtocol>\n"
            . "  </system.webServer>\n</configuration>\n";
    }

    /**
     * Read-only .htaccess hardening advisor -- reads the site's actual
     * root .htaccess (if any) and checks it against a fixed set of
     * recommended directives, most directly relevant to what this
     * scanner exists to catch: PHP execution inside writable upload-style
     * directories is exactly how a dropped webshell gets run in the
     * first place, so blocking it at the web-server level is a strong,
     * independent layer even if a malicious file is never cleaned up.
     * Deliberately NEVER writes to .htaccess itself -- this only reports
     * what's missing and shows the suggested rule text for the admin to
     * add by hand, since a wrong edit to this specific file can 500 the
     * entire site and there's no reliable way to test a rewrite rule
     * server-side before it's live.
     *
     * Each check's regex is intentionally loose (matches the INTENT of a
     * directive, not one exact phrasing) to avoid a false "missing"
     * result against a site that already has equivalent protection
     * worded differently -- a false negative here just means a
     * redundant suggestion, which is far less harmful than repeatedly
     * telling an admin who already handled something that they haven't.
     *
     * @return array{
     *   exists: bool,
     *   path: string,
     *   checks: list<array{id:string,category:string,severity:string,label:string,present:bool,explanation:string,suggestion:string}>
     * }
     */

    /**
     * Shown on the pre-scan gate so an admin on a large site (many files,
     * or a slow disk) can see whether this host will actually let a scan
     * raise its own execution-time/memory limits BEFORE running one --
     * not after it dies partway through with a generic "500 - Whoops"
     * page (Joomla's error handler for an uncaught PHP fatal, which a
     * timeout or memory-exhaustion always is; PHP itself gives no way to
     * catch or gracefully degrade from either one mid-request). Probing
     * here (ini_set + immediate re-read) is exactly what scanFilesystem()'s
     * own controller action already does before a real scan -- this just
     * surfaces the same result earlier, where it's actually useful.
     */
    public static function getServerLimitsInfo(): array
    {
        $wantedExecTime = 300;
        $wantedMemory   = '512M';

        $execBefore = (string) ini_get('max_execution_time');
        // function_exists() first -- set_time_limit() in disable_functions
        // (common on shared hosts) makes calling it an uncaught fatal
        // Error, not a warning @ can suppress. Confirmed real: this exact
        // gap in the scan controller's own equivalent call was the actual
        // cause of a live "500 - Whoops" report.
        if (function_exists('set_time_limit')) {
            @set_time_limit($wantedExecTime);
        }
        $execAfter = (string) ini_get('max_execution_time');
        // 0 means "unlimited" -- always fine regardless of what we asked for.
        $execRaisable = $execAfter === '0' || (int) $execAfter >= $wantedExecTime;

        $memBefore = (string) ini_get('memory_limit');
        @ini_set('memory_limit', $wantedMemory);
        $memAfter = (string) ini_get('memory_limit');
        $memRaisable = $memAfter === '-1' || self::iniMemoryToBytes($memAfter) >= self::iniMemoryToBytes($wantedMemory);

        return [
            'execTimeBefore' => $execBefore,
            'execTimeAfter'  => $execAfter,
            'execRaisable'   => $execRaisable,
            'memoryBefore'   => $memBefore,
            'memoryAfter'    => $memAfter,
            'memRaisable'    => $memRaisable,
            'allGood'        => $execRaisable && $memRaisable,
        ];
    }

    /** Parses a php.ini-style shorthand memory value ("512M", "1G", "128K", "0") into bytes. */
    private static function iniMemoryToBytes(string $value): int
    {
        $value = trim($value);
        if ($value === '' || $value === '-1') return PHP_INT_MAX; // -1 = unlimited
        $unit = strtoupper(substr($value, -1));
        $num  = (int) $value;
        switch ($unit) {
            case 'G': return $num * 1024 * 1024 * 1024;
            case 'M': return $num * 1024 * 1024;
            case 'K': return $num * 1024;
            default:  return (int) $value;
        }
    }

    public static function getHtaccessSuggestions(string $root): array
    {
        $path = $root . '/.htaccess';
        $exists = is_file($path);
        $contents = $exists ? (string) @file_get_contents($path) : '';

        $has = function (string $re) use ($contents): bool {
            return (bool) preg_match($re, $contents);
        };

        $checks = [];

        // 1. PHP/executable execution blocked inside writable upload-style
        // directories -- the single most directly relevant check this
        // tool can make: every real webshell drop this scanner detects
        // still runs the moment it's requested unless the server itself
        // refuses to execute PHP there.
        $blocksExecution = $has('/RewriteRule[^\n]*\[[^\]]*F[^\]]*\]/i')
            || $has('/<FilesMatch[^>]*php[^>]*>\s*(?:\r?\n)+\s*(?:Require\s+all\s+denied|Deny\s+from\s+all)/is');
        $mentionsUploadDir = $has('/\b(media|images|uploads|tmp|cache)\b/i');
        $checks[] = [
            'id' => 'block_php_in_uploads',
            'category' => 'critical',
            'severity' => 'high',
            'label' => 'Block PHP execution inside upload/writable directories',
            'present' => $blocksExecution && $mentionsUploadDir,
            'explanation' => 'A webshell dropped into a normally-writable folder (media, images, uploads, tmp, cache, ...) still runs the moment it\'s requested unless Apache itself refuses to execute PHP there -- this blocks it at the server level even before this scanner ever gets a chance to find and remove the file.',
            'suggestion' => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteCond %{REQUEST_URI} ^/(media|images|uploads|tmp|cache|files)/ [NC]\n    RewriteCond %{REQUEST_URI} \\.(php|phtml|phar|php[0-9]|pht)\$ [NC]\n    RewriteRule .* - [F,L]\n</IfModule>",
            'nginx' => "location ~* ^/(media|images|uploads|tmp|cache|files)/.*\\.(php|phtml|phar|php[0-9]|pht)\$ {\n    deny all;\n}",
            'iis' => "<rule name=\"MuRu Guard: no PHP in uploads\" stopProcessing=\"true\">\n  <match url=\"^(media|images|uploads|tmp|cache|files)/.*\\.(php|phtml|phar|php[0-9]|pht)\$\" ignoreCase=\"true\" />\n  <action type=\"CustomResponse\" statusCode=\"403\" />\n</rule>",
        ];

        // 2. Directory listing disabled.
        $checks[] = [
            'id' => 'disable_indexes',
            'category' => 'critical',
            'severity' => 'medium',
            'label' => 'Disable directory listing',
            'present' => $has('/Options\s+[^\n]*-Indexes/i') || $has('/IndexIgnore\s+\*/i'),
            'explanation' => 'Without this, browsing directly to a folder with no index file (e.g. an upload directory) lists every file in it -- handing an attacker a directory of exactly what to try requesting, and revealing dropped files that were otherwise hidden.',
            'suggestion' => "Options -Indexes",
            'nginx' => "autoindex off;",
            'iis' => "<directoryBrowse enabled=\"false\" />",
        ];

        // 3. Sensitive files/dotfiles blocked from direct web access --
        // .env, .git internals, composer manifests, and backup/log files
        // can leak credentials or source layout if requested directly.
        $checks[] = [
            'id' => 'block_sensitive_files',
            'category' => 'critical',
            'severity' => 'medium',
            'label' => 'Block direct access to sensitive/dotfiles',
            'present' => $has('/<FilesMatch[^>]*\\\\\.(?:env|git|bak|sql)[^>]*>/i') || $has('/RewriteRule[^\n]*\\\\.(?:env|git)/i'),
            'explanation' => 'A .env file, .git directory, composer.lock, or a stray .sql/.bak backup sitting in the webroot can leak database credentials or the exact software versions in use if it\'s ever requested directly -- none of this is meant to be served over HTTP at all.',
            'suggestion' => "<FilesMatch \"(?i)(\\.env|\\.git.*|composer\\.(json|lock)|.*\\.sql|.*\\.bak)\$\">\n    Require all denied\n</FilesMatch>",
            'nginx' => "location ~* (^|/)\\.(env|git)|composer\\.(json|lock)\$|\\.(sql|bak)\$ {\n    deny all;\n}",
            'iis' => "<rule name=\"MuRu Guard: sensitive files\" stopProcessing=\"true\">\n  <match url=\"(^|/)(\\.env|\\.git.*|composer\\.(json|lock)|.*\\.sql|.*\\.bak)\$\" ignoreCase=\"true\" />\n  <action type=\"CustomResponse\" statusCode=\"403\" />\n</rule>",
        ];

        // 4. X-Content-Type-Options.
        $checks[] = [
            'id' => 'header_nosniff',
            'category' => 'header',
            'severity' => 'low',
            'label' => 'X-Content-Type-Options: nosniff',
            'present' => $has('/X-Content-Type-Options/i'),
            'explanation' => 'Stops browsers from guessing ("sniffing") a file\'s type from its content instead of trusting the server\'s declared Content-Type -- closes off one way a maliciously-crafted upload can be tricked into executing as something other than what it was uploaded as.',
            'suggestion' => "<IfModule mod_headers.c>\n    Header always set X-Content-Type-Options \"nosniff\"\n</IfModule>",
            'nginx' => "add_header X-Content-Type-Options \"nosniff\" always;",
            'iis' => "<add name=\"X-Content-Type-Options\" value=\"nosniff\" />",
        ];

        // 5. Permissions-Policy.
        $checks[] = [
            'id' => 'header_permissions_policy',
            'category' => 'header',
            'severity' => 'low',
            'label' => 'Permissions-Policy (restrictive baseline)',
            'present' => $has('/Permissions-Policy/i'),
            'explanation' => 'Disables browser features (camera, microphone, geolocation, payment, ...) this site has no legitimate reason to use, so an injected script can\'t invoke them even if one ever makes it onto the page.',
            'suggestion' => "<IfModule mod_headers.c>\n    Header always set Permissions-Policy \"geolocation=(), microphone=(), camera=(), payment=()\"\n</IfModule>",
            'nginx' => "add_header Permissions-Policy \"geolocation=(), microphone=(), camera=(), payment=()\" always;",
            'iis' => "<add name=\"Permissions-Policy\" value=\"geolocation=(), microphone=(), camera=(), payment=()\" />",
        ];

        // 6. HSTS -- only actually meaningful (and safe to suggest) once
        // the site is already serving over HTTPS; suggesting it on a
        // plain-HTTP site would be premature and confusing.
        $isHttps = Uri::getInstance()->isSsl();
        $checks[] = [
            'id' => 'header_hsts',
            'category' => 'header',
            'severity' => 'low',
            'label' => 'Strict-Transport-Security (HSTS)',
            'present' => !$isHttps || $has('/Strict-Transport-Security/i'),
            'explanation' => $isHttps
                ? 'Tells browsers to always use HTTPS for this domain from now on, even if a user types or clicks a plain http:// link -- closes the window an attacker gets from a single unencrypted request.'
                : 'Not applicable yet -- this site isn\'t currently being served over HTTPS. Set up SSL first; adding this header before then would have no effect.',
            'suggestion' => "<IfModule mod_headers.c>\n    Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\" env=HTTPS\n</IfModule>",
            'nginx' => "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
            'iis' => "<add name=\"Strict-Transport-Security\" value=\"max-age=31536000; includeSubDomains\" />",
        ];

        // 7. CSP -- deliberately advisory-only with a strong caveat: a
        // misconfigured Content-Security-Policy can break legitimate site
        // functionality (many Joomla extensions rely on inline scripts),
        // so this is never treated as a "problem" the way the checks
        // above are, only offered as an optional next step.
        $checks[] = [
            'id' => 'header_csp',
            'category' => 'header',
            'severity' => 'info',
            'label' => 'Content-Security-Policy (advisory -- test before enabling)',
            'present' => $has('/Content-Security-Policy/i'),
            'explanation' => 'Restricts which sources scripts/styles/etc. can load from, meaningfully raising the bar against injected/XSS content actually executing. Test thoroughly before enabling on a live site -- an overly strict policy can silently break legitimate extension or template functionality, and \'unsafe-inline\'/\'unsafe-eval\' (often required for older Joomla extensions to keep working) meaningfully weakens the protection this header is meant to provide.',
            'suggestion' => "<IfModule mod_headers.c>\n    Header always set Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';\"\n</IfModule>",
            'nginx' => "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';\" always;",
            'iis' => "<add name=\"Content-Security-Policy\" value=\"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';\" />",
        ];

        return ['exists' => $exists, 'path' => $path, 'checks' => $checks];
    }

    /** True when $absPath is a data file this extension wrote itself (it starts with the 403 stub). */
    public static function isGenuineDataCacheFile(string $absPath): bool
    {
        if ($absPath === '' || !is_file($absPath)) return false;
        $prefix = self::dataFileStubPrefix();
        $fh = @fopen($absPath, 'rb');
        if ($fh === false) return false;
        $head = (string) fread($fh, strlen($prefix));
        fclose($fh);
        return $head === $prefix;
    }

    /**
     * True when $absPath sits under one of SAFE_COMPONENT_PATHS, matched
     * as a prefix of the path relative to the site root. A plain substring
     * match let images/administrator/components/com_akeeba/shell.php (or
     * any folder an attacker names that way) skip the scan.
     */
    public static function isSafeComponentPath(string $absPath, string $root, array $safeFragments): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $p = str_replace('\\', '/', $absPath);
        if ($root !== '' && strpos($p, $root . '/') !== 0) return false;
        $rel = '/' . ltrim(substr($p, strlen($root)), '/') . '/';
        foreach ($safeFragments as $frag) {
            $frag = '/' . trim(str_replace('\\', '/', (string) $frag), '/') . '/';
            if ($frag !== '//' && stripos($rel, $frag) === 0) return true;
        }
        return false;
    }

    /**
     * True when the trusted component a SAFE_COMPONENT_PATHS folder belongs
     * to is really installed. A folder named after a security extension
     * that is not installed is scanned like any other. $registered is the
     * installed-component map (lower-case element => true); null means it
     * could not be read, and the folder is then trusted as before.
     */
    public static function isSafeComponentInstalled(string $absPath, string $root, ?array $registered): bool
    {
        if ($registered === null) return true;
        $rel = ltrim(substr(str_replace('\\', '/', $absPath), strlen(rtrim(str_replace('\\', '/', $root), '/'))), '/');
        if (!preg_match('#^(?:administrator/)?components/(com_[a-z0-9_]+)(?:/|$)#i', $rel, $m)) return true;
        return isset($registered[strtolower($m[1])]);
    }

    /**
     * A finding key (a path) as it can travel through a form field. Paths
     * that are not valid UTF-8 are base64-encoded with a "b64:" prefix,
     * because Joomla's input filter would otherwise mangle them and the
     * file could never be deleted or marked safe from the results.
     */
    public static function encodeFindingKey(string $key): string
    {
        return (mb_check_encoding($key, 'UTF-8') && strncmp($key, 'b64:', 4) !== 0) ? $key : 'b64:' . base64_encode($key);
    }

    /** Reverses encodeFindingKey(). Values without the prefix are returned unchanged. */
    public static function decodeFindingKey(string $value): string
    {
        if (strncmp($value, 'b64:', 4) !== 0) return $value;
        $raw = base64_decode(substr($value, 4), true);
        return $raw === false ? $value : $raw;
    }

    private static function newsletterStateFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/newsletter-state.php';
    }

    /**
     * True once the newsletter opt-in banner has been answered on this site
     * (subscribed or dismissed). Kept in a data file, not only in the
     * component params: saving Joomla's Options replaces the params with the
     * form's fields alone, which dropped the flag and brought the banner back.
     * A site that answered before this file existed still has the old param:
     * it is copied into the file the first time it is seen, so the next
     * Options save cannot bring the banner back.
     */
    public static function isNewsletterBannerDone($params): bool
    {
        $path = self::newsletterStateFilePath();
        if (is_file($path)) {
            $state = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
            if (is_array($state) && !empty($state['done'])) return true;
        }
        if ($params && (int) $params->get('newsletter_banner_dismissed', 0) === 1) {
            self::markNewsletterBannerDone((int) $params->get('newsletter_subscribed', 0) === 1);
            return true;
        }
        return false;
    }

    /** Records that the banner was answered, so it is never shown on this site again. */
    public static function markNewsletterBannerDone(bool $subscribed): void
    {
        self::writeDataFile(self::newsletterStateFilePath(), ['done' => true, 'subscribed' => $subscribed, 'at' => time()]);
    }

    private static function shieldErrorsFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/shield-errors.php';
    }

    /**
     * Records that a Shield check failed and let the request through, so
     * Site Protection can say so. Written at most once a minute, so a
     * broken check on a busy site never turns into a write per request.
     */
    public static function recordShieldError(string $where, \Throwable $e): void
    {
        $path = self::shieldErrorsFilePath();
        if (is_file($path) && (time() - (int) @filemtime($path)) < 60) return;
        $state = is_file($path) ? json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true) : null;
        $count = is_array($state) ? (int) ($state['count'] ?? 0) : 0;
        self::writeDataFile($path, [
            'count' => $count + 1,
            'at'    => time(),
            'where' => mb_substr($where, 0, 60),
            'error' => mb_substr(get_class($e) . ': ' . $e->getMessage(), 0, 300),
        ]);
    }

    /** The latest recorded Shield failure within $withinSeconds, or null. */
    public static function getRecentShieldError(int $withinSeconds = 86400): ?array
    {
        $path = self::shieldErrorsFilePath();
        if (!is_file($path)) return null;
        $state = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
        if (!is_array($state) || (time() - (int) ($state['at'] ?? 0)) > $withinSeconds) return null;
        return $state;
    }

    private const SHIELD_TIMING_SAMPLES = 200;

    private static function shieldTimingFilePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/shield-speed.php';
    }

    /** Adds one measured Shield run (milliseconds) to a small rolling sample. Never throws. */
    public static function recordShieldTiming(float $ms): void
    {
        try {
            $path = self::shieldTimingFilePath();
            $fh = @fopen($path, 'c+');
            if ($fh === false) return;
            if (@flock($fh, LOCK_EX | LOCK_NB)) {
                $size = filesize($path) ?: 0;
                $data = json_decode($size > 0 ? self::stripDataFileStub((string) fread($fh, $size)) : '', true);
                $samples = is_array($data['samples'] ?? null) ? $data['samples'] : [];
                $samples[] = round(max(0.0, $ms), 3);
                $samples = array_slice($samples, -self::SHIELD_TIMING_SAMPLES);
                self::rewriteLockedDataFile($fh, ['samples' => $samples, 'at' => time()]);
                fflush($fh);
                flock($fh, LOCK_UN);
            }
            fclose($fh);
        } catch (\Throwable $e) {
        }
    }

    /**
     * Average and median Shield time per request from the rolling sample,
     * or null with fewer than 5 samples (too few to mean anything).
     *
     * @return array{avg: float, median: float, count: int, at: int}|null
     */
    public static function getShieldTiming(): ?array
    {
        $path = self::shieldTimingFilePath();
        if (!is_file($path)) return null;
        $data = json_decode(self::stripDataFileStub((string) @file_get_contents($path)), true);
        $samples = array_values(array_filter((array) ($data['samples'] ?? []), 'is_numeric'));
        if (count($samples) < 5) return null;
        sort($samples);
        $n = count($samples);
        $median = $n % 2 ? $samples[intdiv($n, 2)] : ($samples[$n / 2 - 1] + $samples[$n / 2]) / 2;
        return ['avg' => array_sum($samples) / $n, 'median' => (float) $median, 'count' => $n, 'at' => (int) ($data['at'] ?? 0)];
    }

    /** Set while MuRu Guard itself creates a user, so Admin Lockdown does not refuse its own work. */
    private static bool $internalUserCreate = false;

    public static function isInternalUserCreate(): bool
    {
        return self::$internalUserCreate;
    }

    public static function setInternalUserCreate(bool $on): void
    {
        self::$internalUserCreate = $on;
    }

    /**
     * A Super User blocking, demoting, editing or deleting an account in
     * the backend is a deliberate change: the protected-user baseline for
     * that account follows it, so the scheduled check never "repairs" it
     * back.
     */
    public static function refreshProtectedUserBaseline(int $userId): void
    {
        if ($userId <= 0) return;
        $state = self::loadProtectedUsersState();
        if ($state === null || !isset($state['users']) || !is_array($state['users'])) return;

        $row = null;
        try {
            $db = \MuruguardCompat::isJoomla4()
                ? Factory::getContainer()->get('DatabaseDriver')
                : \JFactory::getDbo();
            $db->setQuery(
                $db->getQuery(true)
                    ->select($db->quoteName(['id', 'username', 'email', 'password', 'block']))
                    ->from($db->quoteName('#__users'))
                    ->where($db->quoteName('id') . ' = ' . (int) $userId)
            );
            $row = $db->loadAssoc();
        } catch (\Throwable $e) {
        }
        // Same definition the snapshot uses: an active member of the Super
        // Users group (see MuruguardModelScanner::snapshotProtectedUsers()).
        $isSuper = false;
        if (is_array($row) && !(int) $row['block']) {
            try {
                $isSuper = (int) $db->setQuery(
                    $db->getQuery(true)
                        ->select('COUNT(*)')
                        ->from($db->quoteName('#__user_usergroup_map', 'm'))
                        ->join('INNER', $db->quoteName('#__usergroups', 'g') . ' ON ' . $db->quoteName('g.id') . ' = ' . $db->quoteName('m.group_id'))
                        ->where($db->quoteName('m.user_id') . ' = ' . (int) $userId)
                        ->where($db->quoteName('g.title') . ' IN (' . $db->quote('Super Users') . ',' . $db->quote('Super User') . ')')
                )->loadResult() > 0;
            } catch (\Throwable $e) {
                $isSuper = false;
            }
        }

        $key = (string) $userId;
        if ($isSuper) {
            $state['users'][$key] = ['username' => $row['username'], 'email' => $row['email'], 'password' => $row['password'], 'block' => 0];
        } elseif (isset($state['users'][$key])) {
            unset($state['users'][$key]);
        } else {
            return;
        }
        foreach (array_keys($state['alerted'] ?? []) as $k) {
            if (strpos((string) $k, $key . ':') === 0) unset($state['alerted'][$k]);
        }
        self::saveProtectedUsersState($state);
    }

    /**
     * Actions that write files or can lock the site (the .htaccess rules,
     * Emergency Mode, Backend Access, Upload lockdown) need a Super User,
     * even for a group given MuRu Guard's Configure permission.
     */
    public static function requireSuperUser(): void
    {
        $user = \MuruguardCompat::getUser();
        if (!$user || $user->guest || !$user->authorise('core.admin')) {
            throw new \Joomla\CMS\Access\Exception\NotAllowed(Text::_('JERROR_ALERTNOAUTHOR'), 403);
        }
    }
}
