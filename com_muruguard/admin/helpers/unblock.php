<?php
/**
 * Unblock-me link by e-mail: a site owner who is blocked by the Shield can get a one-time link that lets their own IP
 * back in.
 *
 * The blocked page offers "I'm the site owner". The visitor enters an e-mail address; when it is the address of an
 * active Super User, that address gets a link (valid 30 minutes, single use, stored only as a hash). The link opens a
 * page with a confirm button (a mail scanner that opens links cannot use it up), and confirming lets in the IP that
 * asked: its exact block entries are removed and it is allow-listed for 24 hours. The same reply is shown whether the
 * address belongs to a Super User or not, and requests are limited per IP, per address and in total.
 *
 * Runs only on the unblock request itself (com_ajax, see the Shield), never on a normal page load, and never sends
 * mail from the Shield's request checks.
 */

defined('_JEXEC') or die;

class MuruguardUnblock
{
    public const TOKEN_TTL = 1800;
    public const ALLOW_SECONDS = 86400;
    public const MAX_PER_IP = 3;
    public const MAX_PER_ADDRESS = 3;
    public const MAX_TOTAL = 30;
    private const WINDOW = 3600;

    /** The request keys an unblock request may carry; anything else gets the Shield's normal checks. */
    public const ALLOWED_KEYS = ['option', 'group', 'plugin', 'format', 'muru_unblock', 'email', 't', 'Itemid', 'lang'];

    // ------------------------------------------------------------------
    // Pure parts (tests/n6_unblock_test.php)
    // ------------------------------------------------------------------

    /**
     * Whether a request is exactly an unblock request: com_ajax to this plugin, a known step, only the expected keys,
     * short values. Pure.
     */
    public static function isUnblockRequest(array $get, array $post): bool
    {
        $all = $get + $post;
        if (($all['option'] ?? '') !== 'com_ajax' || ($all['plugin'] ?? '') !== 'muruguardshield' || ($all['group'] ?? 'system') !== 'system') return false;
        if (!in_array($all['muru_unblock'] ?? '', ['request', 'confirm'], true)) return false;
        foreach (array_merge(array_keys($get), array_keys($post)) as $k) {
            if (!in_array((string) $k, self::ALLOWED_KEYS, true)) return false;
        }
        foreach ($all as $v) {
            if (!is_string($v) || strlen($v) > 254) return false;
        }
        return true;
    }

    public static function normalizeEmail(string $email): string
    {
        return strtolower(trim($email));
    }

    /** Drops attempts and tokens that have run out. Pure. */
    public static function prune(array $state, int $now): array
    {
        $state['attempts'] = array_values(array_filter((array) ($state['attempts'] ?? []), static fn ($a) => is_array($a) && (int) ($a['t'] ?? 0) > $now - self::WINDOW));
        $state['tokens'] = array_filter((array) ($state['tokens'] ?? []), static fn ($t) => is_array($t) && (int) ($t['exp'] ?? 0) > $now);
        return $state;
    }

    /** Whether one more request is allowed for this IP and address (hashed). Pure. */
    public static function allowed(array $state, string $ipHash, string $addressHash): bool
    {
        $attempts = (array) ($state['attempts'] ?? []);
        if (count($attempts) >= self::MAX_TOTAL) return false;
        $byIp = 0;
        $byAddress = 0;
        foreach ($attempts as $a) {
            if (($a['ip'] ?? '') === $ipHash) $byIp++;
            if (($a['addr'] ?? '') === $addressHash) $byAddress++;
        }
        return $byIp < self::MAX_PER_IP && $byAddress < self::MAX_PER_ADDRESS;
    }

    // ------------------------------------------------------------------
    // Joomla side
    // ------------------------------------------------------------------

    private static function statePath(): string
    {
        return JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/unblock-state.php';
    }

    /** Runs $fn on the state under a lock and saves what it returns. */
    private static function withState(callable $fn)
    {
        $fh = @fopen(self::statePath(), 'c+');
        if ($fh === false) return null;
        try {
            if (!flock($fh, LOCK_EX)) return null;
            $state = json_decode(\MuruguardHelper::stripDataFileStub((string) stream_get_contents($fh)), true);
            $state = self::prune(is_array($state) ? $state : [], time());
            [$state, $result] = $fn($state);
            \MuruguardHelper::rewriteLockedDataFile($fh, $state);
            fflush($fh);
            flock($fh, LOCK_UN);
            return $result;
        } finally {
            fclose($fh);
        }
    }

    /** The database driver on every supported Joomla version. */
    private static function db()
    {
        return \MuruguardCompat::isJoomla4()
            ? \Joomla\CMS\Factory::getContainer()->get('DatabaseDriver')
            : \JFactory::getDbo();
    }

    /** Every group whose members have Super User rights (core.admin), whatever the group is called. */
    private static function superUserGroupIds(): array
    {
        $out = [];
        try {
            $db = self::db();
            $db->setQuery($db->getQuery(true)->select($db->quoteName('id'))->from($db->quoteName('#__usergroups')));
            foreach ((array) $db->loadColumn() as $gid) {
                $gid = (int) $gid;
                if ($gid > 0 && \Joomla\CMS\Access\Access::checkGroup($gid, 'core.admin') === true) $out[] = $gid;
            }
        } catch (\Throwable $e) {
            $out = [];
        }
        return $out;
    }

    /** Id of the active Super User with this e-mail address, or 0. */
    private static function superUserIdByEmail(string $email): int
    {
        $groups = self::superUserGroupIds();
        if ($groups === [] || $email === '') return 0;
        $db = self::db();
        $q = $db->getQuery(true)
            ->select('u.id')
            ->from($db->quoteName('#__users', 'u'))
            ->join('INNER', $db->quoteName('#__user_usergroup_map', 'm') . ' ON ' . $db->quoteName('m.user_id') . ' = ' . $db->quoteName('u.id'))
            ->where('LOWER(' . $db->quoteName('u.email') . ') = ' . $db->quote($email))
            ->where($db->quoteName('u.block') . ' = 0')
            ->where($db->quoteName('m.group_id') . ' IN (' . implode(',', array_map('intval', $groups)) . ')');
        $db->setQuery($q, 0, 1);
        return (int) $db->loadResult();
    }

    /**
     * Step 1: a blocked visitor asks for a link. Always returns normally (the caller shows the same reply whatever
     * happened). A mail goes out only when the address is an active Super User's and no limit is reached.
     */
    public static function request(string $email, string $ip): void
    {
        $email = self::normalizeEmail($email);
        if ($ip === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) return;
        $ipHash = hash('sha256', 'ip|' . $ip);
        $addrHash = hash('sha256', 'addr|' . $email);
        $ok = self::withState(static function (array $state) use ($ipHash, $addrHash): array {
            if (!self::allowed($state, $ipHash, $addrHash)) return [$state, false];
            $state['attempts'][] = ['t' => time(), 'ip' => $ipHash, 'addr' => $addrHash];
            return [$state, true];
        });
        if ($ok !== true) return;
        $userId = self::superUserIdByEmail($email);
        if ($userId <= 0) return;

        $token = bin2hex(random_bytes(24));
        self::withState(static function (array $state) use ($token, $ip, $userId): array {
            $state['tokens'][hash('sha256', $token)] = ['ip' => $ip, 'uid' => $userId, 'exp' => time() + self::TOKEN_TTL];
            return [$state, true];
        });
        self::mail($email, $ip, $token);
        self::log($ip, false, 'unblock_link_sent', 'An unblock link was e-mailed to a Super User for this IP.');
    }

    /** Whether a token is valid right now, without using it (for the confirm page). */
    public static function peek(string $token): ?array
    {
        if (!preg_match('/^[a-f0-9]{48}$/', $token)) return null;
        $h = hash('sha256', $token);
        return self::withState(static fn (array $state): array => [$state, $state['tokens'][$h] ?? null]);
    }

    /**
     * Step 2: the owner confirms. Uses the token up (single use) and lets in the IP that asked for it. Returns that
     * IP, or null when the link is not valid (used, expired or unknown).
     */
    public static function confirm(string $token): ?string
    {
        if (!preg_match('/^[a-f0-9]{48}$/', $token)) return null;
        $h = hash('sha256', $token);
        $entry = self::withState(static function (array $state) use ($h): array {
            $e = $state['tokens'][$h] ?? null;
            unset($state['tokens'][$h]);
            return [$state, $e];
        });
        if (!is_array($entry) || (int) ($entry['exp'] ?? 0) <= time()) return null;
        $ip = (string) ($entry['ip'] ?? '');
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) return null;

        foreach (\MuruguardHelper::getIpList() as $row) {
            if (is_array($row) && ($row['mode'] ?? '') === 'block' && (string) ($row['value'] ?? '') === $ip && !empty($row['id'])) {
                \MuruguardHelper::removeIpListEntry((string) $row['id']);
            }
        }
        \MuruguardHelper::addIpListEntry($ip, 'allow', 'Let in for 24 hours by an unblock link (Super User #' . (int) ($entry['uid'] ?? 0) . ')', time() + self::ALLOW_SECONDS);
        self::log($ip, false, 'unblock_link_used', 'A Super User confirmed an unblock link: this IP was let in for 24 hours.');
        return $ip;
    }

    private static function log(string $ip, bool $blocked, string $rule, string $why): void
    {
        try {
            \MuruguardHelper::recordAttackLogEntry(['type' => 'unblock', 'ip' => $ip, 'time' => time(), 'blocked' => $blocked, 'rule' => $rule, 'severity' => 'low', 'why' => $why, 'matched' => '']);
        } catch (\Throwable $e) { }
    }

    public static function link(string $token): string
    {
        return rtrim(\Joomla\CMS\Uri\Uri::root(), '/') . '/index.php?option=com_ajax&group=system&plugin=muruguardshield&format=raw&muru_unblock=confirm&t=' . $token;
    }

    private static function mail(string $to, string $ip, string $token): void
    {
        try {
            $app = \Joomla\CMS\Factory::getApplication();
            $site = (string) $app->get('sitename', 'your Joomla site');
            $mailer = \MuruguardCompat::isJoomla4() && interface_exists('Joomla\\CMS\\Mail\\MailerFactoryInterface')
                ? \Joomla\CMS\Factory::getContainer()->get(\Joomla\CMS\Mail\MailerFactoryInterface::class)->createMailer()
                : \Joomla\CMS\Factory::getMailer();
            $mailer->setSender([$app->get('mailfrom'), $app->get('fromname')]);
            $mailer->addRecipient($to);
            $mailer->setSubject('[MuRu Guard] Unblock link for ' . $site);
            $mailer->isHtml(false);
            $mailer->setBody(
                "Someone at IP {$ip} was blocked by MuRu Guard on {$site} and asked to be let in, giving this e-mail address.\n\n"
                . "If it was you, open this link within 30 minutes and confirm. Your IP will be let in for 24 hours:\n"
                . self::link($token) . "\n\n"
                . "If it was not you, ignore this e-mail: nothing changes until the link is confirmed, and it works only once.\n"
            );
            $mailer->Send();
        } catch (\Throwable $e) { }
    }
}
