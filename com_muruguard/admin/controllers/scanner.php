<?php
/**
 * @package     com_muruguard
 * @author      ZKRANA <zkranao@gmail.com>
 * @license     GNU General Public License version 2 or later; see LICENSE.txt
 */

defined('_JEXEC') or die;

use Joomla\CMS\MVC\Controller\BaseController;
use Joomla\CMS\Factory;
use Joomla\CMS\Session\Session;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Component\ComponentHelper;

// Joomla 3 aliases first (see helpers/compat.php); the model file is
// loaded explicitly too so getModel('Scanner') below finds an already
// declared class on every platform instead of depending on exactly how
// each Joomla version resolves legacy MVC include paths.
require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/compat.php';
require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/muruguard.php';
require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/models/scanner.php';

class MuruguardControllerScanner extends BaseController
{
    /** Shortest scheduled-scan token accepted; the Generate button makes 48 characters. */
    private const CRON_TOKEN_MIN_LENGTH = 32;

    /**
     * Bulk selection forms (delete/clean actions) submit one checkbox per
     * row -- a large scan result (thousands of flagged files, or hundreds
     * of junk #__template_styles rows) can trip PHP's default
     * max_input_vars (1000) well before Joomla even gets a chance to look
     * at the request, silently truncating the POST body. Depending on
     * where in the field order the truncation lands, this can drop the
     * CSRF token field itself, surfacing as a confusing "invalid security
     * token" error that has nothing to do with the token actually being
     * wrong. The view's JS now consolidates every checked checkbox into a
     * single JSON-encoded hidden field (see muruConsolidateCheckboxes() in
     * default.php) BEFORE submit, so the request carries one field
     * regardless of how many rows are selected. This reads that field
     * first and only falls back to the legacy one-field-per-row array
     * (still emitted by the raw HTML for no-JS resilience) when it's
     * absent or invalid, so old cached page loads / JS-disabled browsers
     * still work exactly as before, just with the original scaling limit.
     */
    private function getBulkField(string $jsonName, string $arrayName): array
    {
        $input = Factory::getApplication()->input;
        $json  = $input->post->get($jsonName, '', 'raw');
        if ($json !== '') {
            $decoded = json_decode($json, true);
            if (is_array($decoded)) {
                return array_values(array_map(fn($v) => \MuruguardHelper::decodeFindingKey((string) $v), $decoded));
            }
        }
        return array_values(array_map(fn($v) => \MuruguardHelper::decodeFindingKey((string) $v), (array) $input->post->get($arrayName, [], 'array')));
    }

    /**
     * Makes the selected JCE editor profiles safe: a planted profile is switched off, and script types are removed
     * from every selected profile's upload settings. See MuruguardModelScanner::cleanJceProfiles().
     */
    public function cleanjceprofiles()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app = Factory::getApplication();
        $ids = $this->getBulkField('jce_profile_ids_json', 'jce_profile_ids');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->cleanJceProfiles($ids);

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', 'info');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /** Blocks the selected accounts that belong to no user group. See MuruguardModelScanner::blockNoGroupUsers(). */
    public function blocknogroupusers()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app = Factory::getApplication();
        $ids = $this->getBulkField('nogroup_user_ids_json', 'nogroup_user_ids');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->blockNoGroupUsers($ids);

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', 'info');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Install guard: "Install anyway" for one held package (Super Users only). Its fingerprint is let through once,
     * within a day; the admin then installs it again.
     */
    public function installguardallow()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireSuperUser();
        $app = Factory::getApplication();
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/packagescan.php';
        $id = preg_replace('/[^a-z0-9]/', '', (string) $app->input->getString('id', ''));
        $res = \MuruguardPackageScan::allow($id, \MuruguardPackageScan::currentUsername());
        if ($res === 'ok') {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_INSTALL_GUARD_ALLOWED_MSG'), 'warning');
        } else {
            $app->enqueueMessage(Text::_($res === 'blocklist' ? 'COM_MURUGUARD_INSTALL_GUARD_ALLOW_BLOCKLIST' : 'COM_MURUGUARD_INSTALL_GUARD_NOT_FOUND'), 'error');
        }
        $this->setRedirect('index.php?option=com_muruguard#install-guard');
    }

    /**
     * Opt-in detection sharing: sends the rows the owner ticked (hash, size, type, rule) and, only where ticked, the
     * file. Only when sharing is switched on in Options. Nothing that identifies the site is sent.
     */
    public function detectionshare()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        $app = Factory::getApplication();
        if (!ComponentHelper::getParams('com_muruguard')->get('detection_sharing', 0)) {
            $this->setRedirect('index.php?option=com_muruguard');
            return;
        }
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/detectshare.php';
        $in = $app->input;
        $clean = static function ($list): array {
            return array_values(array_filter(array_map('strval', (array) $list), static function ($h) { return preg_match('/^[a-f0-9]{64}$/', $h) === 1; }));
        };
        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $sent = \MuruguardDetectShare::send($model->getFileFindings(), $clean($in->get('share', [], 'array')), $clean($in->get('share_file', [], 'array')));
        $app->enqueueMessage($sent < 0 ? Text::_('COM_MURUGUARD_SHARE_FAILED') : Text::plural('COM_MURUGUARD_SHARE_SENT', $sent), $sent < 0 ? 'error' : 'message');
        $this->setRedirect('index.php?option=com_muruguard#detection-share');
    }

    /** Applies one fix for an end-of-life Joomla core flaw (Super Users only: it writes a core PHP file). */
    public function corefixapply()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireSuperUser();
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/corefix.php';
        $app = Factory::getApplication();
        $res = \MuruguardCoreFix::apply((string) $app->input->getCmd('id', ''));
        $app->enqueueMessage(Text::_('COM_MURUGUARD_COREFIX_' . strtoupper($res)), $res === 'ok' ? 'message' : 'error');
        $this->setRedirect('index.php?option=com_muruguard#core-fixes');
    }

    /** Install guard: removes one held package from the list, with its held files. */
    public function installguarddismiss()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();
        $app = Factory::getApplication();
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/packagescan.php';
        $id = preg_replace('/[^a-z0-9]/', '', (string) $app->input->getString('id', ''));
        \MuruguardPackageScan::dismiss($id);
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Triggered by the "Run Scan" and "Re-scan" forms.
     * Runs the full filesystem + DB scan, stores results in the session,
     * then redirects back to the display view so the URL stays clean.
     */
public function scan()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));

        $app    = Factory::getApplication();
        $input  = $app->input;

        // Large sites (many extensions, big vendor/ trees) can genuinely
        // take longer than a host's default max_execution_time to scan.
        // Try to raise both. ini_set() on a PHP_INI_SYSTEM-locked directive
        // just returns false -- @ safely no-ops that. set_time_limit() is
        // different and was a real, confirmed bug here: many shared hosts
        // put it in disable_functions specifically to stop scripts
        // overriding execution time, and calling a disabled function is an
        // uncaught fatal Error ("Call to undefined function"), NOT a
        // warning -- @ does nothing to stop that, so this was crashing the
        // scan with a 500 on exactly the hosts it was meant to help.
        if (function_exists('set_time_limit')) {
            @set_time_limit(300);
        }
        @ini_set('memory_limit', '512M');

        // Persist the directory picker selection so both this scan and the
        // cached-result re-display honour it. Only overwrite when the gate
        // form actually submitted the picker (the "Re-scan now" button does
        // not, so it reuses the previous selection). An empty selection is
        // treated as "scan everything".
        if ($input->post->get('areas_submitted', 0, 'int') === 1) {
            $areas = $input->post->get('scan_areas', [], 'array');
            $areas = array_values(array_map('strval', $areas));
            // $app->getSession() is Joomla 4-only (Joomla 3: JFactory::getSession()).
            MuruguardCompat::getSession()->set('muruguard.scan_areas', $areas);
        }

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');

        try {
            $model->runScan();
        } catch (\Throwable $e) {
            // Don't let a mid-scan failure produce a raw 500 -- redirect
            // back with a clear message instead, so the user gets a
            // working page (and a fresh CSRF token) rather than a dead end.
            $app->enqueueMessage(
                Text::sprintf('COM_MURUGUARD_SCAN_FAILED_MSG', $e->getMessage()),
                'error'
            );
            $this->setRedirect('index.php?option=com_muruguard');
            return;
        }

        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * AJAX/JSON chunk endpoint backing the "Run a Scan" progress bar (see
     * the scanner-form JS in tmpl/default.php). Each call does at most
     * CHUNK_TIME_BUDGET_SECONDS of work and returns -- the JS keeps calling
     * this until it reports done, at which point the results are already
     * sitting in the session exactly as if scan() above had produced them,
     * and the page does a normal reload to show them. This is what makes a
     * large site's scan safe regardless of the host's execution-time
     * limit: no single request here can run long enough to hit it.
     *
     * Same CSRF/token handling as every other action in this controller --
     * checkToken()'s default 'post' mode is correct because the token
     * travels as a normal POST field, same as a form submit.
     */
    public function scanchunk()
    {
        $app = Factory::getApplication();

        if (!Session::checkToken()) {
            $this->sendChunkJson(['error' => Text::_('JINVALID_TOKEN')], 403);
            return;
        }

        $input = $app->input;
        $reset = $input->post->getBool('reset', false);

        // Same area-selection persistence scan() does, only on the call
        // that actually starts a fresh run -- follow-up chunk calls for
        // the same run don't resubmit the picker, they just keep going.
        if ($reset && $input->post->get('areas_submitted', 0, 'int') === 1) {
            $areas = $input->post->get('scan_areas', [], 'array');
            $areas = array_values(array_map('strval', $areas));
            // $app->getSession() is Joomla 4-only (Joomla 3: JFactory::getSession()).
            MuruguardCompat::getSession()->set('muruguard.scan_areas', $areas);
        }

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');

        try {
            $status = $model->runScanChunk($reset);
        } catch (\Throwable $e) {
            $this->sendChunkJson(['error' => $e->getMessage()], 500);
            return;
        }

        $status['currentAreaLabel'] = $status['currentArea'] !== null
            ? \MuruguardHelper::getChunkAreaLabel($status['currentArea'])
            : null;
        $status['truncatedLabels'] = array_map(
            [\MuruguardHelper::class, 'getChunkAreaLabel'],
            $status['truncated']
        );

        $this->sendChunkJson($status, 200);
    }

    /** Small shared JSON-response helper -- Joomla's own JResponseJson isn't autoloaded in every version this component supports, so this stays a plain, dependency-free echo. */
    private function sendChunkJson(array $data, int $statusCode): void
    {
        $app = Factory::getApplication();
        $app->setHeader('status', $statusCode, true);
        $app->setHeader('Content-Type', 'application/json; charset=utf-8', true);
        $app->sendHeaders();
        echo json_encode($data);
        $app->close();
    }

    /**
     * Clears the cached scan result so the directory picker (scan gate)
     * reappears, keeping the previous selection pre-ticked.
     */
    public function reset()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));

        // $app->getSession() is Joomla 4-only (Joomla 3: JFactory::getSession()).
        $session = MuruguardCompat::getSession();
        $session->set('muruguard.filefindings', null);
        $session->set('muruguard.filefindings_time', 0);

        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Delete selected flagged files/folders.
     */
    public function delete()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireDeleteAccess();

        $app     = Factory::getApplication();
        $targets = $this->getBulkField('targets_json', 'targets');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->deleteTargets($targets);

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', 'info');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Deleted files: puts a saved copy back at its original path (never over a file that exists again).
     */
    public function recyclerestore()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireDeleteAccess();
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/recyclebin.php';

        $app = Factory::getApplication();
        $id  = \MuruguardRecycleBin::cleanId((string) $app->input->getString('id', ''));
        $result = \MuruguardRecycleBin::restore($id, (string) realpath(JPATH_ROOT));

        if ($result['error'] !== null) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_RECYCLE_RESTORE_NOT_FOUND'), 'error');
        } elseif ($result['ok']) {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_RECYCLE_RESTORED', (int) $result['restored']), 'message');
        } else {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_RECYCLE_RESTORE_PARTIAL', (int) $result['restored'], htmlspecialchars(implode(', ', array_slice($result['skipped'], 0, 10)))), 'warning');
        }

        // The restored file is on disk again: the next scan must see it.
        $session = MuruguardCompat::getSession();
        $session->set('muruguard.filefindings', null);
        $session->set('muruguard.filefindings_time', 0);
        $this->setRedirect('index.php?option=com_muruguard#deleted-files');
    }

    /**
     * Deleted files: removes a saved copy for good.
     */
    public function recycleremove()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireDeleteAccess();
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/recyclebin.php';

        $app = Factory::getApplication();
        \MuruguardRecycleBin::remove((string) $app->input->getString('id', ''));
        $app->enqueueMessage(Text::_('COM_MURUGUARD_RECYCLE_REMOVED'), 'message');
        $this->setRedirect('index.php?option=com_muruguard#deleted-files');
    }

    /**
     * Surgically clean selected flagged files instead of deleting them --
     * for a legitimate core/template file (index.php, administrator's own
     * index.php, a template's root index.php, a core library file, ...)
     * that has been infected, this strips just the injected code and
     * keeps the file in place, since deleting it would break the site.
     */
    public function cleancode()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app     = Factory::getApplication();
        $targets = $this->getBulkField('targets_json', 'targets');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->cleanCodeFiles($targets);

        $combined = implode("\n", $flash);
        $type = 'message';
        if (stripos($combined, 'FAILED') !== false || stripos($combined, 'WARNING') !== false) {
            $type = 'error';
        } elseif (stripos($combined, 'SKIPPED') !== false) {
            $type = 'warning';
        }

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', $type);
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * One auto_prepend_file / auto_append_file line from a scan finding: 'remove' takes just that line out (a .bak copy
     * is written first), 'approve' accepts it as expected. Called by fetch() from the finding row; JSON reply.
     */
    public function prependfix()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();
        header('Content-Type: application/json; charset=utf-8');
        $app = Factory::getApplication();
        $input = $app->input;
        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $result = $model->fixPrependLine(
            \MuruguardHelper::decodeFindingKey((string) $input->getString('target', '')),
            (string) $input->getAlnum('hash', ''),
            (string) $input->getCmd('fix', '')
        );
        echo json_encode($result);
        $app->close();
    }

    /**
     * Surgically clean XSS from selected #__menu rows.
     */
    public function cleanmenu()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app = Factory::getApplication();
        $ids = $this->getBulkField('menu_xss_ids_json', 'menu_xss_ids');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->cleanMenuXss($ids);

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', 'info');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Delete selected rogue iconfont rows from #__sppagebuilder_assets.
     */
    public function deleteassets()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireDeleteAccess();

        $app = Factory::getApplication();
        $ids = $this->getBulkField('rogue_asset_ids_json', 'rogue_asset_ids');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->deleteRogueAssets($ids);

        $app->enqueueMessage(Text::_('COM_MURUGUARD_ASSETS_DELETED_MSG'), 'message');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Deletes selected #__template_styles rows that MuruguardModelScanner::
     * cleanTemplateDefacement() independently confirms as junk/injected.
     * Rows flagged only for defacement text are left for manual review --
     * see that method's docblock for why.
     */
    public function cleantemplatedefacement()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireDeleteAccess();

        $app = Factory::getApplication();
        $ids = $this->getBulkField('template_defacement_ids_json', 'template_defacement_ids');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $flash = $model->cleanTemplateDefacement($ids);

        $app->enqueueMessage('<pre>' . implode("\n", array_map('htmlspecialchars', $flash)) . '</pre>', 'info');
        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Webcron entry point for scheduled scanning -- reached as
     * administrator/index.php?option=com_muruguard&task=scanner.scheduledcheck&token=...
     * so any cron system (server crontab via curl/wget, a host's Cron
     * Jobs control panel, or a free external cron service) can trigger a
     * scan without a logged-in admin session. There is deliberately no
     * Session::checkToken()/requireManageAccess() call here -- a cron
     * request has no Joomla session or CSRF token to present -- auth is
     * instead a shared secret (COM_MURUGUARD_CONFIG_CRON_TOKEN) compared
     * with hash_equals(), gated behind an explicit master switch
     * (COM_MURUGUARD_CONFIG_CRON_ENABLED) so disabling it doesn't require
     * clearing/losing the configured token and email. NEVER accepted when
     * the switch is off or either side of the token is empty, so
     * scheduled scanning is off by default.
     *
     * Responds with plain text (not the admin HTML template) and exits
     * immediately, matching how a cron/curl caller expects a response.
     */
    public function scheduledcheck()
    {
        $app = Factory::getApplication();
        $params = ComponentHelper::getParams('com_muruguard');
        $cronEnabled = (bool) $params->get('cron_enabled', 0);
        $configuredToken = trim((string) $params->get('cron_token', ''));
        // The X-MuruGuard-Token header keeps the token out of web server
        // access logs; ?token= still works for simple cron services.
        $suppliedToken = (string) $app->input->server->getString('HTTP_X_MURUGUARD_TOKEN', '');
        if ($suppliedToken === '') {
            $suppliedToken = (string) $app->input->getString('token', '');
        }

        header('Content-Type: text/plain; charset=utf-8');

        if (!$cronEnabled || $configuredToken === '' || $suppliedToken === '' || !hash_equals($configuredToken, $suppliedToken)) {
            // Slows down guessing.
            usleep(500000);
            http_response_code(403);
            echo "Forbidden\n";
            $app->close();
        }
        if (strlen($configuredToken) < self::CRON_TOKEN_MIN_LENGTH) {
            http_response_code(403);
            echo "Forbidden: the scheduled scan token is too short. Generate a new one in MuRu Guard > Settings.\n";
            $app->close();
        }

        // One scheduled scan at a time, and not again within 5 minutes, so
        // a leaked URL can't be used to keep the server busy.
        $lockPath = JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/data/scheduled-check.lock';
        $lock = @fopen($lockPath, 'c');
        if ($lock !== false && !@flock($lock, LOCK_EX | LOCK_NB)) {
            http_response_code(429);
            echo "Busy: a scheduled scan is already running\n";
            $app->close();
        }
        $lastRun = (new MuruguardModelScanner())->getLastScheduledRunTime();
        if ($lastRun !== null && (time() - $lastRun) < 300) {
            http_response_code(429);
            echo "Too soon: the last scheduled scan ran less than 5 minutes ago\n";
            $app->close();
        }

        // A full unchunked scanFilesystem()+scanDatabase() pass can
        // genuinely exceed PHP's stock 30s/128M defaults on a real site
        // with a non-trivial extension count -- unlike a browser-driven
        // scan, nothing is waiting on this response, so a generous
        // ceiling costs nothing.
        if (function_exists('set_time_limit')) {
            @set_time_limit(600);
        }
        @ini_set('memory_limit', '512M');

        // Constructed directly rather than via $this->getModel('Scanner') --
        // this action is also reached through plg_muruguardshield's
        // onAjaxMuruguardshield() bridge (see that method's own docblock
        // for why the bridge exists at all), which instantiates this
        // exact controller manually, outside Joomla's normal component
        // dispatch. BaseController::getModel() resolves through the
        // legacy MVC factory, which needs component context
        // (base_path/prefix wiring) that only Joomla's own dispatcher
        // sets up -- confirmed empirically that it silently returns
        // false when this controller is constructed manually, which then
        // crashed PHP-FPM outright calling a method on that false rather
        // than throwing a catchable error. A direct `new` has no such
        // dependency and works identically either way.
        /** @var MuruguardModelScanner $model */
        $model = new MuruguardModelScanner();
        $result = $model->runScheduledCheck();

        $alertEmail = trim((string) $params->get('alert_email', ''));
        $emailed = false;
        if (!$result['isFirstRun'] && $result['newCount'] > 0 && $alertEmail !== '') {
            $emailed = $this->sendScheduledAlertEmail($alertEmail, $result['newFindings'], $result['newCount']);
        }

        // Protected User Snapshot & Auto-Revert -- deliberately independent
        // of the full scan above: runs every time this action is hit,
        // regardless of newCount/isFirstRun, and only alerts on each
        // issue's FIRST sighting -- see checkAndRevertProtectedUsers()'s
        // own docblock for the alert-dedup reasoning.
        $protectedUserIssues = [];
        if ((bool) $params->get('protected_users_enabled', 0)) {
            try {
                $protectedUserIssues = $model->checkAndRevertProtectedUsers();
                if (!empty($protectedUserIssues) && $alertEmail !== '') {
                    $this->sendProtectedUserAlertEmail($alertEmail, $protectedUserIssues);
                }
            } catch (\Throwable $e) {
                // Never let this itself break the scheduled check response.
            }
        }

        // Installed extensions under active attack: one e-mail per advisory, ever.
        try {
            require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/exploited.php';
            \MuruguardExploited::run($model->getVulnerableExtensions(), $alertEmail);
        } catch (\Throwable $e) {
            // Never let this break the scheduled check response.
        }

        // Monthly GeoIP refresh happens here, never inside a visitor request.
        $model->refreshGeoIpIfInUse((bool) $params->get('shield_block_countries', 0));
        // An Upload lockdown whose time is up is switched off here too.
        try {
            $model->getUploadLockState();
        } catch (\Throwable $e) {
        }

        $status = $result['isFirstRun'] ? 'baseline recorded' : 'ok';
        echo "MuRu Guard: {$status}, total={$result['totalCount']} new={$result['newCount']} emailed=" . ($emailed ? 'yes' : 'no') . " protectedUsers=" . count($protectedUserIssues) . "\n";
        $app->close();
    }

    /**
     * Factory::getMailer() is the legacy path to a mailer instance; the
     * container's MailerFactory is the supported one on 4.x/5.x/6.x.
     * Prefer that and only fall back to the legacy call where the
     * container (or the factory service) isn't available, so scheduled
     * alert emails keep working regardless of which Joomla version
     * still ships the old shortcut.
     */
    private function getMailerCompat()
    {
        if (method_exists(Factory::class, 'getContainer')) {
            try {
                $mailerFactory = Factory::getContainer()->get(\Joomla\CMS\Mail\MailerFactoryInterface::class);
                return $mailerFactory->getMailer();
            } catch (\Throwable $e) {
                // Fall through to the legacy call below.
            }
        }

        return Factory::getMailer();
    }

    /**
     * Sends the Protected User alert -- one or more plain-language lines
     * describing every NEWLY-seen issue this run. Never throws -- same
     * reasoning as every other scheduled-check mail send.
     */
    private function sendProtectedUserAlertEmail(string $to, array $issues): bool
    {
        try {
            $app = Factory::getApplication();
            $siteName = (string) $app->get('sitename', 'your Joomla site');
            $mailer = $this->getMailerCompat();
            $mailer->setSender([$app->get('mailfrom'), $app->get('fromname')]);
            $mailer->addRecipient($to);
            $count = count($issues);
            $mailer->setSubject("[MuRu Guard] Protected Super User " . ($count === 1 ? 'change' : 'changes') . " on {$siteName}");
            $mailer->isHtml(false);
            $body = "MuRu Guard's Protected User Snapshot detected the following on {$siteName}:\n\n"
                . implode("\n", array_map(fn($i) => "- {$i}", $issues))
                . "\n\n" . \Joomla\CMS\Uri\Uri::root() . 'administrator/index.php?option=com_muruguard';
            $mailer->setBody($body);
            return (bool) $mailer->send();
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Sends the "new findings since last scheduled check" alert email.
     * Never throws -- a mail-transport failure shouldn't turn a
     * successful scan into a confusing error response for the cron
     * caller, it should just report emailed=no in the plain-text status.
     */
    private function sendScheduledAlertEmail(string $to, array $newFindings, int $newCount): bool
    {
        $app = Factory::getApplication();
        $siteName = $app->get('sitename', 'your Joomla site');
        $subject = "[MuRu Guard] {$newCount} new suspicious finding" . ($newCount === 1 ? '' : 's') . " on {$siteName}";

        $lines   = [];
        $lines[] = "MuRu Guard found {$newCount} new suspicious file finding" . ($newCount === 1 ? '' : 's') . " since the last scheduled check on {$siteName}.";
        $lines[] = '';
        $shown = 0;
        foreach ($newFindings as $rel => $f) {
            if (++$shown > 25) {
                $lines[] = '… and ' . ($newCount - 25) . ' more -- see the full list in Components > MuRu Guard.';
                break;
            }
            $lines[] = "- [{$f['confidence']}] {$rel}";
            $lines[] = '  ' . $f['reason'];
        }
        $lines[] = '';
        $lines[] = 'Review and act on these in Components > MuRu Guard in your Joomla admin panel.';
        $body = implode("\n", $lines);

        try {
            $mailer = $this->getMailerCompat();
            $mailer->setSender([$app->get('mailfrom'), $app->get('fromname')]);
            $mailer->addRecipient($to);
            $mailer->setSubject($subject);
            $mailer->isHtml(false);
            $mailer->setBody($body);
            return (bool) $mailer->send();
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * Saves the Settings panel's 3 scheduled-scanning fields, reached from
     * the scanner page itself rather than requiring a trip to System >
     * Global Configuration. Writes to the exact same storage Global
     * Configuration uses (see MuruguardModelScanner::saveScheduledSettings()),
     * so both stay in sync automatically.
     */
    public function savesettings()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $app = Factory::getApplication();
        $input = $app->input;

        $cronEnabled = (bool) $input->getInt('cron_enabled', 0);
        $cronToken = trim($input->getString('cron_token', ''));
        $alertEmail = trim($input->getString('alert_email', ''));

        if ($alertEmail !== '' && !filter_var($alertEmail, FILTER_VALIDATE_EMAIL)) {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_SETTINGS_INVALID_EMAIL', htmlspecialchars($alertEmail)), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        if ($cronEnabled && $cronToken === '') {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_NEEDS_TOKEN'), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        if ($cronToken !== '' && strlen($cronToken) < self::CRON_TOKEN_MIN_LENGTH) {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_SETTINGS_TOKEN_TOO_SHORT', self::CRON_TOKEN_MIN_LENGTH), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->saveScheduledSettings($cronEnabled, $cronToken, $alertEmail);

        $app->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Saves the "items per page" display preference for the scan-result file lists. */
    public function savedisplaysettings()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $app = Factory::getApplication();
        $itemsPerPage = $app->input->getInt('items_per_page', 50);

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->saveDisplaySettings($itemsPerPage);

        $app->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * Saves the three AI provider configs (API key + model name each)
     * and which one is the default -- used only by the per-row "Ask AI"
     * action on a scan finding (see MuruguardHelper::askAi()). A key/
     * model field left BLANK on submit clears that provider's stored
     * value (unlike a masked-secret field elsewhere might treat blank as
     * "leave unchanged") -- this form always shows the real current
     * value already (same as cron_token elsewhere on this page), so
     * there's no ambiguity to preserve.
     */
    public function saveaisettings()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $app   = Factory::getApplication();
        $input = $app->input;

        // Gemini only -- the one AI provider this edition offers. Saving
        // a key and model IS the configuration; ai_default_provider is
        // set automatically rather than needing a separate "pick a
        // default" step (which only ever made sense when there was more
        // than one provider to choose between).
        $geminiKey   = trim($input->getString('ai_gemini_key', ''));
        $geminiModel = trim($input->getString('ai_gemini_model', ''));
        $defaultProvider = ($geminiKey !== '' && $geminiModel !== '') ? 'gemini' : '';

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->saveAiSettings([
            'ai_gemini_key'   => $geminiKey,
            'ai_gemini_model' => $geminiModel,
            'ai_default_provider' => $defaultProvider,
        ]);

        $app->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * Runs the configured default AI provider against one scan finding's
     * already-computed detection reasoning -- never the file's own raw
     * content, only the path (for context) and the reason text already
     * shown on that row (see the "Ask AI" button in default.php), so
     * this never sends a customer's actual source code off to a third-
     * party API without them separately choosing to paste it themselves.
     * Fetch-only, same JSON-response reasoning as markfalsepositive().
     */
    public function askai()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app   = Factory::getApplication();
        $input = $app->input;

        $path          = $input->getString('path', '');
        $confidence    = $input->getCmd('confidence', 'medium');
        $reasonSummary = $input->getString('reason_summary', '', 'raw');

        $cfgParams = ComponentHelper::getParams('com_muruguard');
        $provider  = (string) $cfgParams->get('ai_default_provider', '');

        header('Content-Type: application/json; charset=utf-8');

        // Gemini is the only provider this edition offers -- see
        // saveaisettings() above, which is the only place
        // ai_default_provider is ever written, and only ever writes
        // 'gemini' or ''.
        if ($provider !== 'gemini') {
            echo json_encode(['ok' => false, 'error' => Text::_('COM_MURUGUARD_AI_NOT_CONFIGURED')]);
            $app->close();
        }

        $apiKey = (string) $cfgParams->get('ai_gemini_key', '');
        $model  = (string) $cfgParams->get('ai_gemini_model', '');

        $prompt = "You are assisting an admin reviewing a Joomla security scanner's finding.\n"
            . "File: {$path}\n"
            . "Confidence: {$confidence}\n"
            . "Detected reason: {$reasonSummary}\n\n"
            . "In 3-5 short sentences: assess whether this looks like a genuine security threat or a likely false positive, and suggest what the admin should do next. Be direct and practical.";

        $result = \MuruguardHelper::askAi('gemini', $apiKey, $model, $prompt);
        echo json_encode($result);
        $app->close();
    }

    /** Submits the dashboard's "get security alerts & updates" banner. Edit access only -- same bar as changing any other Settings-adjacent option. */
    public function subscribenewsletter()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app   = Factory::getApplication();
        $name  = $app->input->getString('newsletter_name', '');
        $email = $app->input->getString('newsletter_email', '');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        if ($model->subscribeToNewsletter($name, $email)) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_NEWSLETTER_SUBSCRIBED_MSG'), 'message');
        } else {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_NEWSLETTER_FAILED_MSG'), 'error');
        }

        $this->setRedirect('index.php?option=com_muruguard');
    }

    /**
     * Dismisses the newsletter banner without subscribing -- never shown
     * again on this site. Only ever called via fetch() from the X
     * button's JS (see default.php), same reasoning as
     * markfalsepositive(): a real form-POST-then-redirect round trip
     * means whether the banner is actually gone depends on the NEXT
     * page load re-reading the freshly-saved param correctly, and if
     * anything else on the page reloads/re-renders around the same
     * moment the click just looks like it silently did nothing. A small
     * JSON response lets the button remove its own banner from the DOM
     * immediately, with zero navigation at all.
     */
    public function dismissnewsletter()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->dismissNewsletterBanner();

        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => true]);
        Factory::getApplication()->close();
    }

    /**
     * Every Settings-saving action redirects here instead of a bare
     * 'index.php?option=com_muruguard' -- that used to drop the admin
     * back on the Dashboard panel entirely, and even when it did include
     * view_panel=settings, the settings sub-tab itself always reset to
     * whichever one is hardcoded "active" in the markup (Protection)
     * regardless of which tab the save actually came from. settings_tab
     * is filled in client-side right before submit (see the generic
     * form-submit listener in default.php) with whichever tab was open
     * at the time.
     */
    private function settingsRedirectUrl(): string
    {
        $tab = Factory::getApplication()->input->getCmd('settings_tab', '');
        $validTabs = ['protection', 'iplist', 'scheduled', 'ai', 'guide'];
        $tab = in_array($tab, $validTabs, true) ? $tab : 'protection';
        return 'index.php?option=com_muruguard&view_panel=settings&settings_tab=' . $tab;
    }

    /**
     * Saves the Protection Mode settings the companion
     * plg_system_muruguardshield plugin reads on every request. Same
     * storage/permission level as savesettings() above -- this only
     * controls the plugin's behaviour, it does not check whether that
     * plugin is actually installed/enabled (the Settings panel surfaces
     * that separately so the admin isn't misled by a setting with no
     * effect).
     */
    /** Security presets: apply a protection level (only its settings change; the previous values are kept for Undo). */
    public function applypreset()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        $app = Factory::getApplication();
        $level = $app->input->getCmd('preset', '');
        $back = 'index.php?option=com_muruguard&view_panel=settings&settings_tab=site_protection#muru-presets';
        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/presets.php';
        if (!\MuruguardPresets::isLevel($level)) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_PRESET_UNKNOWN'), 'error');
            $this->setRedirect($back);
            return;
        }
        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $changed = $model->applySecurityPreset($level);
        $name = Text::_('COM_MURUGUARD_PRESET_' . strtoupper($level));
        $app->enqueueMessage($changed > 0
            ? Text::sprintf('COM_MURUGUARD_PRESET_APPLIED', $name, $changed)
            : Text::sprintf('COM_MURUGUARD_PRESET_ALREADY', $name), 'message');
        $this->setRedirect($back);
    }

    /** Security presets: put back the settings the last preset changed. */
    public function undopreset()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        $app = Factory::getApplication();
        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $ok = $model->undoSecurityPreset();
        $app->enqueueMessage(Text::_($ok ? 'COM_MURUGUARD_PRESET_UNDONE' : 'COM_MURUGUARD_PRESET_NOTHING_TO_UNDO'), $ok ? 'message' : 'warning');
        $this->setRedirect('index.php?option=com_muruguard&view_panel=settings&settings_tab=site_protection#muru-presets');
    }

    public function saveshieldsettings()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $app   = Factory::getApplication();
        $input = $app->input;

        $enabled          = (bool) $input->getInt('shield_enabled', 0);
        $blockPatterns    = (bool) $input->getInt('shield_block_patterns', 0);
        $blockBruteForce  = (bool) $input->getInt('shield_block_bruteforce', 0);
        $threshold        = $input->getInt('shield_bruteforce_threshold', 5);
        $window           = $input->getInt('shield_bruteforce_window', 15);
        $blockUserAgents  = (bool) $input->getInt('shield_block_useragents', 0);
        $blockCountries   = (bool) $input->getInt('shield_block_countries', 0);
        $blockedCountries = $input->getString('shield_blocked_countries', '');
        $sppbEndpoints    = (bool) $input->getInt('sppb_guard_endpoints', 1);

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');

        // These switches do nothing without plg_system_muruguardshield
        // actually installed and enabled -- the template already disables
        // every input in this form when that's the case, but that's only
        // a UI courtesy; a direct POST (or a stale page left open from
        // before the plugin was removed) could still reach here, so the
        // save itself is refused server-side too rather than silently
        // persisting settings with no effect.
        if (!$model->isShieldPluginActive()) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_SHIELD_PLUGIN_MISSING'), 'warning');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        $model->saveShieldSettings(
            $enabled,
            $blockPatterns,
            $blockBruteForce,
            $threshold,
            $window,
            $blockUserAgents,
            $blockCountries,
            $blockedCountries,
            $sppbEndpoints
        );

        $app->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        // Country blocking needs the local database: fetch it now rather
        // than leave the switch on with nothing to answer from.
        if ($blockCountries) {
            $geo = $model->refreshGeoIpIfInUse(true);
            if (is_array($geo) && empty($geo['ok'])) {
                $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_GEOIP_DOWNLOAD_FAILED', htmlspecialchars((string) ($geo['error'] ?? ''))), 'warning');
            } elseif (is_array($geo)) {
                $app->enqueueMessage(Text::_('COM_MURUGUARD_GEOIP_DOWNLOADED'), 'message');
            }
        }
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Settings > Site Protection: Upload lockdown on. $hours 0 = until switched off. */
    public function activateuploadlock()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();
        $app = Factory::getApplication();

        $hours = $app->input->getInt('uploadlock_hours', 24);
        if (!in_array($hours, [0, 1, 6, 24, 72], true)) $hours = 24;
        $includeAdmin = (bool) $app->input->getInt('uploadlock_admin', 0);

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $result = $model->activateUploadLock($hours, $includeAdmin);
        $app->enqueueMessage(
            $result['ok'] ? Text::_('COM_MURUGUARD_UPLOADLOCK_ON_MSG') : Text::sprintf('COM_MURUGUARD_UPLOADLOCK_FAILED_MSG', htmlspecialchars((string) $result['reason'])),
            $result['ok'] ? 'message' : 'error'
        );
        $this->setRedirect($this->settingsRedirectUrl());
    }

    public function deactivateuploadlock()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->deactivateUploadLock();
        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_UPLOADLOCK_OFF_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Settings > Site Protection: download or refresh the local GeoIP country database now. */
    public function geoipupdate()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        $app = Factory::getApplication();

        require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/geoip.php';
        if (function_exists('set_time_limit')) {
            @set_time_limit(120);
        }
        $result = \MuruguardGeoIp::downloadDatabase();
        if (!empty($result['ok'])) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_GEOIP_DOWNLOADED'), 'message');
        } else {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_GEOIP_DOWNLOAD_FAILED', htmlspecialchars((string) ($result['error'] ?? ''))), 'error');
        }
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Saves the Admin Lockdown toggle (see plg_system_muruguardshield's checkAdminLockdownGate()). */
    public function saveadminlockdown()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $enabled = (bool) Factory::getApplication()->input->getInt('harden_lock_admin_actions', 0);

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->saveAdminLockdownSetting($enabled);

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Saves the Protected User Snapshot & Auto-Revert toggle -- see MuruguardModelScanner::saveProtectedUsersSetting() for the auto-snapshot-on-first-enable behavior. */
    public function saveprotectedusers()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $enabled = (bool) Factory::getApplication()->input->getInt('protected_users_enabled', 0);

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->saveProtectedUsersSetting($enabled);

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_SETTINGS_SAVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** "Take/refresh snapshot now" button -- re-captures every current Super User's state as the new baseline and clears any still-open alert dedup entries. */
    public function snapshotprotectedusers()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $result = $model->snapshotProtectedUsers();

        Factory::getApplication()->enqueueMessage(
            Text::sprintf('COM_MURUGUARD_PROTECTED_USERS_SNAPSHOT_TAKEN_MSG', $result['count']),
            'message'
        );
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * "Test a request" -- previews what Shield WOULD do with a
     * hypothetical request, without it ever having happened. Every check
     * this calls is the exact same function plg_system_muruguardshield's
     * live runShieldCheck() calls, scoped to this edition's actual
     * feature set (see MuruguardHelper::testFirewallRequest()).
     */
    public function testfirewallrequest()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $input = Factory::getApplication()->input;
        $result = \MuruguardHelper::testFirewallRequest(
            $input->getString('test_url', ''),
            $input->getString('test_useragent', ''),
            $input->getString('test_ip', ''),
            ComponentHelper::getParams('com_muruguard')
        );

        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => true, 'checks' => $result]);
        Factory::getApplication()->close();
    }

    /**
     * MuRu Shield Hardening: activates the /administrator HTTP Basic
     * Auth gate. The password itself is never round-tripped back from
     * the server -- the "Generate securely" button fills the form
     * fields client-side, so the browser (and the admin looking at the
     * screen) already has it before this ever submits; the model
     * self-tests with real outbound requests and rolls back
     * automatically on any failure (see MuruguardHardeningHelper).
     */
    public function activatebackendauth()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();

        $app = Factory::getApplication();
        $username = trim($app->input->getString('backend_auth_username', ''));
        $password = (string) $app->input->get('backend_auth_password', '', 'raw');
        $repeat   = (string) $app->input->get('backend_auth_password_repeat', '', 'raw');

        if ($username === '' || $password === '') {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_MISSING_FIELDS_MSG'), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }
        if (strlen($password) < 8) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_PASSWORD_TOO_SHORT_MSG'), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }
        if ($password !== $repeat) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_PASSWORD_MISMATCH_MSG'), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        @ini_set('memory_limit', '256M');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $result = $model->activateBackendAuth($username, $password);

        if ($result['ok']) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_ACTIVATED_MSG'), 'message');
        } else {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_HARDENING_FAILED_MSG', $result['reason']), 'error');
        }
        $this->setRedirect($this->settingsRedirectUrl());
    }

    public function deactivatebackendauth()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->deactivateBackendAuth();

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_DEACTIVATED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * Extends the SAME backend credentials to the whole site. Requires
     * re-typing the current backend password (never persisted in
     * plaintext -- see activateBackendAuth()'s docblock) so the model
     * can confirm it's actually correct before writing anything.
     */
    public function activateemergencymode()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();

        $app = Factory::getApplication();
        $username = trim($app->input->getString('emergency_username', ''));
        $password = (string) $app->input->get('emergency_password', '', 'raw');

        if ($username === '' || $password === '') {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_HARDENING_MISSING_FIELDS_MSG'), 'error');
            $this->setRedirect($this->settingsRedirectUrl());
            return;
        }

        @ini_set('memory_limit', '256M');

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $result = $model->activateEmergencyMode($username, $password);

        if ($result['ok']) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_EMERGENCY_ACTIVATED_MSG'), 'message');
        } else {
            $app->enqueueMessage(Text::sprintf('COM_MURUGUARD_HARDENING_FAILED_MSG', $result['reason']), 'error');
        }
        $this->setRedirect($this->settingsRedirectUrl());
    }

    public function deactivateemergencymode()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();
        \MuruguardHelper::requireSuperUser();

        /** @var MuruguardModelScanner $model */
        $model = $this->getModel('Scanner');
        $model->deactivateEmergencyMode();

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_EMERGENCY_DEACTIVATED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * Adds one entry to the manual IP Access List (see
     * MuruguardHelper::addIpListEntry() for validation/storage). Same
     * admin-level permission as changing Protection Mode settings, since
     * a wrong entry here can lock an admin out of the site.
     */
    public function addipentry()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $app   = Factory::getApplication();
        $input = $app->input;

        $value = $input->getString('ip_value', '');
        $mode  = $input->getString('ip_mode', 'block');
        $note  = $input->getString('ip_note', '');

        $result = \MuruguardHelper::addIpListEntry($value, $mode, $note);
        if ($result['ok']) {
            $app->enqueueMessage(Text::_('COM_MURUGUARD_IPLIST_ADDED_MSG'), 'message');
        } else {
            $app->enqueueMessage(htmlspecialchars($result['error']), 'error');
        }

        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Removes one entry from the manual IP Access List. */
    public function removeipentry()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        $id = Factory::getApplication()->input->getString('ip_id', '');
        if ($id !== '') {
            \MuruguardHelper::removeIpListEntry($id);
        }

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_IPLIST_REMOVED_MSG'), 'message');
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /**
     * Dismisses a single finding as a false positive ("Mark as Safe" on
     * its row) -- see MuruguardHelper::addFalsePositive()/
     * fingerprintReasons() for why this is keyed on the exact reasons
     * text, not just the path/row-id, so a later genuine compromise of
     * the same path/row isn't silently hidden by an old dismissal. Same
     * edit-level permission as Clean, since dismissing a security finding
     * is a comparable judgment call.
     */
    public function markfalsepositive()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $app   = Factory::getApplication();
        $input = $app->input;

        $category    = $input->getCmd('fp_category', '');
        $identifier  = \MuruguardHelper::decodeFindingKey($input->getString('fp_identifier', ''));
        $fingerprint = $input->getString('fp_fingerprint', '');
        $note        = $input->getString('fp_note', '');

        $result = \MuruguardHelper::addFalsePositive($category, $identifier, $fingerprint, $note);

        // Only ever called via fetch() from the "Mark as Safe" button's JS
        // (see default.php) -- unmarkfalsepositive() below is the one
        // real <form> submit still needs a redirect. This one used to
        // redirect too, back to the bare results page, which the fetch()
        // call transparently followed and then discarded the resulting
        // full HTML page -- wasted work, and the actual source of a
        // real-world "gets kicked back to the plain results page" report,
        // since the JS then did its OWN reload on top of that. A small
        // JSON response is both cheaper and lets the button remove its
        // own row and update the surrounding counts in place, with zero
        // navigation at all.
        header('Content-Type: application/json; charset=utf-8');
        if ($result['ok']) {
            // The scan-results page reads from a 5-minute session cache, not
            // a fresh scan, on every load -- without invalidating it here,
            // a dismissal was saved correctly but the next full reload
            // (e.g. after a later "Run Scan") kept showing the same stale
            // pre-dismissal list, making it look like nothing happened.
            // Same cache-busting the delete/clean actions already do after
            // their own mutations. ($app->getSession() is Joomla 4-only.)
            $session = MuruguardCompat::getSession();
            $session->set('muruguard.filefindings', null);
            $session->set('muruguard.filefindings_time', 0);
            echo json_encode(['ok' => true]);
        } else {
            http_response_code(400);
            echo json_encode(['ok' => false, 'error' => (string) $result['error']]);
        }
        $app->close();
    }

    /** Reverses a "Mark as Safe" dismissal, making the finding reappear on the next scan. */
    public function unmarkfalsepositive()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireEditAccess();

        $id = Factory::getApplication()->input->getString('fp_id', '');
        if ($id !== '') {
            \MuruguardHelper::removeFalsePositive($id);
        }

        // Same reasoning as markfalsepositive() above -- without this, an
        // un-dismissed finding wouldn't reappear until the cache happened
        // to expire or the user manually re-scanned.
        // ($app->getSession() is Joomla 4-only.)
        $session = MuruguardCompat::getSession();
        $session->set('muruguard.filefindings', null);
        $session->set('muruguard.filefindings_time', 0);

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_FP_UNMARKED_MSG'), 'message');
        // This form lives inside Settings > Protection's False Positives
        // list (a real form submit, not fetch, unlike markfalsepositive()
        // above) -- redirecting to the bare dashboard URL previously
        // kicked the admin out of Settings entirely on every Restore
        // click, same class of bug as savesettings()/saveshieldsettings()
        // before they were fixed to use settingsRedirectUrl().
        $this->setRedirect($this->settingsRedirectUrl());
    }

    /** Clears the Protection Log. Requires the same admin-level permission as changing settings, since it's destroying a security audit trail, not just tidying a scan result. */
    public function clearattacklog()
    {
        Session::checkToken() or jexit(Text::_('JINVALID_TOKEN'));
        \MuruguardHelper::requireAdminAccess();

        \MuruguardHelper::clearAttackLog();

        Factory::getApplication()->enqueueMessage(Text::_('COM_MURUGUARD_ATTACK_LOG_CLEARED_MSG'), 'message');
        $this->setRedirect('index.php?option=com_muruguard');
    }
}