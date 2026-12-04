<?php
/**
 * @package     com_muruguard
 * @license     GNU General Public License version 2 or later; see LICENSE.txt
 *
 * Security presets card. Included from default.php above the Settings tab bar, inside a panel that is shown with
 * the Site Protection tab only.
 */

defined('_JEXEC') or die;

use Joomla\CMS\HTML\HTMLHelper;
use Joomla\CMS\Language\Text;
use Joomla\CMS\Router\Route;

if (!$this->canAdmin || empty($this->securityPresets)) return;

require_once JPATH_ADMINISTRATOR . '/components/com_muruguard/helpers/presets.php';
$sp = $this->securityPresets;
$spIcons = ['basic' => '🌱', 'standard' => '🛡️', 'advanced' => '🔒', 'maximum' => '🏰'];
$spNum = static fn(string $k): bool => (bool) preg_match('/threshold|window|rate_max|rate_ban/', $k);
$spVal = static fn(string $k, int $v): string => $spNum($k) ? (string) $v : Text::_($v ? 'COM_MURUGUARD_PRESET_ON' : 'COM_MURUGUARD_PRESET_OFF');
$spActive = (string) ($sp['active'] ?? '');
?>
        <div id="muru-presets" class="bg-white border border-gray-200 rounded-xl shadow-sm p-6 mb-5">
            <div class="flex flex-wrap items-start justify-between gap-3 mb-4 mg-presets-head">
                <div>
                    <h3 class="text-sm font-bold text-gray-800 flex items-center gap-2">🎚️ <?= Text::_('COM_MURUGUARD_PRESET_TITLE') ?></h3>
                    <p class="text-xs text-gray-500 mt-1"><?= Text::_('COM_MURUGUARD_PRESET_INTRO') ?></p>
                </div>
                <div class="flex items-center gap-3">
                    <div class="text-xs text-gray-600">
                        <?= Text::_('COM_MURUGUARD_PRESET_CURRENT') ?>
                        <strong class="text-gray-800"><?= $spActive === '' ? Text::_('COM_MURUGUARD_PRESET_NONE') : Text::_('COM_MURUGUARD_PRESET_' . strtoupper($spActive)) ?></strong>
                    </div>
                    <button type="button" class="mg-btn-ghost mg-presets-toggle" data-mg-presets-toggle aria-expanded="true" aria-controls="muru-presets"
                            data-label-hide="<?= htmlspecialchars(Text::_('COM_MURUGUARD_PRESET_HIDE')) ?>" data-label-show="<?= htmlspecialchars(Text::_('COM_MURUGUARD_PRESET_SHOW')) ?>"><?= Text::_('COM_MURUGUARD_PRESET_HIDE') ?></button>
                </div>
            </div>
            <?php if ($spActive === 'custom'): ?>
            <p class="text-xs text-gray-600 mb-4"><?= Text::sprintf('COM_MURUGUARD_PRESET_CUSTOM_NOTE', Text::_('COM_MURUGUARD_PRESET_' . strtoupper((string) $sp['stored']))) ?></p>
            <?php endif; ?>
            <div class="mg-presets">
                <?php foreach (\MuruguardPresets::LEVELS as $lvl):
                    $plan = $sp['plans'][$lvl] ?? ['changes' => []];
                    $isOn = $spActive === $lvl;
                ?>
                <div class="mg-preset<?= $isOn ? ' is-active' : '' ?>">
                    <?php if ($lvl === \MuruguardPresets::RECOMMENDED): ?><span class="mg-preset-badge rec"><?= Text::_('COM_MURUGUARD_PRESET_RECOMMENDED') ?></span><?php endif; ?>
                    <?php if ($isOn): ?><span class="mg-preset-badge on">✓ <?= Text::_('COM_MURUGUARD_PRESET_ACTIVE') ?></span><?php endif; ?>
                    <div class="flex items-center gap-2 mt-1">
                        <span class="mg-preset-icon" aria-hidden="true"><?= $spIcons[$lvl] ?></span>
                        <span class="text-sm font-bold text-gray-800"><?= Text::_('COM_MURUGUARD_PRESET_' . strtoupper($lvl)) ?></span>
                    </div>
                    <p class="text-xs text-gray-600 mt-2 flex-1"><?= Text::_('COM_MURUGUARD_PRESET_' . strtoupper($lvl) . '_DESC') ?></p>
                    <?php if (!empty($plan['changes'])): ?>
                    <button type="button" class="mg-preset-open" data-mg-preset-open="mg-preset-dlg-<?= $lvl ?>" aria-haspopup="dialog">
                        <span><?= Text::plural('COM_MURUGUARD_PRESET_CHANGES_N', count($plan['changes'])) ?></span><span aria-hidden="true">›</span>
                    </button>
                    <dialog id="mg-preset-dlg-<?= $lvl ?>" class="mg-preset-dlg" aria-labelledby="mg-preset-dlg-<?= $lvl ?>-title">
                        <div class="mg-preset-dlg-inner">
                            <div class="mg-preset-dlg-head">
                                <div>
                                    <h3 id="mg-preset-dlg-<?= $lvl ?>-title" class="text-base font-bold text-gray-800"><?= $spIcons[$lvl] ?> <?= Text::_('COM_MURUGUARD_PRESET_' . strtoupper($lvl)) ?></h3>
                                    <p class="text-xs text-gray-500 mt-1"><?= Text::plural('COM_MURUGUARD_PRESET_CHANGES_N', count($plan['changes'])) ?></p>
                                </div>
                                <button type="button" class="mg-btn-ghost px-2 py-1 text-sm" data-mg-preset-close aria-label="<?= htmlspecialchars(Text::_('JCLOSE')) ?>">✕</button>
                            </div>
                            <ul class="mg-preset-list mg-preset-dlg-body text-gray-600">
                            <?php foreach ($plan['changes'] as $key => [$from, $to]): ?>
                            <li><span><?= Text::_(\MuruguardPresets::label($key)) ?></span><span class="whitespace-nowrap"><?= htmlspecialchars($spVal($key, (int) $from)) ?> → <strong><?= htmlspecialchars($spVal($key, (int) $to)) ?></strong></span></li>
                            <?php endforeach; ?>
                            </ul>
                            <div class="mg-preset-dlg-foot">
                                <button type="button" class="mg-btn-ghost px-4 py-2 text-xs font-semibold" data-mg-preset-close><?= Text::_('JCLOSE') ?></button>
                                <?php if (!$isOn): ?>
                                <form action="<?= Route::_('index.php?option=com_muruguard&task=scanner.applypreset', false) ?>" method="post" class="m-0"
                                      onsubmit="return confirm(<?= htmlspecialchars(json_encode(Text::sprintf('COM_MURUGUARD_PRESET_CONFIRM', Text::_('COM_MURUGUARD_PRESET_' . strtoupper($lvl)), count($plan['changes']))), ENT_QUOTES) ?>);">
                                    <?= HTMLHelper::_('form.token') ?>
                                    <input type="hidden" name="preset" value="<?= $lvl ?>">
                                    <button type="submit" class="mg-btn px-4 py-2 text-xs font-semibold"><?= Text::_('COM_MURUGUARD_PRESET_APPLY') ?></button>
                                </form>
                                <?php endif; ?>
                            </div>
                        </div>
                    </dialog>
                    <?php elseif (!$isOn): ?>
                    <p class="mt-3 text-xs text-gray-500"><?= Text::_('COM_MURUGUARD_PRESET_NO_CHANGES') ?></p>
                    <?php endif; ?>
                    <form action="<?= Route::_('index.php?option=com_muruguard&task=scanner.applypreset', false) ?>" method="post" class="mt-4"
                          onsubmit="return confirm(<?= htmlspecialchars(json_encode(Text::sprintf('COM_MURUGUARD_PRESET_CONFIRM', Text::_('COM_MURUGUARD_PRESET_' . strtoupper($lvl)), count($plan['changes']))), ENT_QUOTES) ?>);">
                        <?= HTMLHelper::_('form.token') ?>
                        <input type="hidden" name="preset" value="<?= $lvl ?>">
                        <button type="submit" class="mg-btn w-full justify-center inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold"<?= ($isOn || empty($plan['changes'])) ? ' disabled' : '' ?>>
                            <?= $isOn ? '✓ ' . Text::_('COM_MURUGUARD_PRESET_APPLIED_BTN') : Text::_('COM_MURUGUARD_PRESET_APPLY') ?>
                        </button>
                    </form>
                </div>
                <?php endforeach; ?>
            </div>
            <script>
            (function () {
                var root = document.getElementById('muru-presets');
                if (!root) return;
                var KEY = 'muruguard.presets.collapsed';
                var toggle = root.querySelector('[data-mg-presets-toggle]');
                function setCollapsed(on, remember) {
                    root.classList.toggle('is-collapsed', on);
                    if (toggle) {
                        toggle.setAttribute('aria-expanded', on ? 'false' : 'true');
                        toggle.textContent = toggle.getAttribute(on ? 'data-label-show' : 'data-label-hide');
                    }
                    if (remember) { try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (e) {} }
                }
                // Open by default; a "hide" choice is remembered in this browser only.
                try { if (localStorage.getItem(KEY) === '1') setCollapsed(true, false); } catch (e) {}
                // A link that points here (#muru-presets) always opens the section.
                function openFromHash() {
                    if (location.hash !== '#muru-presets') return;
                    if (root.classList.contains('is-collapsed')) setCollapsed(false, true);
                    setTimeout(function () { root.scrollIntoView({ block: 'start' }); }, 50);
                }
                openFromHash();
                window.addEventListener('hashchange', openFromHash);
                root.addEventListener('click', function (e) {
                    if (e.target.closest('[data-mg-presets-toggle]')) {
                        setCollapsed(!root.classList.contains('is-collapsed'), true);
                        return;
                    }
                    // Preset change lists open in a dialog so the cards keep one height.
                    var open = e.target.closest('[data-mg-preset-open]');
                    if (open) {
                        var dlg = document.getElementById(open.getAttribute('data-mg-preset-open'));
                        if (dlg && typeof dlg.showModal === 'function') dlg.showModal();
                        return;
                    }
                    if (e.target.closest('[data-mg-preset-close]')) {
                        var d = e.target.closest('dialog');
                        if (d) d.close();
                        return;
                    }
                    // A click on the backdrop lands on the dialog itself.
                    if (e.target.tagName === 'DIALOG') e.target.close();
                });
            })();
            </script>
            <div class="flex flex-wrap items-center justify-between gap-3 mt-4">
                <div>
                    <p class="text-xs text-gray-500"><?= Text::_('COM_MURUGUARD_PRESET_NEVER_TOUCHED') ?></p>
                    <p class="text-xs text-gray-500 mt-1">⭐ <?= Text::_('COM_MURUGUARD_PRESET_PRO_NOTE') ?></p>
                </div>
                <?php if (!empty($sp['undo'])): ?>
                <form action="<?= Route::_('index.php?option=com_muruguard&task=scanner.undopreset', false) ?>" method="post">
                    <?= HTMLHelper::_('form.token') ?>
                    <button type="submit" class="mg-btn-ghost inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold">↩ <?= Text::_('COM_MURUGUARD_PRESET_UNDO') ?></button>
                </form>
                <?php endif; ?>
            </div>
        </div>
