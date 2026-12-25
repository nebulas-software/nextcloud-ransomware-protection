<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

/** @var \OCA\RansomwareProtection\Policy $policy */
$policy = $_['policy'];
?>
<section id="rp-settings" aria-labelledby="rp-title">
	<form id="rp-form" method="post" data-revision="<?php p($_['revision']); ?>"
		  data-save-url="<?php p($_['saveUrl']); ?>" data-preview-url="<?php p($_['previewUrl']); ?>">
		<header class="rp-top">
			<div class="rp-brand">
				<div class="rp-symbol" aria-hidden="true"></div>
				<div>
					<h2 id="rp-title"><?php p($l->t('Ransomware protection')); ?></h2>
					<a href="https://nebulas-software.com/" rel="noreferrer noopener" target="_blank">Nebulas Software ↗</a>
				</div>
			</div>
			<div class="rp-actions">
				<span id="rp-save-status" role="status"></span>
				<button type="reset" id="rp-discard" hidden><?php p($l->t('Discard')); ?></button>
				<button type="submit" id="rp-save" class="primary" disabled><?php p($l->t('Save changes')); ?></button>
			</div>
		</header>
		<?php if ($_['skipped']): ?>
			<p class="rp-warning" role="alert"><?php p($l->t('Review the original app settings before saving. %s older entries could not be imported.', [$_['skipped']])); ?></p>
		<?php endif; ?>
		<div class="rp-columns">
			<div class="rp-left">
				<fieldset>
					<legend><?php p($l->t('Protection mode')); ?></legend>
					<p class="rp-sub"><?php p($l->t('Check file changes by signed-in WebDAV users.')); ?></p>
					<div class="rp-modes">
						<label class="rp-mode">
							<input type="radio" name="mode" value="block" <?php if ($policy->mode === 'block') { ?>checked<?php } ?>>
							<strong><?php p($l->t('Block matches')); ?></strong>
							<span><?php p($l->t('Block suspicious names and pause changes when a limit is reached.')); ?></span>
						</label>
						<label class="rp-mode">
							<input type="radio" name="mode" value="monitor" <?php if ($policy->mode === 'monitor') { ?>checked<?php } ?>>
							<strong><?php p($l->t('Monitor only')); ?></strong>
							<span><?php p($l->t('Log matches and allow changes, even during an existing pause.')); ?></span>
						</label>
					</div>
				</fieldset>

				<fieldset class="rp-group">
					<legend><?php p($l->t('File activity per user')); ?></legend>
					<p class="rp-sub"><?php p($l->t('Count distinct files in each rolling window, regardless of name or extension. Set a file count to 0 to turn off that check.')); ?></p>
					<div class="rp-limits">
						<span><?php p($l->t('Activity')); ?></span>
						<span id="rp-files"><?php p($l->t('Files')); ?></span>
						<span id="rp-minutes"><?php p($l->t('Minutes')); ?></span>
						<?php foreach ([
							'overwrite' => $l->t('Overwrites'),
							'delete' => $l->t('Deletions'),
							'rename' => $l->t('Renames and moves'),
						] as $operation => $label): ?>
							<span id="rp-<?php p($operation); ?>" data-operation="<?php p($operation); ?>"><?php p($label); ?></span>
							<input name="<?php p($operation); ?>Threshold" type="number" required min="0" max="<?php p($policy::MAX_ACTIVITY_THRESHOLD); ?>"
								   aria-labelledby="rp-<?php p($operation); ?> rp-files" value="<?php p($policy->activity[$operation]['threshold']); ?>">
							<input name="<?php p($operation); ?>Window" type="number" required min="1" max="1440"
								   aria-labelledby="rp-<?php p($operation); ?> rp-minutes" value="<?php p($policy->activity[$operation]['windowMinutes']); ?>">
						<?php endforeach; ?>
					</div>
				</fieldset>

				<fieldset id="rp-alerts" class="rp-group">
					<legend><?php p($l->t('Pause and notifications')); ?></legend>
					<p class="rp-sub"><?php p($l->t('In block mode, an activity limit or repeated name matches can pause changes for one user. Files stay readable.')); ?></p>
					<label class="rp-duration"><?php p($l->t('Pause duration in minutes')); ?>
						<input name="holdMinutes" type="number" required min="1" max="1440" value="<?php p($policy->holdMinutes); ?>">
					</label>
					<label class="rp-check">
						<input type="checkbox" name="notify" <?php if ($policy->notify) { ?>checked<?php } ?>>
						<span><?php p($l->t('Notify the user on the first block, an upload restriction or a pause')); ?></span>
					</label>
					<label class="rp-check">
						<input type="checkbox" name="notifyAdmins" <?php if ($policy->notifyAdmins) { ?>checked<?php } ?>>
						<span><?php p($l->t('Notify administrators of upload restrictions, pauses and limits reached in monitor mode')); ?></span>
					</label>
					<label class="rp-check">
						<input type="checkbox" name="assessIncidents" <?php if ($policy->assessIncidents) { ?>checked<?php } ?>>
						<span><?php p($l->t('Profile activity and verify new structured files and exact copies')); ?></span>
					</label>
					<p class="rp-sub"><?php p($l->t('Compare two home file samples with account and group history. At the upload limit, administrator reports can compare similar files of any size and ambiguous extension with one older account file. After the allowance, up to two new files can pass a full content check across direct uploads, chunk assemblies and bulk parts combined. Primary S3 storage supports direct and chunked verification up to 64 MiB. Small structured files, exact text copies and numeric tables can qualify. All attempts count toward the hard limit. Inconclusive cases stay blocked. Alerts omit file names and paths.')); ?></p>
				</fieldset>
			</div>

			<div class="rp-right">
				<div class="rp-preview">
					<h3><label for="rp-name"><?php p($l->t('Test a file name')); ?></label></h3>
					<p class="rp-sub"><?php p($l->t('Try your rules before saving. No file is uploaded.')); ?></p>
					<div class="rp-search">
						<input type="text" id="rp-name" name="filename" maxlength="255" placeholder="invoice.pdf.locked" autocomplete="off" spellcheck="false">
						<button id="rp-test" type="button"><?php p($l->t('Test')); ?></button>
					</div>
					<div class="rp-examples">
						<?php p($l->t('Try')); ?>
						<button type="button" data-sample="report.akira">report.akira</button>
						<button type="button" data-sample="composer.lock">composer.lock</button>
						<button type="button" data-sample="README.txt">README.txt</button>
					</div>
					<output id="rp-result" for="rp-name" aria-live="polite" hidden></output>
				</div>

				<h3><?php p($l->t('File name rules')); ?></h3>
				<p class="rp-sub" id="rp-counts"><?php p($l->t('%1$s suffix and pattern rules · %2$s note rules', [$_['counts']['extension'], $_['counts']['note']])); ?></p>
				<label class="rp-check">
					<input type="checkbox" name="includeCommon" <?php if ($policy->includeCommon) { ?>checked<?php } ?>>
					<span><?php p($l->t('Include common names and suffixes')); ?>
						<small><?php p($l->t('May flag legitimate files such as README.txt, backup.lock and firmware.bin.')); ?></small>
					</span>
				</label>
				<details>
					<summary>
						<?php p($l->t('Allowed file names')); ?>
						<span class="rp-quantity"><?php p(count($policy->allowedNames)); ?></span>
					</summary>
					<p class="rp-sub"><?php p($l->t('These exact names skip file name rules in every folder. Activity limits and pauses still apply.')); ?></p>
					<label><?php p($l->t('One file name per line, case insensitive')); ?>
						<textarea spellcheck="false" rows="5" name="allowedNames"><?php p(implode("\n", $policy->allowedNames)); ?></textarea>
					</label>
				</details>
				<?php foreach ([
					['extensions', 'notes', $l->t('Custom rules'), $l->t('Add suffixes and exact note names to the bundled rules.')],
					['excludedExtensions', 'excludedNotes', $l->t('Exclusions'), $l->t('Remove matching literal rules. Other rules can still apply to the same file.')],
				] as [$extKey, $noteKey, $title, $help]): ?>
					<details>
						<summary>
							<?php p($title); ?>
							<span class="rp-quantity"><?php p(count($policy->$extKey) + count($policy->$noteKey)); ?></span>
						</summary>
						<p class="rp-sub"><?php p($help); ?> <?php p($l->t('One value per line, case insensitive.')); ?></p>
						<label><?php p($l->t('File suffixes')); ?>
							<textarea spellcheck="false" rows="3" name="<?php p($extKey); ?>" placeholder=".example"><?php p(implode("\n", $policy->$extKey)); ?></textarea>
						</label>
						<label><?php p($l->t('Ransom note names')); ?>
							<textarea spellcheck="false" rows="3" name="<?php p($noteKey); ?>" placeholder="example-note.txt"><?php p(implode("\n", $policy->$noteKey)); ?></textarea>
						</label>
					</details>
				<?php endforeach; ?>

				<fieldset class="rp-group">
					<legend><?php p($l->t('File name limits per user')); ?></legend>
					<p class="rp-sub"><?php p($l->t('Allow a few distinct paths with ambiguous suffixes such as .lock when those rules are enabled. Set 0 to block the first match. Known ransomware suffixes and ransom notes are blocked immediately.')); ?></p>
					<div class="rp-numbers">
						<label><?php p($l->t('Ambiguous paths allowed')); ?>
							<input name="nameAllowance" type="number" required min="0" max="100" value="<?php p($policy->nameAllowance); ?>">
						</label>
						<label><?php p($l->t('Name match window')); ?>
							<span><input name="windowMinutes" type="number" required min="1" max="1440" value="<?php p($policy->windowMinutes); ?>"><span><?php p($l->t('min')); ?></span></span>
						</label>
					</div>
				</fieldset>
				<fieldset id="rp-pause" class="rp-group">
					<legend>
						<label class="rp-switch">
							<?php p($l->t('Detect repeated name matches')); ?>
							<input type="checkbox" name="autoPause" role="switch" <?php if ($policy->threshold > 0) { ?>checked<?php } ?>>
						</label>
					</legend>
					<p class="rp-sub"><?php p($l->t('New uploads with ambiguous extensions count toward the limit, even within the allowance. At the limit, only these uploads stop until an administrator clears the restriction. Ordinary uploads and allowed names can continue. Other repeated matches trigger a temporary pause.')); ?></p>
					<label class="rp-duration"><?php p($l->t('Distinct paths in the name match window')); ?>
						<input name="threshold" type="number" required min="1" max="100" value="<?php p($policy->threshold ?: 5); ?>">
					</label>
					<p class="rp-sub"><?php p($l->t('After checking the device, clear only the upload restriction with this command. Replace alice with the user ID.')); ?></p>
					<code>php occ ransomware_protection:block alice --clear-uploads</code>
				</fieldset>
			</div>
		</div>

		<footer>
			<span><?php p($l->t('Checks run locally. Some attacks may go undetected. Keep tested backups.')); ?></span>
			<a href="<?php p($_['manualUrl']); ?>" rel="noreferrer noopener" target="_blank"><?php p($l->t('Configure ransomware protection')); ?> ↗</a>
		</footer>
	</form>
</section>
