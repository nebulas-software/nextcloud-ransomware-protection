<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

?>
<section class="section">
	<h2><?php p($l->t('Ransomware protection')); ?></h2>
	<?php if ($_['held']): ?>
		<p class="warning"><?php p($l->t('WebDAV file changes are temporarily paused. You can still read your files. Stop syncing and contact your administrator to check your device.')); ?></p>
	<?php elseif ($_['uploadsRestricted']): ?>
		<p class="warning"><?php p($l->t('New uploads with ambiguous file extensions are restricted. Other uploads and allowed names remain available. Check your device and contact your administrator.')); ?></p>
	<?php elseif ($_['monitor']): ?>
		<p><?php p($l->t('Your administrator is monitoring suspicious file names and unusual file activity. You can continue syncing.')); ?></p>
	<?php else: ?>
		<p><?php p($l->t('WebDAV file changes can be blocked for suspicious names or unusually many overwrites, deletions or renames. If changes are blocked, stop syncing and contact your administrator.')); ?></p>
	<?php endif; ?>
	<p><a href="<?php p($_['manualUrl']); ?>" rel="noreferrer noopener" target="_blank"><?php p($l->t('What to do if sync is blocked')); ?> ↗</a></p>
</section>
