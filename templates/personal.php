<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

?>
<section class="section">
	<h2><?php p($l->t('Ransomware protection')); ?></h2>
	<?php if ($_['held']): ?>
		<p class="warning"><?php p($l->t('WebDAV file changes are temporarily paused. You can still read your files. Stop syncing and contact your administrator to check your device.')); ?></p>
	<?php elseif ($_['monitor']): ?>
		<p><?php p($l->t('Your administrator is monitoring suspicious file names. Matching files can still sync.')); ?></p>
	<?php else: ?>
		<p><?php p($l->t('WebDAV uploads, copies and moves with names matching ransomware rules are blocked. If a file is blocked, stop syncing and ask your administrator to review the match.')); ?></p>
	<?php endif; ?>
</section>
