<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Settings;

use OCA\RansomwareProtection\AppInfo\Application;
use OCP\IL10N;
use OCP\IURLGenerator;
use OCP\Settings\IIconSection;

final readonly class Section implements IIconSection {
	public function __construct(private IL10N $l10n, private IURLGenerator $urls) {
	}

	public function getID(): string {
		return Application::ID;
	}

	public function getName(): string {
		return $this->l10n->t('Ransomware protection');
	}

	public function getPriority(): int {
		return 55;
	}

	public function getIcon(): string {
		// Nextcloud inverts dark settings icons when the dark theme is active.
		return $this->urls->imagePath(Application::ID, 'settings.svg');
	}
}
