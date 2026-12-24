<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Settings;

use OCA\RansomwareProtection\AppInfo\Application;
use OCA\RansomwareProtection\Configuration;
use OCA\RansomwareProtection\IncidentStore;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IUserSession;
use OCP\Settings\ISettings;

final readonly class Personal implements ISettings {
	public function __construct(
		private Configuration $config,
		private IncidentStore $incidents,
		private IUserSession $session,
		private ITimeFactory $clock,
	) {
	}

	public function getForm(): TemplateResponse {
		$uid = $this->session->getUser()?->getUID();
		$monitor = $this->config->get()->mode === 'monitor';
		return new TemplateResponse(Application::ID, 'personal', [
			'monitor' => $monitor,
			'held' => !$monitor && $uid !== null && $this->incidents->held($uid, $this->clock->getTime()),
		], '');
	}

	public function getSection(): string {
		return 'security';
	}

	public function getPriority(): int {
		return 65;
	}
}
