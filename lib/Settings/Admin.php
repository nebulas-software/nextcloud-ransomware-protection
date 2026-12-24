<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Settings;

use OCA\RansomwareProtection\AppInfo\Application;
use OCA\RansomwareProtection\Configuration;
use OCA\RansomwareProtection\Rules;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\IURLGenerator;
use OCP\L10N\IFactory;
use OCP\Settings\ISettings;
use OCP\Util;

final readonly class Admin implements ISettings {
	public function __construct(
		private Configuration $config,
		private IURLGenerator $urls,
		private IFactory $languages,
	) {
	}

	public function getForm(): TemplateResponse {
		Util::addStyle(Application::ID, 'settings');
		Util::addScript(Application::ID, 'settings');
		$policy = $this->config->get();
		return new TemplateResponse(Application::ID, 'admin', [
			'policy' => $policy,
			'counts' => (new Rules($policy))->counts(),
			'skipped' => $this->config->skippedLegacyRules(),
			'revision' => $this->config->revision(),
			'saveUrl' => $this->urls->linkToRoute(Application::ID . '.settings.save'),
			'previewUrl' => $this->urls->linkToRoute(Application::ID . '.settings.preview'),
			'manualUrl' => Manual::url($this->languages->findLanguage()) . '#configure',
		], '');
	}

	public function getSection(): string {
		return Application::ID;
	}

	public function getPriority(): int {
		return 10;
	}
}
