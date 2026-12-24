<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Controller;

use InvalidArgumentException;
use OCA\RansomwareProtection\AppInfo\Application;
use OCA\RansomwareProtection\Configuration;
use OCA\RansomwareProtection\Policy;
use OCA\RansomwareProtection\Rules;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\FrontpageRoute;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IL10N;
use OCP\IRequest;

final class SettingsController extends Controller {
	public function __construct(
		IRequest $request,
		private readonly Configuration $config,
		private readonly IL10N $l10n,
	) {
		parent::__construct(Application::ID, $request);
	}

	#[FrontpageRoute(verb: 'POST', url: '/settings/preview')]
	public function preview(array $policy, string $filename): JSONResponse {
		if (trim($filename) === '' || strlen($filename) > 255 || !mb_check_encoding($filename, 'UTF-8')
			|| preg_match('~[\\\\/\x00-\x1f\x7f]~', $filename)) {
			return $this->invalid($this->l10n->t('Enter a file name up to 255 bytes long, without a folder path.'));
		}
		try {
			$rules = new Rules(Policy::fromArray($policy));
			return new JSONResponse([
				'match' => $rules->match($filename),
				'allowedName' => $rules->isAllowedName($filename),
				'counts' => $rules->counts(),
			]);
		} catch (InvalidArgumentException $error) {
			return $this->invalid($error->getMessage());
		}
	}

	#[FrontpageRoute(verb: 'POST', url: '/settings')]
	#[PasswordConfirmationRequired]
	public function save(array $policy, string $revision): JSONResponse {
		if ($revision !== $this->config->revision()) {
			return new JSONResponse([
				'message' => $this->l10n->t('Another administrator changed these settings. Reload the page before saving.'),
			], Http::STATUS_CONFLICT);
		}
		if (array_diff_key(get_object_vars(new Policy()), $policy)) {
			return $this->invalid($this->l10n->t('Incomplete settings. Reload the page and try again.'));
		}
		try {
			$new = Policy::fromArray($policy);
			$this->config->save($new);
			return new JSONResponse([
				'revision' => $this->config->revision(),
				'counts' => (new Rules($new))->counts(),
			]);
		} catch (InvalidArgumentException $error) {
			return $this->invalid($error->getMessage());
		}
	}

	private function invalid(string $message): JSONResponse {
		return new JSONResponse(['message' => $message], Http::STATUS_UNPROCESSABLE_ENTITY);
	}
}
