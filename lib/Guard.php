<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCA\RansomwareProtection\AppInfo\Application;
use OCA\RansomwareProtection\Notification\Alerts;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;
use Throwable;

final class Guard {
	private ?Rules $rules = null;

	public function __construct(
		private readonly Configuration $config,
		private readonly IUserSession $session,
		private readonly FileActivity $activity,
		private readonly IncidentStore $incidents,
		private readonly Alerts $alerts,
		private readonly ITimeFactory $clock,
		private readonly LoggerInterface $logger,
		private readonly IL10N $l10n,
	) {
	}

	/** @param array<string, string> $targets Existing paths to check independently of name rules. */
	public function denial(?string $destination, array $targets = [], bool $upload = false): ?string {
		$uid = $this->session->getUser()?->getUID();
		if ($uid === null) {
			return null;
		}

		$policy = $this->config->get();
		$now = $this->clock->getTime();
		$blocking = $policy->mode === 'block';
		$match = null;
		if ($destination !== null) {
			$this->rules ??= new Rules($policy);
			$match = $this->rules->match(basename($destination));
		}
		if (!$blocking && $match !== null) {
			$this->log($match['kind'], $policy);
		}

		try {
			$ambiguous = $match['ambiguous'] ?? false;
			$changes = $this->activity->identify($uid, $targets, $policy, $upload && $ambiguous);
			$newUpload = $upload && $ambiguous && !isset($changes['overwrite']);
			$path = ($blocking || $newUpload) && $match !== null ? $uid . "\0" . $destination : null;
			if (!$changes && $path === null) {
				return $blocking && $this->incidents->held($uid, $now) ? $this->paused() : null;
			}
			$incident = $this->incidents->record($uid, $path, $now, $policy, $changes, $ambiguous, $newUpload);
		} catch (Throwable $error) {
			$this->logger->error('Could not check ransomware protection limits.', [
				'app' => Application::ID, 'error' => $error::class,
			]);
			return $blocking ? $this->l10n->t('Could not check ransomware protection. Retry later or contact your administrator.') : null;
		}

		foreach ($incident->alerts as $signal) {
			$this->log($signal === 'filename' ? $match['kind'] : $signal, $policy);
			try {
				$this->alerts->send($uid, $incident, $policy, $signal);
			} catch (Throwable $error) {
				// A delivery error must not change the decision already committed to storage.
				$this->logger->error('Could not deliver a ransomware protection alert.', [
					'app' => Application::ID, 'error' => $error::class,
				]);
			}
		}
		if ($blocking && $incident->held($now)) {
			return $this->paused();
		}
		if ($blocking && $newUpload && $incident->uploadsRestricted) {
			return $this->l10n->t('New uploads with ambiguous file extensions are restricted. Contact your administrator.');
		}
		if ($blocking && $path !== null && !$incident->permits($path)) {
			return $this->l10n->t('Ransomware protection blocked this file name. Check your device before retrying.');
		}
		return null;
	}

	private function paused(): string {
		return $this->l10n->t('Ransomware protection has temporarily paused file changes. Contact your administrator.');
	}

	private function log(string $kind, Policy $policy): void {
		$this->logger->warning('Ransomware protection detected {kind} in {mode} mode.', [
			'app' => Application::ID, 'kind' => $kind, 'mode' => $policy->mode,
		]);
	}
}
