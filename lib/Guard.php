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
		private readonly IncidentStore $incidents,
		private readonly Alerts $alerts,
		private readonly ITimeFactory $clock,
		private readonly LoggerInterface $logger,
		private readonly IL10N $l10n,
	) {
	}

	/** A null destination only checks for a hold, as when a client deletes a file. */
	public function denial(?string $destination): ?string {
		$uid = $this->session->getUser()?->getUID();
		if ($uid === null) {
			return null;
		}

		$policy = $this->config->get();
		$now = $this->clock->getTime();
		if ($policy->mode === 'block' && $this->incidents->held($uid, $now)) {
			return $this->l10n->t('Ransomware protection has temporarily paused file changes. Contact your administrator.');
		}
		if ($destination === null) {
			return null;
		}
		$this->rules ??= new Rules($policy);
		$match = $this->rules->match(basename($destination));
		if ($match === null) {
			return null;
		}

		$context = ['app' => Application::ID, 'kind' => $match['kind'], 'mode' => $policy->mode];
		if ($policy->mode === 'monitor') {
			$this->logger->warning('Ransomware protection logged a match of type {kind}.', $context);
			return null;
		}

		try {
			$incident = $this->incidents->record($uid, $destination, $now, $policy);
			if ($incident !== null) {
				$this->logger->warning('Ransomware protection blocked a match of type {kind}.', $context);
				$this->alerts->send($uid, $incident, $policy);
			}
		} catch (Throwable $error) {
			// Failure to record a match or deliver a notification must never permit a write.
			$this->logger->error('Could not record or deliver a ransomware protection alert.', [
				'app' => Application::ID, 'error' => $error::class,
			]);
		}
		return $this->l10n->t('Ransomware protection blocked this file name. Check your device before retrying.');
	}
}
