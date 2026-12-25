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
		private readonly IncidentAssessment $assessment,
		private readonly ITimeFactory $clock,
		private readonly LoggerInterface $logger,
		private readonly IL10N $l10n,
	) {
	}

	/**
	 * @param array<string, string> $targets Existing paths to check independently of name rules.
	 * @param (\Closure(): ?PendingUpload)|null $prepare Resolve the actual part or assembly only on demand.
	 */
	public function denial(
		?string $destination, array $targets = [], bool $upload = false,
		?PendingUpload $pending = null, ?\Closure $prepare = null,
	): ?string {
		$user = $this->session->getUser();
		$uid = $user?->getUID();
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
			[$changes, $existing] = $this->activity->identify($uid, $targets, $policy, $upload && $ambiguous);
			$newUpload = $upload && $ambiguous && !isset($changes['overwrite']);
			$path = ($blocking || $newUpload) && $match !== null ? $uid . "\0" . $destination : null;
			if (!$changes && $path === null) {
				return $blocking && $this->incidents->held($uid, $now) ? $this->paused() : null;
			}
			$candidate = null;
			if ($policy->assessIncidents && $destination !== null
				&& (!isset($changes['overwrite']) || $existing !== null)) {
				// Defer metadata access and hashing until the window needs a new sample.
				$candidate = static fn () => IncidentAssessment::fingerprint($uid, $destination, $existing);
			}
			$verifyUpload = null;
			$direct = $pending !== null && !$targets;
			$deferred = $prepare !== null && $pending === null && $targets === ['overwrite' => $destination];
			if ($blocking && $newUpload && $policy->assessIncidents && ($direct || $deferred)) {
				$verifyUpload = function (array $samples) use ($user, $destination, &$pending, $prepare, $now): bool|string {
					try {
						$pending ??= $prepare();
						if ($pending === null || !$this->assessment->verifyUpload($user, $samples, $destination, $pending, $now)) {
							return false;
						}
						return $pending->streaming() ? Incident::STREAMING : true;
					} catch (Throwable $error) {
						$this->logger->warning('Could not verify an ambiguous upload. Applying the normal limit.', [
							'app' => Application::ID, 'error' => $error::class,
						]);
						return false;
					}
				};
			}
			$incident = $this->incidents->record($uid, $path, $now, $policy, $changes, $ambiguous, $newUpload,
				$candidate, $verifyUpload, $reservation);
		} catch (Throwable $error) {
			$this->logger->error('Could not check ransomware protection limits.', [
				'app' => Application::ID, 'error' => $error::class,
			]);
			return $blocking ? $this->l10n->t('Could not check ransomware protection. Retry later or contact your administrator.') : null;
		}

		if ($incident->afterValidation !== null) {
			$commit = function () use ($uid, $incident, $reservation, $policy): bool {
				try {
					if ($reservation !== null && $this->config->get() == $policy
						&& $this->incidents->confirm($uid, $incident, $reservation, $policy, $this->clock->getTime())) {
						$this->logger->info('Ransomware protection verified the complete staged upload.', [
							'app' => Application::ID, 'kind' => 'verified_upload',
						]);
						return true;
					}
				} catch (Throwable $error) {
					$this->logger->warning('Could not confirm upload verification.', [
						'app' => Application::ID, 'error' => $error::class,
					]);
				}
				return false;
			};
			$reject = function () use ($uid, $incident, $policy): void {
				$this->log('extension', $policy);
				try {
					$this->alerts->send($uid, $incident, $policy, 'filename');
				} catch (Throwable $error) {
					$this->logger->error('Could not deliver a ransomware protection alert.', [
						'app' => Application::ID, 'error' => $error::class,
					]);
				}
			};
			try {
				if ($pending === null || !$pending->attach($commit, $reject)) {
					$reject();
					return $this->l10n->t('Could not verify the upload.');
				}
				return null;
			} catch (Throwable) {
				return $this->l10n->t('Could not verify the upload.');
			}
		} elseif ($incident->verifiedUpload !== null) {
			$this->logger->info('Ransomware protection accepted a new upload matching the local and group profile.', [
				'app' => Application::ID, 'kind' => 'verified_upload',
			]);
		}
		foreach ($incident->alerts as $signal) {
			$assessment = [];
			if ($destination !== null && isset($incident->reports[$signal])) {
				try {
					$assessment = $this->assessment->assess($user, $signal, $incident->reports[$signal], $destination, $now);
				} catch (Throwable $error) {
					$this->logger->warning('Ransomware incident comparison unavailable.', [
						'app' => Application::ID, 'error' => $error::class,
					]);
				}
			}
			$this->log($signal === 'filename' ? $match['kind'] : $signal, $policy, $assessment['verdict'] ?? null);
			try {
				$this->alerts->send($uid, $incident, $policy, $signal, $assessment);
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
		// A lost update cannot hand a prepared assembly or part to a different decision.
		$unconfirmed = $prepare !== null && $pending !== null && $incident->verifiedUpload === null;
		if ($blocking && $path !== null && ($unconfirmed || !$incident->permits($path))) {
			return $this->l10n->t('Ransomware protection blocked this file name. Check your device before retrying.');
		}
		return null;
	}

	private function paused(): string {
		return $this->l10n->t('Ransomware protection has temporarily paused file changes. Contact your administrator.');
	}

	private function log(string $kind, Policy $policy, ?string $verdict = null): void {
		$context = ['app' => Application::ID, 'kind' => $kind, 'mode' => $policy->mode];
		if ($verdict === null) {
			$this->logger->warning('Ransomware protection detected {kind} in {mode} mode.', $context);
			return;
		}
		$context['verdict'] = $verdict;
		if ($verdict === 'likely_routine' && $policy->notifyAdmins) {
			$this->logger->info('Likely routine uploads reached the limit in {mode} mode. Review the batch.', $context);
		} else {
			$this->logger->warning('Ransomware protection detected {kind} in {mode} mode. Verdict was {verdict}.', $context);
		}
	}
}
