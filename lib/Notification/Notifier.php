<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Notification;

use OCA\RansomwareProtection\AppInfo\Application;
use OCP\IURLGenerator;
use OCP\L10N\IFactory;
use OCP\Notification\INotification;
use OCP\Notification\INotifier;
use OCP\Notification\UnknownNotificationException;

final readonly class Notifier implements INotifier {
	public function __construct(private IFactory $languages, private IURLGenerator $urls) {
	}

	public function getID(): string {
		return Application::ID;
	}

	public function getName(): string {
		return $this->languages->get(Application::ID)->t('Ransomware protection');
	}

	public function prepare(INotification $notification, string $languageCode): INotification {
		if ($notification->getApp() !== Application::ID) {
			throw new UnknownNotificationException();
		}
		$l = $this->languages->get(Application::ID, $languageCode);
		$params = $notification->getSubjectParameters();
		$duration = $l->n('%n minute', '%n minutes', (int)($params['minutes'] ?? 0));
		$subject = match ($notification->getSubject()) {
			'blocked' => $l->t('Ransomware protection blocked a suspicious file name'),
			'paused' => $l->t('Ransomware protection paused your file changes for %s', [$duration]),
			'admin' => $l->t('Ransomware protection paused file changes for %1$s for %2$s', [$params['uid'], $duration]),
			'uploads' => $l->t('New uploads with ambiguous file extensions are restricted'),
			'admin_uploads' => $l->t('New uploads with ambiguous file extensions are restricted for %s', [$params['uid']]),
			'monitor' => $l->t('Ransomware protection detected unusual activity for %s in monitor mode', [$params['uid']]),
			default => throw new UnknownNotificationException(),
		};
		$verdict = $params['verdict'] ?? null;
		if ($verdict === 'likely_routine' && ($params['operation'] ?? null) === 'uploads') {
			$subject = $notification->getSubject() === 'monitor'
				? $l->t('Likely routine uploads for %s reached the limit in monitor mode', [$params['uid']])
				: $l->t('Review restricted uploads for %s that appear routine', [$params['uid']]);
		} elseif ($verdict === 'possible_encryption') {
			$subject = $l->t('Possible encryption detected. %s', [$subject]);
		}
		if (isset($params['operation'])) {
			$limit = [
				$l->n('%n file', '%n files', (int)$params['threshold']),
				$l->n('%n minute', '%n minutes', (int)$params['windowMinutes']),
			];
			$message = match ($params['operation']) {
				'overwrite' => $l->t('Overwrites reached the limit of %1$s in %2$s.', $limit),
				'delete' => $l->t('Deletions reached the limit of %1$s in %2$s.', $limit),
				'rename' => $l->t('Renames and moves reached the limit of %1$s in %2$s.', $limit),
				'uploads' => $l->t('New uploads with ambiguous extensions reached the limit of %1$s in %2$s.', $limit),
				default => throw new UnknownNotificationException(),
			};
			$message .= ' ' . $l->t('Check the affected device and confirm the changes were intentional.');
			if ($params['operation'] === 'uploads' && $notification->getSubject() !== 'monitor') {
				$message .= ' ' . $l->t('An administrator must clear this restriction. Ordinary uploads and allowed names remain available.');
			}
		} else {
			$message = $notification->getSubject() === 'admin'
				? $l->t('Several distinct file names matched ransomware rules. Check the affected device with the user before resuming sync.')
				: $l->t('Stop syncing and check your device. Contact your administrator before retrying. A matching file name alone does not prove infection.');
		}
		if (isset($params['content'], $params['history'])) {
			$message .= ' ' . match ($params['content']) {
				'unexpected' => $l->t('Possible encryption. A sampled file contains unusually random data for its expected format.'),
				'opaque' => $l->t('A sample looks compressed or encrypted. Its format could not be verified.'),
				'recognizable' => $l->t('Sampled files contain readable text or recognizable file headers.'),
				default => $l->t('File samples were unavailable or inconclusive.'),
			};
			$message .= ' ' . match ($params['history']) {
				'both' => $l->t('The extension is common in older files from this account and its group.'),
				'account' => $l->t('The extension is common in older files from this account.'),
				'group' => $l->t('The extension is common in older files from members of the same group.'),
				'absent' => $l->t('The extension was absent from the sample of older files in this account.'),
				default => $l->t('There is too little comparable file history to establish a pattern.'),
			};
			if (($params['resemblance'] ?? null) === 'header') {
				$message .= ' ' . $l->t('Two earlier uploads and an older account file have similar sizes and the same recognizable header. Their contents may still differ.');
			} elseif (($params['resemblance'] ?? null) === 'fields') {
				$message .= ' ' . $l->t('Two earlier uploads and an older account file have similar sizes and matching field names. Check the actual values with the user.');
			}
			if ($verdict === 'likely_routine') {
				$message .= ' ' . $l->t('Two earlier files match the expected text format. Confirm the batch with the user before approving any exceptions.');
			} elseif ($verdict === 'inconclusive' && ($params['operation'] ?? null) === 'uploads') {
				$message .= ' ' . $l->t('The evidence is inconclusive. Review the uploads with the user.');
			}
		}
		return $notification->setParsedSubject($subject)
			->setParsedMessage($message)
			->setIcon($this->urls->getAbsoluteURL($this->urls->imagePath(Application::ID, 'app.svg')));
	}
}
