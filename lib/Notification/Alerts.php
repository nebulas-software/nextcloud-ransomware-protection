<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Notification;

use DateTime;
use OCA\RansomwareProtection\AppInfo\Application;
use OCA\RansomwareProtection\Incident;
use OCA\RansomwareProtection\Policy;
use OCP\IGroupManager;
use OCP\Notification\IManager;

final readonly class Alerts {
	public function __construct(private IManager $notifications, private IGroupManager $groups) {
	}

	public function send(string $uid, Incident $incident, Policy $policy, string $signal, array $assessment = []): void {
		$paused = $policy->mode === 'block' && $incident->until !== 0;
		$restricted = $policy->mode === 'block' && $signal === 'uploads';
		$params = ['minutes' => $policy->holdMinutes];
		if ($signal !== 'filename') {
			$params += ['operation' => $signal] + $policy->activityLimits()[$signal];
		}
		$notifyUser = $policy->notify && ($paused || $restricted || ($signal === 'filename' && count($incident->strikes) === 1));
		if ($policy->notifyAdmins && ($paused || $signal !== 'filename')) {
			$subject = $restricted ? 'admin_uploads' : ($paused ? 'admin' : 'monitor');
			foreach ($this->groups->get('admin')?->getUsers() ?? [] as $admin) {
				$recipient = $admin->getUID();
				if ($recipient === $uid) {
					$notifyUser = false;
				}
				$this->deliver($recipient, $uid, $subject, ['uid' => $uid] + $params + $assessment);
			}
		}
		if ($notifyUser) {
			$subject = $restricted ? 'uploads' : ($paused ? 'paused' : 'blocked');
			$this->deliver($uid, $uid, $subject, $params);
		}
	}

	private function deliver(string $recipient, string $uid, string $subject, array $params): void {
		$alert = $this->notifications->createNotification()
			->setApp(Application::ID)
			->setUser($recipient)
			->setDateTime(new DateTime())
			->setObject('incident', hash('sha256', $uid))
			->setSubject($subject, $params);
		$this->notifications->notify($alert);
	}
}
