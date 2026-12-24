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

	public function send(string $uid, Incident $incident, Policy $policy): void {
		$paused = $incident->until !== 0;
		if ($policy->notify && ($paused || count($incident->strikes) === 1)) {
			$this->deliver($uid, $uid, $paused ? 'paused' : 'blocked', ['minutes' => $policy->holdMinutes]);
		}
		if ($paused && $policy->notifyAdmins) {
			foreach ($this->groups->get('admin')?->getUsers() ?? [] as $admin) {
				if ($admin->getUID() !== $uid || !$policy->notify) {
					$this->deliver($admin->getUID(), $uid, 'admin', ['uid' => $uid, 'minutes' => $policy->holdMinutes]);
				}
			}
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
