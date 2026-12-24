<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\BackgroundJob;

use OCA\RansomwareProtection\IncidentStore;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;

final class ExpireIncidents extends TimedJob {
	public function __construct(ITimeFactory $time, private readonly IncidentStore $incidents) {
		parent::__construct($time);
		$this->setInterval(3600);
	}

	protected function run($argument): void {
		$this->incidents->expire($this->time->getTime());
	}
}
