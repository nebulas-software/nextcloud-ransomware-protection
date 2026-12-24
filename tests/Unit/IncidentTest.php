<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\Incident;
use OCA\RansomwareProtection\Policy;
use PHPUnit\Framework\TestCase;

final class IncidentTest extends TestCase {
	public function testHoldStartsOnTheFifthDistinctPathNotTheSeventh(): void {
		$policy = new Policy();
		$incident = new Incident();
		foreach (range(1, 4) as $i) {
			$incident = $incident->observe("dir/$i.locked", $i, $policy);
			self::assertFalse($incident->held($i));
		}
		self::assertSame($incident, $incident->observe('dir/4.locked', 5, $policy));
		$held = $incident->observe('other/4.locked', 6, $policy);
		self::assertTrue($held->held(6));
		self::assertSame(3606, $held->until);
		self::assertSame($held, $held->observe('new.locked', 500, $policy));
		self::assertFalse($held->held(3606));
		self::assertSame([], $held->strikes);
	}

	public function testSlidingWindowExpiresAtBoundaryAndDoesNotPersistNames(): void {
		$policy = new Policy(threshold: 2, windowMinutes: 1, holdMinutes: 5);
		$first = (new Incident())->observe('private/report.locked', 5, $policy);
		self::assertStringNotContainsString('private', json_encode($first, JSON_THROW_ON_ERROR));
		$second = $first->observe('notes/readme.txt', 65, $policy);
		self::assertCount(1, $second->strikes);
		self::assertSame(0, $second->until);
		self::assertSame(366, $second->observe('private/report.locked', 66, $policy)->until);
	}

	public function testNoAutomaticHoldWhenMonitoringOrThresholdDisabled(): void {
		$empty = new Incident();
		self::assertSame($empty, $empty->observe('a', 1, new Policy(mode: 'monitor')));
		$policy = new Policy(threshold: 0);
		$incident = $empty;
		for ($i = 1; $i <= 150; ++$i) {
			$incident = $incident->observe((string)$i, $i, $policy);
		}
		self::assertFalse($incident->held(151));
		self::assertLessThanOrEqual(1, count($incident->strikes));
	}
}
