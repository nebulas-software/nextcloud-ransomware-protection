<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\Incident;
use OCA\RansomwareProtection\Policy;
use PHPUnit\Framework\TestCase;

final class IncidentTest extends TestCase {
	public function testBatchRetriesDoNotRefillTheUploadAllowanceOrPauseOtherWrites(): void {
		$policy = new Policy();
		$state = new Incident();
		$pending = range(1, 100);
		$alerts = [];
		foreach ([100, 3701, 7302, 90000] as $now) {
			foreach ($pending as $key => $id) {
				$path = "private/$id.lock";
				$state = $state->observe($path, $now, $policy, ambiguous: true, newUpload: true);
				self::assertFalse($state->held($now), 'An ambiguous upload must not pause ordinary writes');
				if ($state->permits($path)) {
					unset($pending[$key]);
				}
				array_push($alerts, ...$state->alerts);
				self::assertStringNotContainsString('private', $state->encode());
				$state = Incident::restore($state->encode(), $state->until, $state->uploadsRestricted);
			}
			self::assertSame(range(3, 100), array_values($pending));
			self::assertTrue($state->uploadsRestricted);
		}
		self::assertSame(['filename', 'filename', 'uploads'], $alerts);
	}

	public function testRetriesOfTheSameNewPathDoNotTurnASmallBatchIntoABurst(): void {
		$policy = new Policy();
		$state = new Incident();
		foreach (range(1, 100) as $i) {
			$state = $state->observe('one.lock', $i, $policy, ambiguous: true, newUpload: true);
			self::assertTrue($state->permits('one.lock'));
			self::assertSame([], $state->alerts);
		}
		$state = $state->observe('two.lock', 101, $policy, ambiguous: true, newUpload: true);
		self::assertTrue($state->permits('two.lock'));
		$state = $state->observe('three.lock', 102, $policy, ambiguous: true, newUpload: true);
		self::assertFalse($state->permits('three.lock'));
		self::assertFalse($state->held(102));
		self::assertFalse($state->uploadsRestricted);
	}

	public function testUploadLimitUsesTheConfiguredWindowAndCountsAllowedMatches(): void {
		$policy = new Policy(threshold: 3, windowMinutes: 1);
		$state = new Incident();
		foreach (['before' => 10, 'first' => 70, 'second' => 71] as $path => $time) {
			$state = $state->observe($path, $time, $policy, ambiguous: true, newUpload: true);
			self::assertTrue($state->permits($path));
			self::assertFalse($state->uploadsRestricted);
		}
		$burst = $state->observe('third', 72, $policy, ambiguous: true, newUpload: true);
		self::assertSame(['uploads'], $burst->alerts);
		self::assertTrue($burst->uploadsRestricted);
		self::assertFalse($burst->held(72));
		self::assertFalse($burst->permits('first'));
		self::assertFalse($burst->permits('third'));
	}

	public function testOnlyNewAmbiguousDestinationsTriggerTheUploadRestriction(): void {
		$policy = new Policy(threshold: 2);
		$first = (new Incident())->observe('one', 1, $policy, ambiguous: true, newUpload: true);
		foreach ([[false, true], [true, false]] as [$ambiguous, $newUpload]) {
			$second = $first->observe('two', 2, $policy, ambiguous: $ambiguous, newUpload: $newUpload);
			self::assertFalse($second->uploadsRestricted);
			self::assertTrue($second->held(2), 'Mixed name matches must retain the normal pause');
		}
		$off = new Policy(threshold: 0);
		$state = new Incident();
		foreach (range(1, 100) as $i) {
			$state = $state->observe((string)$i, $i, $off, ambiguous: true, newUpload: true);
		}
		self::assertFalse($state->uploadsRestricted);
		self::assertSame([], $state->activity);
	}

	public function testUploadRestrictionPreservesOtherActivityAndOutlastsAnIndependentPause(): void {
		$policy = new Policy(threshold: 2, holdMinutes: 1);
		$state = (new Incident())->observe(null, 10, $policy, ['delete' => array_map('strval', range(1, 49))]);
		$state = $state->observe('one', 11, $policy, ambiguous: true, newUpload: true);
		$state = $state->observe('two', 12, $policy, ambiguous: true, newUpload: true);
		self::assertCount(49, $state->activity['delete']['files']);
		$paused = $state->observe(null, 13, $policy, ['delete' => ['last']]);
		self::assertTrue($paused->held(13));
		self::assertSame(['delete'], $paused->alerts);
		self::assertTrue($paused->uploadsRestricted);
		$retry = $paused->observe('one', 73, $policy, ambiguous: true, newUpload: true);
		self::assertFalse($retry->held(73));
		self::assertFalse($retry->permits('one'));
	}

	public function testSwitchingModesOrTurningOffDetectionDoesNotReleaseAnExistingRestriction(): void {
		$state = (new Incident())->observe('first', 1, new Policy(threshold: 1), ambiguous: true, newUpload: true);
		self::assertTrue($state->uploadsRestricted);
		$state = Incident::restore($state->encode(), 0, $state->uploadsRestricted);
		$observed = $state->observe('second', 2, new Policy(mode: 'monitor'), ambiguous: true, newUpload: true);
		self::assertTrue($observed->uploadsRestricted);
		$after = $observed->observe('third', 86402, new Policy(threshold: 0), ambiguous: true, newUpload: true);
		self::assertTrue($after->uploadsRestricted);
		self::assertFalse($after->permits('third'));
		self::assertFalse($after->held(86402));
		self::assertSame([], $after->alerts);
	}

	public function testMonitorReportsAmbiguousUploadsOnceWithoutEnforcingOrCarryingThemIntoBlockMode(): void {
		$monitor = new Policy(mode: 'monitor', threshold: 2);
		$first = (new Incident())->observe('first', 10, $monitor, ambiguous: true, newUpload: true);
		$second = $first->observe('second', 11, $monitor, ambiguous: true, newUpload: true);
		self::assertSame(['uploads'], $second->alerts);
		self::assertFalse($second->uploadsRestricted);
		self::assertFalse($second->held(11));
		$restored = Incident::restore($second->encode(), 0);
		self::assertSame([], $restored->observe('third', 12, $monitor, ambiguous: true, newUpload: true)->alerts);
		$blocking = $restored->observe('fourth', 13, new Policy(threshold: 2), ambiguous: true, newUpload: true);
		self::assertTrue($blocking->permits('fourth'));
		self::assertFalse($blocking->uploadsRestricted);
	}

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

	public function testFirstTwoAmbiguousPathsAreAllowedButStillCountTowardThePause(): void {
		$policy = new Policy();
		$first = (new Incident())->observe('a/private.lock', 1, $policy, ambiguous: true);
		self::assertTrue($first->permits('a/private.lock'));
		self::assertSame([], $first->alerts);
		self::assertSame(1801, $first->expiresAt($policy));
		self::assertStringNotContainsString('private', $first->encode());
		$restored = Incident::restore($first->encode(), 0);
		self::assertSame($restored, $restored->observe('a/private.lock', 2, $policy, ambiguous: true));
		$second = $restored->observe('b/private.lock', 3, $policy, ambiguous: true);
		self::assertTrue($second->permits('b/private.lock'));
		self::assertSame([], $second->alerts);
		$third = $second->observe('c/private.lock', 4, $policy, ambiguous: true);
		self::assertFalse($third->permits('c/private.lock'));
		self::assertSame(['filename'], $third->alerts);
		self::assertCount(1, $third->strikes);
		self::assertSame($third, $third->observe('c/private.lock', 5, $policy, ambiguous: true));
		$fourth = $third->observe('note.txt', 6, $policy);
		self::assertFalse($fourth->permits('note.txt'));
		self::assertFalse($fourth->held(6));
		$held = $fourth->observe('d/private.lock', 7, $policy, ambiguous: true);
		self::assertTrue($held->held(7));
		self::assertSame(['filename'], $held->alerts);
		self::assertFalse($held->permits('a/private.lock'));
	}

	public function testAllowanceExpiresPerPathWithoutAutomaticPauses(): void {
		$policy = new Policy(threshold: 0, windowMinutes: 1, nameAllowance: 1);
		$one = (new Incident())->observe('first', 10, $policy, ambiguous: true);
		$two = $one->observe('second', 69, $policy, ambiguous: true);
		self::assertFalse($two->permits('second'));
		$expired = $two->observe('third', 70, $policy, ambiguous: true);
		self::assertFalse($expired->permits('first'));
		self::assertTrue($expired->permits('third'));
		self::assertFalse($expired->held(70));
		$strict = $expired->observe('third', 71, new Policy(nameAllowance: 0), ambiguous: true);
		self::assertFalse($strict->permits('third'));
		self::assertSame(['filename'], $strict->alerts);
	}

	public function testStricterRulesAndActivityLimitsTakePriorityOverTheAllowance(): void {
		$policy = new Policy();
		$first = (new Incident())->observe('a', 10, $policy, ambiguous: true);
		$strict = $first->observe('a', 11, $policy);
		self::assertFalse($strict->permits('a'));
		self::assertSame(['filename'], $strict->alerts);
		$held = $first->observe('b', 12, $policy, ['overwrite' => array_map('strval', range(1, 50))], ambiguous: true);
		self::assertTrue($held->held(12));
		self::assertSame(['overwrite'], $held->alerts);
		self::assertFalse($held->permits('b'));
		$immediate = (new Incident())->observe('a', 12, new Policy(threshold: 1), ambiguous: true);
		self::assertTrue($immediate->held(12));
		$empty = new Incident();
		self::assertSame($empty, $empty->observe('a', 12, new Policy(mode: 'monitor'), ambiguous: true));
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
