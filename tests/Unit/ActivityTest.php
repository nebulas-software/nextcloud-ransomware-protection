<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use InvalidArgumentException;
use OCA\RansomwareProtection\Incident;
use OCA\RansomwareProtection\Policy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ActivityTest extends TestCase {
	public static function operations(): iterable {
		foreach (['overwrite', 'delete', 'rename'] as $operation) {
			yield $operation => [$operation];
		}
	}

	private const LIMITS = [
		'overwrite' => ['threshold' => 3, 'windowMinutes' => 2],
		'delete' => ['threshold' => 2, 'windowMinutes' => 1],
		'rename' => ['threshold' => 4, 'windowMinutes' => 3],
	];

	private static function policy(string $mode = 'block'): Policy {
		return new Policy(mode: $mode, threshold: 0, holdMinutes: 10, activity: self::LIMITS);
	}

	#[DataProvider('operations')]
	public function testIndependentLimitsBlockTheTriggeringChangeWithoutANameMatch(string $operation): void {
		$policy = self::policy();
		$state = new Incident();
		$limit = $policy->activity[$operation]['threshold'];
		for ($i = 1; $i < $limit; ++$i) {
			$state = $state->observe(null, $i, $policy, [$operation => ["file-$i"]]);
			self::assertFalse($state->held($i));
			self::assertSame([], $state->alerts);
		}
		$held = $state->observe(null, 10, $policy, [$operation => ['last']]);
		self::assertSame([$operation], $held->alerts);
		self::assertSame(610, $held->until);
		self::assertTrue($held->held(609));
		self::assertFalse($held->held(610));
		self::assertSame([], $held->activity);
		self::assertSame([], $held->strikes);
		self::assertSame($held, $held->observe(null, 20, $policy, ['delete' => ['a', 'b']]));
		self::assertFalse($held->observe(null, 610, $policy, [$operation => ['new']])->held(610));
	}

	#[DataProvider('operations')]
	public function testRollingWindowCountsAFileOnceAndRefreshesItsLastChange(string $operation): void {
		$policy = self::policy();
		$limit = $policy->activity[$operation];
		$seconds = 60 * $limit['windowMinutes'];
		$state = new Incident();
		foreach ([1, 10, 20, 30, 40] as $time) {
			$state = $state->observe(null, $time, $policy, [$operation => ['same-file']]);
			self::assertFalse($state->held($time));
		}
		$others = array_map('strval', range(1, $limit['threshold'] - 1));
		$justInside = $state->observe(null, $seconds + 39, $policy, [$operation => $others]);
		self::assertTrue($justInside->held($seconds + 39));
		$expired = $state->observe(null, $seconds + 40, $policy, [$operation => $others]);
		self::assertFalse($expired->held($seconds + 40));
	}

	public function testKindsAndWindowExpiriesAreIndependent(): void {
		$policy = self::policy();
		$state = (new Incident())->observe(null, 5, $policy, [
			'overwrite' => ['a', 'b'], 'delete' => ['c'], 'rename' => ['a', 'd', 'e'],
		]);
		self::assertFalse($state->held(5));
		self::assertSame(185, $state->expiresAt($policy));
		$state = $state->observe(null, 65, $policy, ['delete' => ['f']]);
		self::assertFalse($state->held(65));
		self::assertSame(['rename'], $state->observe(null, 126, $policy, ['rename' => ['g']])->alerts);
	}

	public function testZeroDisablesOnlyOneDetectorAndNameExclusionsCannotDisableOthers(): void {
		$config = self::policy()->activity;
		$config['overwrite']['threshold'] = 0;
		$policy = new Policy(activity: $config, excludedExtensions: ['.locked']);
		$empty = new Incident();
		self::assertSame($empty, $empty->observe(null, 1, $policy, ['overwrite' => ['a', 'b', 'c']]));
		$held = $empty->observe(null, 2, $policy, ['delete' => ['a', 'b']]);
		self::assertSame(['delete'], $held->alerts);
	}

	public function testFilenameStrikeAndActivityCanShareAWindowAndRoundTripPrivately(): void {
		$settings = new Policy(threshold: 2, activity: self::policy()->activity);
		$first = (new Incident())->observe('private/one.locked', 50, $settings, ['delete' => ['private-file-id']]);
		self::assertSame(['filename'], $first->alerts);
		$payload = $first->encode();
		self::assertStringNotContainsString('private', $payload);
		$state = Incident::restore($payload, 0);
		self::assertSame([], $state->alerts);
		self::assertSame(['delete'], $state->observe(null, 60, $settings, ['delete' => ['b']])->alerts);
		self::assertSame(['filename'], $state->observe('two.locked', 60, $settings)->alerts);
		self::assertSame(1850, $state->expiresAt($settings));
	}

	public function testExistingFilenameOnlyRowsAndSettingsRemainReadable(): void {
		$policy = Policy::fromArray(['threshold' => 2, 'holdMinutes' => 5]);
		self::assertSame(['threshold' => 50, 'windowMinutes' => 5], $policy->activity['delete']);
		$legacy = json_encode([hash('sha256', 'one.locked') => 900], JSON_THROW_ON_ERROR);
		$state = Incident::restore($legacy, 0);
		self::assertTrue($state->observe('two.locked', 910, $policy)->held(910));
		self::assertTrue(Incident::restore('[]', 2000)->held(1900));
	}

	public function testMonitorReportsWithoutPausingAndItsHistoryCannotCauseALaterHold(): void {
		$monitor = self::policy('monitor');
		$state = (new Incident())->observe(null, 1, $monitor, ['delete' => ['first']]);
		$block = $state->observe(null, 2, self::policy(), ['delete' => ['second']]);
		self::assertFalse($block->held(2));
		$report = $state->observe(null, 3, $monitor, ['delete' => ['third']]);
		self::assertSame(['delete'], $report->alerts);
		self::assertSame(0, $report->until);
		$repeat = Incident::restore($report->encode(), 0)->observe(null, 4, $monitor, ['delete' => ['fourth', 'fifth']]);
		self::assertSame([], $repeat->alerts);
		self::assertFalse($repeat->held(4));
	}

	public function testReplacementMoveCanReportBothLimitsInMonitorMode(): void {
		$policy = self::policy('monitor');
		$state = (new Incident())->observe(null, 10, $policy, [
			'overwrite' => ['a', 'b'], 'rename' => ['d', 'e', 'f'],
		]);
		$report = $state->observe(null, 20, $policy, ['overwrite' => ['c'], 'rename' => ['g']]);
		self::assertSame(['overwrite', 'rename'], $report->alerts);
		$restored = Incident::restore($report->encode(), 0);
		self::assertSame([], $restored->observe(null, 21, $policy, ['overwrite' => ['a', 'b', 'c']])->alerts);
		self::assertSame(['overwrite'], $restored->observe(null, 140, $policy, ['overwrite' => ['a', 'b', 'c']])->alerts);
	}

	public function testAChangedLimitRestartsOnlyItsOwnWindow(): void {
		$state = (new Incident())->observe(null, 1, self::policy(), ['overwrite' => ['a'], 'delete' => ['b']]);
		$limits = self::LIMITS;
		$limits['overwrite']['threshold'] = 2;
		$policy = new Policy(activity: $limits);
		$state = $state->observe(null, 2, $policy, ['overwrite' => ['c']]);
		self::assertFalse($state->held(2));
		self::assertTrue($state->observe(null, 3, $policy, ['delete' => ['d']])->held(3));
	}

	public function testMaximumStateFitsInAnExistingTextColumn(): void {
		$limits = [];
		$changes = [];
		foreach (self::LIMITS as $operation => $_) {
			$limits[$operation] = ['threshold' => 250, 'windowMinutes' => 1440];
			$changes[$operation] = array_map('strval', range(1, 249));
		}
		$policy = new Policy(threshold: 100, windowMinutes: 1440, activity: $limits, nameAllowance: 100, assessIncidents: true);
		$sample = ['index' => str_repeat('a', 32), 'digest' => str_repeat('b', 64), 'before' => str_repeat('c', 64)];
		$state = new Incident();
		foreach (['1', '2'] as $id) {
			$state = $state->observe(null, 1900000000, $policy, ['overwrite' => [$id], 'rename' => [$id]], candidate: static fn () => $sample);
		}
		$state = $state->observe(null, 1900000000, $policy, $changes);
		foreach (range(1, 99) as $number) {
			$state = $state->observe("entry-$number", 1900000000, $policy, ambiguous: true, newUpload: true, candidate: static fn () => $sample);
		}
		self::assertCount(99, $state->activity['uploads']['files']);
		self::assertTrue($state->permits('entry-99'));
		self::assertLessThan(65536, strlen($state->encode()));
		self::assertSame($state->activity, Incident::restore($state->encode(), 0)->activity);
	}

	public static function invalidActivity(): iterable {
		yield 'missing detectors' => [[]];
		yield 'unexpected detector' => [self::LIMITS + ['create' => ['threshold' => 1, 'windowMinutes' => 1]]];
		foreach ([null, 1, ['threshold' => -1, 'windowMinutes' => 2],
			['threshold' => 251, 'windowMinutes' => 2], ['threshold' => '2', 'windowMinutes' => 2],
			['threshold' => 1, 'windowMinutes' => 0], ['threshold' => 1, 'windowMinutes' => 1441],
			['threshold' => 1, 'windowMinutes' => false], ['threshold' => 1], ['windowMinutes' => 1],
			['threshold' => 1, 'windowMinutes' => 1, 'other' => 1]] as $bad) {
			$values = self::LIMITS;
			$values['rename'] = $bad;
			yield [$values];
		}
	}

	#[DataProvider('invalidActivity')]
	public function testInvalidActivityIsRejected(array $activity): void {
		$this->expectException(InvalidArgumentException::class);
		Policy::fromArray(['activity' => $activity]);
	}
}
