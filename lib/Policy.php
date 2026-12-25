<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use InvalidArgumentException;
use TypeError;

final readonly class Policy {
	public const LISTS = ['extensions', 'notes', 'excludedExtensions', 'excludedNotes', 'allowedNames'];
	public const DEFAULT_ALLOWED_NAMES = [
		'bun.lock', 'bun.lockb', 'cargo.lock', 'composer.lock', 'flake.lock', 'gemfile.lock',
		'gradle.lockfile', 'mix.lock', 'package-lock.json', 'packages.lock.json', 'paket.lock',
		'pdm.lock', 'pipfile.lock', 'pixi.lock', 'pnpm-lock.yaml', 'podfile.lock', 'poetry.lock',
		'pubspec.lock', 'renv.lock', 'shard.lock', 'uv.lock', 'yarn.lock',
	];
	public const ACTIVITY_DEFAULTS = [
		'overwrite' => ['threshold' => 50, 'windowMinutes' => 5],
		'delete' => ['threshold' => 50, 'windowMinutes' => 5],
		'rename' => ['threshold' => 50, 'windowMinutes' => 5],
	];
	// Leave room in the per-account record for name matches and new upload fingerprints.
	public const MAX_ACTIVITY_THRESHOLD = 250;

	public function __construct(
		public string $mode = 'block',
		public int $threshold = 5,
		public int $windowMinutes = 30,
		public int $holdMinutes = 60,
		public bool $includeCommon = false,
		public bool $notify = true,
		public bool $notifyAdmins = true,
		public array $extensions = [],
		public array $notes = [],
		public array $excludedExtensions = [],
		public array $excludedNotes = [],
		public array $activity = self::ACTIVITY_DEFAULTS,
		public array $allowedNames = self::DEFAULT_ALLOWED_NAMES,
		public int $nameAllowance = 2,
		public bool $assessIncidents = true,
	) {
		if (!in_array($mode, ['block', 'monitor'], true)
			|| $threshold < 0 || $threshold > 100
			|| $nameAllowance < 0 || $nameAllowance > 100
			|| $windowMinutes < 1 || $windowMinutes > 1440
			|| $holdMinutes < 1 || $holdMinutes > 1440) {
			throw new InvalidArgumentException('Invalid protection mode or response limits.');
		}
		if (count($activity) !== count(self::ACTIVITY_DEFAULTS)) {
			throw new InvalidArgumentException('Provide all three file activity limits.');
		}
		foreach (self::ACTIVITY_DEFAULTS as $operation => $_) {
			$rule = $activity[$operation] ?? null;
			if (!is_array($rule) || count($rule) !== 2
				|| !is_int($rule['threshold'] ?? null) || $rule['threshold'] < 0 || $rule['threshold'] > self::MAX_ACTIVITY_THRESHOLD
				|| !is_int($rule['windowMinutes'] ?? null) || $rule['windowMinutes'] < 1 || $rule['windowMinutes'] > 1440) {
				throw new InvalidArgumentException('Use 0–250 files and 1–1,440 minutes for each activity.');
			}
		}
	}

	/** @return array<string, array{threshold: int, windowMinutes: int}> */
	public function activityLimits(): array {
		return $this->activity + ['uploads' => ['threshold' => $this->threshold, 'windowMinutes' => $this->windowMinutes]];
	}

	public static function fromArray(array $values): self {
		if (array_diff_key($values, get_object_vars(new self())) !== []) {
			throw new InvalidArgumentException('Unknown setting.');
		}

		foreach (self::LISTS as $key) {
			if (array_key_exists($key, $values)) {
				$values[$key] = self::normalizeList($values[$key], str_ends_with(strtolower($key), 'extensions'));
			}
		}
		try {
			$policy = new self(...$values);
		} catch (TypeError $e) {
			throw new InvalidArgumentException('Unexpected setting type.', previous: $e);
		}
		if (array_intersect($policy->extensions, $policy->excludedExtensions)
			|| array_intersect($policy->notes, $policy->excludedNotes)) {
			throw new InvalidArgumentException('A rule cannot be added and excluded at the same time.');
		}
		// Keep the existing size budget for 2.0 policies when adding built-in defaults.
		$budget = get_object_vars($policy);
		unset($budget['assessIncidents'], $budget['nameAllowance'], $budget['allowedNames']);
		$customNames = array_diff($policy->allowedNames, self::DEFAULT_ALLOWED_NAMES);
		if ($customNames) {
			$budget['allowedNames'] = array_values($customNames);
		}
		if (strlen(json_encode($budget, JSON_THROW_ON_ERROR)) > 48000) {
			throw new InvalidArgumentException('The combined rule lists are too large.');
		}
		return $policy;
	}

	private static function normalizeList(mixed $rules, bool $extensions): array {
		if (!is_array($rules) || !array_is_list($rules) || count($rules) > 1000) {
			throw new InvalidArgumentException('Each list accepts up to 1,000 rules.');
		}
		$result = [];
		foreach ($rules as $rule) {
			if (!is_string($rule) || !mb_check_encoding($rule, 'UTF-8') || strlen($rule) > 255
				|| preg_match('~[\\\\/*?\x00-\x1f\x7f]~', $rule)) {
				throw new InvalidArgumentException('Use literal file names or suffixes, one per line.');
			}
			$rule = mb_strtolower(trim($rule), 'UTF-8');
			if ($rule === '' || ($extensions && (!in_array($rule[0], ['.', '_'], true) || strlen($rule) < 2))) {
				throw new InvalidArgumentException('A suffix must start with a dot or underscore and include a name.');
			}
			$result[] = $rule;
		}
		return array_values(array_unique($result));
	}
}
