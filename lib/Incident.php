<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

final readonly class Incident {
	/**
	 * @param array<string, int> $strikes Suspicious paths and their first observation times.
	 * @param array<string, array> $activity Rolling windows of file fingerprints by operation.
	 * @param list<string> $alerts New signals for this request only. Never replayed from storage.
	 */
	public function __construct(
		public array $strikes = [],
		public int $until = 0,
		public array $activity = [],
		public array $alerts = [],
	) {
	}

	public static function restore(string $payload, int $until): self {
		$data = json_decode($payload, true, flags: JSON_THROW_ON_ERROR);
		// 2.0 stored a flat map of filename strikes.
		return new self($data['strikes'] ?? $data, $until, $data['activity'] ?? []);
	}

	public function encode(): string {
		return json_encode(['strikes' => $this->strikes, 'activity' => $this->activity],
			JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
	}

	public function expiresAt(Policy $policy): int {
		$expires = $this->strikes ? max($this->strikes) + 60 * $policy->windowMinutes : 0;
		foreach ($this->activity as $window) {
			$expires = max($expires, $window['expires']);
		}
		return max($this->until, $expires);
	}

	public function held(int $now): bool {
		return $this->until > $now;
	}

	/**
	 * @param ?string $path Only supplied for a filename rule match.
	 * @param array<string, list<string>> $changes Account-scoped file identities per operation.
	 */
	public function observe(?string $path, int $now, Policy $policy, array $changes = []): self {
		$blocking = $policy->mode === 'block';
		if ($blocking && $this->held($now)) {
			return $this;
		}
		$alerts = [];
		$start = $now - $policy->windowMinutes * 60;
		$recent = array_filter($this->strikes, static fn (int $time): bool => $time > $start);
		if ($blocking && $path !== null && ($policy->threshold > 0 || !$recent)) {
			$digest = hash('sha256', $path);
			if (!isset($recent[$digest])) {
				$recent[$digest] = $now;
				$alerts[] = 'filename';
				if ($policy->threshold > 0 && count($recent) >= $policy->threshold) {
					return new self(until: $now + $policy->holdMinutes * 60, alerts: $alerts);
				}
			}
		}

		$activity = [];
		foreach (Policy::ACTIVITY_DEFAULTS as $operation => $_) {
			$previous = $this->activity[$operation] ?? null;
			$window = self::advance($previous, $changes[$operation] ?? [], $now, $policy->mode, $policy->activity[$operation]);
			if ($window === null) {
				continue;
			}
			if ($window !== $previous && $window['reported']) {
				if ($blocking) {
					return new self(until: $now + $policy->holdMinutes * 60, alerts: [$operation]);
				}
				$alerts[] = $operation;
			}
			$activity[$operation] = $window;
		}

		if ($this->strikes === $recent && $this->activity === $activity) {
			return $this;
		}
		return new self($recent, $this->held($now) ? $this->until : 0, $activity, $alerts);
	}

	/** @param list<string> $changes */
	private static function advance(?array $window, array $changes, int $now, string $mode, array $limit): ?array {
		if ($limit['threshold'] === 0) {
			return null;
		}
		if ($window && ($window['expires'] <= $now || $window['mode'] !== $mode || $window['limit'] != $limit)) {
			$window = null;
		}
		// In monitor mode, suppress further reports until the alert window ends.
		if (!$changes || ($window['reported'] ?? false)) {
			return $window;
		}

		$duration = $limit['windowMinutes'] * 60;
		$files = array_filter($window['files'] ?? [], static fn (int $time): bool => $time > $now - $duration);
		foreach ($changes as $file) {
			$id = base64_encode(hash('sha256', $file, true));
			$files[$id] = max($now, $files[$id] ?? 0);
			if (count($files) >= $limit['threshold']) {
				break;
			}
		}
		$reported = count($files) >= $limit['threshold'];
		return [
			'mode' => $mode, 'limit' => $limit, 'expires' => max($files) + $duration,
			'files' => $reported ? [] : $files, 'reported' => $reported,
		];
	}
}
