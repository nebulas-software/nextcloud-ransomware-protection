<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

final readonly class Incident {
	// Returned only after the two samples, account, group, reference and staging checks pass.
	public const STREAMING = 'streaming';

	/**
	 * @param array<string, int> $strikes Suspicious paths and their first observation times.
	 * @param array<string, array> $activity Rolling windows of file fingerprints by operation.
	 * @param list<string> $alerts New signals for this request only. Never replayed from storage.
	 * @param array<string, int> $permitted Hashes of ambiguous paths allowed within the name window.
	 */
	public function __construct(
		public array $strikes = [],
		public int $until = 0,
		public array $activity = [],
		public array $alerts = [],
		private array $permitted = [],
		public bool $uploadsRestricted = false,
		// Only exposed to the request that won the update. Never replay a report.
		public array $reports = [],
		// Profile exception timestamps count toward limits. Only this request can use the verified digest.
		// The stored 'copies' key also covers structured uploads so existing budgets carry over.
		private array $copies = [],
		public ?string $verifiedUpload = null,
		// In memory only. Neither this object nor its serialized form permits a pending stream.
		public ?self $afterValidation = null,
	) {
	}

	public static function restore(string $payload, int $until, bool $uploadsRestricted = false): self {
		$data = json_decode($payload, true, flags: JSON_THROW_ON_ERROR);
		// Older rows may contain only a flat map of filename strikes.
		return new self($data['strikes'] ?? $data, $until, $data['activity'] ?? [],
			permitted: $data['permitted'] ?? [], uploadsRestricted: $uploadsRestricted, copies: $data['copies'] ?? []);
	}

	public function encode(): string {
		return json_encode(['strikes' => $this->strikes, 'activity' => $this->activity, 'permitted' => $this->permitted, 'copies' => $this->copies],
			JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
	}

	public function expiresAt(Policy $policy): int {
		$matches = $this->strikes + $this->permitted + $this->copies;
		$expires = $matches ? max($matches) + 60 * $policy->windowMinutes : 0;
		foreach ($this->activity as $window) {
			$expires = max($expires, $window['expires']);
		}
		return max($this->until, $expires);
	}

	public function held(int $now): bool {
		return $this->until > $now;
	}

	public function permits(string $path): bool {
		$digest = hash('sha256', $path);
		return isset($this->permitted[$digest]) || $this->verifiedUpload === $digest;
	}

	/**
	 * @param (callable(): ?array)|null $candidate Lazy lookup fingerprints, never raw file data.
	 * @param (callable(array): (bool|string))|null $verifyUpload A complete check or a reservation for inline validation.
	 * @param ?string $path Account-scoped path of a filename rule match.
	 * @param array<string, list<string>> $changes Account-scoped file identities per operation.
	 */
	public function observe(
		?string $path,
		int $now,
		Policy $policy,
		array $changes = [],
		bool $ambiguous = false,
		bool $newUpload = false,
		?callable $candidate = null,
		?callable $verifyUpload = null,
	): self {
		$blocking = $policy->mode === 'block';
		$upload = $newUpload && $ambiguous && $path !== null;
		if ($blocking && ($this->held($now) || ($upload && $this->uploadsRestricted))) {
			return $this;
		}
		// Count permitted and refused uploads before applying the general name limit.
		if ($upload) {
			$changes['uploads'] = [$path];
		}
		$alerts = [];
		$reports = [];
		$activity = [];
		foreach ($policy->activityLimits() as $operation => $limit) {
			$previous = $this->activity[$operation] ?? null;
			// Discard counters and their evidence together when the window changes.
			if ($previous && ($previous['expires'] <= $now || $previous['mode'] !== $policy->mode || $previous['limit'] != $limit)) {
				$previous = null;
			}
			$window = self::advance($previous, $changes[$operation] ?? [], $now, $policy->mode, $limit);
			if ($window === null) {
				continue;
			}
			$consistent = false;
			if (!$policy->assessIncidents) {
				unset($window['samples'], $window['uploadType']);
			} elseif ($operation === 'uploads' && $upload && !($previous['reported'] ?? false)) {
				// Include refused and unsampled paths. A mixed burst stays ineligible until it ends.
				$type = self::uploadType($path);
				$uniform = $type !== null && (!$previous || ($previous['uploadType'] ?? null) === $type);
				if (!$window['reported']) {
					$window['uploadType'] = $uniform ? $type : null;
				} else {
					$consistent = $uniform && ContentSample::expectsText(strtolower(pathinfo($path, PATHINFO_EXTENSION)))
						&& $previous !== null && !$activity && !$this->held($now) && !$this->uploadsRestricted;
				}
			}
			if ($window !== $previous && $window['reported']) {
				if ($policy->assessIncidents && $operation !== 'delete') {
					$reports[$operation] = [
						'samples' => self::priorSamples($previous, $now, $limit),
						'consistent' => $consistent,
					];
				}
				if ($blocking) {
					if ($operation === 'uploads') {
						return new self(activity: $activity, alerts: ['uploads'], uploadsRestricted: true, reports: $reports);
					}
					return $this->pause($now, $policy, $operation, $reports);
				}
				$alerts[] = $operation;
			}
			$activity[$operation] = $window;
		}

		$start = $now - $policy->windowMinutes * 60;
		$inWindow = static fn (int $time): bool => $time > $start;
		$recent = array_filter($this->strikes, $inWindow);
		$copies = array_filter($this->copies, $inWindow);
		$verified = null;
		$permitted = array_slice(array_filter($this->permitted, $inWindow), 0, $policy->nameAllowance, true);
		if ($blocking && $path !== null) {
			$digest = hash('sha256', $path);
			if (!$ambiguous) {
				unset($permitted[$digest]);
			}
			if (!isset($recent[$digest]) && !isset($permitted[$digest])) {
				if ($ambiguous && !isset($copies[$digest]) && count($permitted) < $policy->nameAllowance) {
					$permitted[$digest] = $now;
				} elseif ($policy->threshold > 0 || !$recent) {
					if ($upload && $verifyUpload !== null && !$recent && !isset($copies[$digest]) && count($changes) === 1
						&& self::canVerifyUpload($policy, $activity, count($permitted), count($copies))) {
						$decision = $verifyUpload(array_values($activity['uploads']['samples']));
						if ($decision === self::STREAMING) {
							// Save a refusal until the full stream and final destination have been checked.
							// Only the winning request holds the possible replacement state.
							$confirmed = new self(activity: $activity, permitted: $permitted, copies: $copies + [$digest => $now]);
							unset($activity['uploads']['uploadType']);
							return new self([$digest => $now], activity: $activity, permitted: $permitted,
								copies: $copies, afterValidation: $confirmed);
						} elseif ($decision === true) {
							// Never add a verified upload to the reusable filename allowance.
							$copies[$digest] = $now;
							$verified = $digest;
						} else {
							// A failed comparison rules out a routine verdict for this burst.
							unset($activity['uploads']['uploadType']);
						}
					}
					if ($verified === null) {
						unset($copies[$digest]);
						$recent[$digest] = $now;
						$alerts[] = 'filename';
					}
				}
				// An allowed path still counts toward the existing account pause.
				if ($policy->threshold > 0 && count($recent) + count($permitted) + count($copies) >= $policy->threshold) {
					// Specific indicators can be refused from the first request. Compare only history.
					$reports = $policy->assessIncidents ? ['filename' => ['samples' => [], 'consistent' => false]] : [];
					return $this->pause($now, $policy, 'filename', $reports);
				}
			}
		}

		// Remember only allowed destinations, within the same atomic update as the counters.
		if ($policy->assessIncidents && $candidate !== null && (!$blocking || $path === null || isset($permitted[$digest]))) {
			foreach ($changes as $operation => $ids) {
				if (count($ids) !== 1 || !isset($activity[$operation]) || $activity[$operation]['reported']
					|| count($activity[$operation]['samples'] ?? []) >= 2) {
					continue;
				}
				$id = base64_encode(hash('sha256', $ids[0], true));
				if (!isset($activity[$operation]['samples'][$id])) {
					$sample ??= $candidate();
					if ($sample !== null) {
						$activity[$operation]['samples'][$id] = $sample;
					}
				}
			}
		}

		if ($this->strikes === $recent && $this->permitted === $permitted && $this->activity === $activity
			&& $this->copies === $copies && $this->verifiedUpload === null && $this->afterValidation === null) {
			return $this;
		}
		return new self($recent, $this->held($now) ? $this->until : 0, $activity, $alerts, $permitted, $this->uploadsRestricted, $reports, $copies, $verified);
	}

	private static function canVerifyUpload(Policy $policy, array $activity, int $permitted, int $copies): bool {
		// The upload limit has already run. Reserve room below the independent mixed-name limit too.
		return $policy->assessIncidents && $permitted >= 2 && $copies < 2
			&& $permitted + $copies + 1 < $policy->threshold
			&& count($activity) === 1 && isset($activity['uploads']['uploadType'])
			&& count($activity['uploads']['samples'] ?? []) === 2;
	}

	private static function uploadType(string $path): ?string {
		$separator = strpos($path, "\0");
		$name = basename($separator === false ? $path : substr($path, $separator + 1));
		// The rule engine already required an ambiguous match. Never accept an appended suffix.
		if (substr_count($name, '.') !== 1 || str_starts_with($name, '.')) {
			return null;
		}
		$type = strtolower(pathinfo($name, PATHINFO_EXTENSION));
		return $type !== '' ? hash('sha256', $type) : null;
	}

	private static function priorSamples(?array $window, int $now, array $limit): array {
		$start = $now - $limit['windowMinutes'] * 60;
		$samples = [];
		foreach ($window['samples'] ?? [] as $id => $sample) {
			if (isset($window['files'][$id]) && $window['files'][$id] > $start) {
				$samples[] = $sample;
			}
		}
		return $samples;
	}

	private function pause(int $now, Policy $policy, string $signal, array $reports = []): self {
		return new self(until: $now + $policy->holdMinutes * 60, alerts: [$signal], uploadsRestricted: $this->uploadsRestricted, reports: $reports);
	}

	/** @param list<string> $changes */
	private static function advance(?array $window, array $changes, int $now, string $mode, array $limit): ?array {
		if ($limit['threshold'] === 0) {
			return null;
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
		$next = [
			'mode' => $mode, 'limit' => $limit, 'expires' => max($files) + $duration,
			'files' => $reported ? [] : $files, 'reported' => $reported,
		];
		if (!$reported && isset($window['samples'])) {
			$next['samples'] = array_intersect_key($window['samples'], $files);
		}
		return $next;
	}
}
