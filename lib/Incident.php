<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

final readonly class Incident {
	/** @param array<string, int> $strikes Path fingerprints and their first observation times. */
	public function __construct(
		public array $strikes = [],
		public int $until = 0,
	) {
	}

	public function held(int $now): bool {
		return $this->until > $now;
	}

	public function observe(string $path, int $now, Policy $policy): self {
		if ($policy->mode === 'monitor' || $this->held($now)) {
			return $this;
		}
		$start = $now - $policy->windowMinutes * 60;
		$recent = array_filter($this->strikes, static fn (int $time): bool => $time > $start);
		$digest = hash('sha256', $path);
		if (isset($recent[$digest]) || ($policy->threshold === 0 && $recent)) {
			return $this;
		}
		$recent[$digest] = $now;
		if ($policy->threshold > 0 && count($recent) >= $policy->threshold) {
			return new self(until: $now + $policy->holdMinutes * 60);
		}
		return new self($recent);
	}
}
