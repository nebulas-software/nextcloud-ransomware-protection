<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use InvalidArgumentException;
use OCA\RansomwareProtection\AppInfo\Application;
use OCP\IAppConfig;

final class Configuration {
	private ?Policy $policy = null;
	private int $skipped = 0;

	public function __construct(private readonly IAppConfig $config) {
	}

	public function get(): Policy {
		if ($this->policy === null) {
			$stored = $this->config->getValueArray(Application::ID, 'policy', [], true);
			$this->policy = $stored ? Policy::fromArray($stored) : $this->legacyPolicy();
		}
		return $this->policy;
	}

	public function save(Policy $policy): void {
		$this->config->setValueArray(Application::ID, 'policy', get_object_vars($policy), true);
		$this->policy = $policy;
		$this->skipped = 0;
	}

	public function revision(): string {
		return hash('sha256', json_encode($this->get(), JSON_THROW_ON_ERROR));
	}

	public function skippedLegacyRules(): int {
		$this->get();
		return $this->skipped;
	}

	// Leave 1.x keys intact. Only import compatible literals, never administrator-provided regex.
	private function legacyPolicy(): Policy {
		$values = [
			'includeCommon' => $this->config->getValueString(Application::ID, 'notes_include_biased', 'no') === 'yes',
		];
		foreach ([
			'extension_additions' => 'extensions', 'notefile_additions' => 'notes',
			'extension_exclusions' => 'excludedExtensions', 'notefile_exclusions' => 'excludedNotes',
		] as $old => $key) {
			$list = json_decode($this->config->getValueString(Application::ID, $old, '[]'), true);
			if (!is_array($list) || !array_is_list($list)) {
				++$this->skipped;
				continue;
			}
			foreach ($list as $rule) {
				if (!is_string($rule) || str_starts_with($rule, '^') || str_ends_with($rule, '$')) {
					++$this->skipped;
					continue;
				}
				try {
					$values[$key][] = Policy::fromArray([$key => [$rule]])->{$key}[0];
				} catch (InvalidArgumentException) {
					++$this->skipped;
				}
			}
		}
		// 1.x applied additions after exclusions.
		foreach (['extensions' => 'excludedExtensions', 'notes' => 'excludedNotes'] as $key => $excluded) {
			$values[$excluded] = array_values(array_diff($values[$excluded] ?? [], $values[$key] ?? []));
		}
		try {
			return Policy::fromArray($values);
		} catch (InvalidArgumentException) {
			$this->skipped += array_sum(array_map('count', array_filter($values, 'is_array')));
			return new Policy(includeCommon: $values['includeCommon']);
		}
	}
}
