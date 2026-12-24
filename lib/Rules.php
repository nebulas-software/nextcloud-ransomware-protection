<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use RuntimeException;

final class Rules {
	/** @var array<string, true> */
	private array $suffixes = [];
	/** @var array<string, true> */
	private array $notes = [];
	/** @var list<string> */
	private array $fragments = [];
	/** @var array<string, array<string, string>> */
	private array $patterns = ['extension' => [], 'note' => []];

	public function __construct(Policy $policy) {
		$this->load('extension', 'extensions', $policy->includeCommon, $policy->excludedExtensions);
		$this->load('note', 'notes', $policy->includeCommon, $policy->excludedNotes);
		$this->suffixes += array_fill_keys($policy->extensions, true);
		$this->notes += array_fill_keys($policy->notes, true);
	}

	private function load(string $kind, string $file, bool $common, array $exclusions): void {
		$skip = array_fill_keys(array_map('mb_strtolower', $exclusions), true);
		foreach ($common ? [$file, 'common-' . $file] : [$file] as $name) {
			$rows = file(__DIR__ . '/../resources/' . $name . '.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
			if ($rows === false || !$rows) {
				throw new RuntimeException('Unable to read bundled ransomware rules.');
			}
			foreach ($rows as $row) {
				$key = mb_strtolower($row, 'UTF-8');
				if (isset($skip[$key])) {
					continue;
				}
				// Only reviewed, bundled patterns ever reach the regex engine.
				if (str_starts_with($row, '^') || str_ends_with($row, '$')) {
					$this->patterns[$kind][$row] = '~' . str_replace('~', '\~', $row) . '~iuD';
				} elseif ($kind === 'note') {
					$this->notes[$key] = true;
				} elseif ($key[0] === '.' || $key[0] === '_') {
					$this->suffixes[$key] = true;
				} else {
					$this->fragments[] = $key;
				}
			}
		}
	}

	/** @return array{kind: string, rule: string}|null */
	public function match(string $filename): ?array {
		$name = mb_strtolower($filename, 'UTF-8');
		if (isset($this->notes[$name])) {
			return ['kind' => 'note', 'rule' => $name];
		}
		// Check compound suffixes first. Lookup cost depends on the name, not the list size.
		for ($i = 0, $length = strlen($name); $i < $length; ++$i) {
			if (($name[$i] === '.' || $name[$i] === '_') && isset($this->suffixes[substr($name, $i)])) {
				return ['kind' => 'extension', 'rule' => substr($name, $i)];
			}
		}
		foreach ($this->fragments as $fragment) {
			if (str_contains($name, $fragment)) {
				return ['kind' => 'extension', 'rule' => $fragment];
			}
		}
		foreach ($this->patterns as $kind => $patterns) {
			foreach ($patterns as $rule => $pattern) {
				$result = preg_match($pattern, $filename);
				if ($result === false) {
					throw new RuntimeException('Failed to evaluate a bundled ransomware rule.');
				}
				if ($result === 1) {
					return ['kind' => $kind, 'rule' => $rule];
				}
			}
		}
		return null;
	}

	/** @return array{extension: int, note: int} */
	public function counts(): array {
		return [
			'extension' => count($this->suffixes) + count($this->fragments) + count($this->patterns['extension']),
			'note' => count($this->notes) + count($this->patterns['note']),
		];
	}
}
