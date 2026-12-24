<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use RuntimeException;

final class Rules {
	/** @var array<string, true> */
	private readonly array $allowedNames;
	/** @var array<string, true> */
	private array $commonExtensions = [];
	/** @var array<string, true> */
	private array $suffixes = [];
	/** @var array<string, true> */
	private array $notes = [];
	/** @var list<string> */
	private array $fragments = [];
	/** @var array<string, array<string, string>> */
	private array $patterns = ['extension' => [], 'note' => []];

	public function __construct(Policy $policy) {
		$this->allowedNames = array_fill_keys($policy->allowedNames, true);
		$this->load('extension', 'extensions', $policy->includeCommon, $policy->excludedExtensions);
		$this->load('note', 'notes', $policy->includeCommon, $policy->excludedNotes);
		$this->suffixes += array_fill_keys($policy->extensions, true);
		$this->notes += array_fill_keys($policy->notes, true);
	}

	private function load(string $kind, string $file, bool $common, array $exclusions): void {
		$skip = array_fill_keys(array_map('mb_strtolower', $exclusions), true);
		$sources = [$file];
		if ($common || $kind === 'extension') {
			$sources[] = 'common-' . $file;
		}
		foreach ($sources as $name) {
			$rows = file(__DIR__ . '/../resources/' . $name . '.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
			if ($rows === false || !$rows) {
				throw new RuntimeException('Unable to read bundled ransomware rules.');
			}
			if ($name === 'common-extensions') {
				// Imported and custom suffixes can include common rules even when the optional list is off.
				$this->commonExtensions = array_fill_keys($rows, true);
				if (!$common) {
					continue;
				}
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

	public function isAllowedName(string $filename): bool {
		return isset($this->allowedNames[mb_strtolower($filename, 'UTF-8')]);
	}

	/** @return array{kind: string, rule: string, ambiguous?: bool}|null */
	public function match(string $filename): ?array {
		if ($this->isAllowedName($filename)) {
			return null;
		}
		$name = mb_strtolower($filename, 'UTF-8');
		if (isset($this->notes[$name])) {
			return ['kind' => 'note', 'rule' => $name];
		}
		// A specific indicator anywhere in the name takes priority over a common suffix.
		$ambiguous = null;
		for ($i = 0, $length = strlen($name); $i < $length; ++$i) {
			if (($name[$i] === '.' || $name[$i] === '_') && isset($this->suffixes[substr($name, $i)])) {
				$suffix = substr($name, $i);
				if (!isset($this->commonExtensions[$suffix])) {
					return ['kind' => 'extension', 'rule' => $suffix];
				}
				$ambiguous = ['kind' => 'extension', 'rule' => $suffix, 'ambiguous' => true];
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
					if ($kind === 'extension' && isset($this->commonExtensions[$rule])) {
						$ambiguous = ['kind' => $kind, 'rule' => $rule, 'ambiguous' => true];
						continue;
					}
					return ['kind' => $kind, 'rule' => $rule];
				}
			}
		}
		return $ambiguous;
	}

	/** @return array{extension: int, note: int} */
	public function counts(): array {
		return [
			'extension' => count($this->suffixes) + count($this->fragments) + count($this->patterns['extension']),
			'note' => count($this->notes) + count($this->patterns['note']),
		];
	}
}
