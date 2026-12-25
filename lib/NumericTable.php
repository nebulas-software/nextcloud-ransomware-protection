<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

/** A named header and numeric records. Retain at most one incomplete row between reads. */
final class NumericTable {
	private const NUMBER = '-?(?:0|[1-9][0-9]{0,9}+)(?:\.[0-9]{1,8}+)?';
	private const MAX_LINE = 512;
	private string $pattern;
	private string $tail = '';
	private int $lines = 0;
	private int $received = 0;
	private bool $failed = false;
	private bool $finished = false;

	private function __construct(private readonly string $header, string $separator, int $columns, private readonly int $size) {
		$more = $columns - 1;
		$this->pattern = '~\A(?:' . self::NUMBER . '(?:' . $separator . self::NUMBER . '){' . $more . '}\r?\n)++\z~D';
	}

	public static function create(string $header, int $size): ?self {
		if (strlen($header) > self::MAX_LINE || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,30}([,;\t])/', $header, $match)) {
			return null;
		}
		$names = explode($match[1], $header);
		if (count($names) < 3 || count($names) > 16 || count(array_unique($names)) !== count($names)) {
			return null;
		}
		foreach ($names as $name) {
			if (!preg_match('/^[A-Za-z][A-Za-z0-9_]{0,30}$/D', $name)) {
				return null;
			}
		}
		return new self($header, $match[1], count($names), $size);
	}

	/** @param list<string> $parts Beginning, middle and end of an earlier local file. */
	public static function sampledHeader(array $parts): ?string {
		$header = self::header($parts[0]);
		$table = self::create($header, 0);
		if ($table === null) {
			return null;
		}
		foreach ($parts as $index => $part) {
			// A slice can cut through a record. Require complete records in each region.
			$start = strpos($part, "\n");
			$end = strrpos($part, "\n");
			if ($start === false || $start > self::MAX_LINE || $end <= $start
				|| strlen($part) - $end > self::MAX_LINE || ($index === 2 && !str_ends_with($part, "\n"))
				|| preg_match('/[^0-9,;\t.\r\n-]/', $index === 0 ? substr($part, $start + 1) : $part)
				|| !preg_match($table->pattern, substr($part, $start + 1, $end - $start))) {
				return null;
			}
		}
		return $header;
	}

	public static function header(string $bytes): string {
		$end = strpos($bytes, "\n");
		return $end === false ? '' : rtrim(substr($bytes, 0, $end), "\r");
	}

	public function accept(string $chunk): bool {
		if ($this->finished || $this->failed || strlen($chunk) > $this->size - $this->received) {
			$this->failed = true;
			return false;
		}
		$this->received += strlen($chunk);
		$block = $this->tail . $chunk;
		$end = strrpos($block, "\n");
		$this->tail = $end === false ? $block : substr($block, $end + 1);
		if (strlen($this->tail) > self::MAX_LINE || ($this->received === $this->size && $this->tail !== '')) {
			$this->failed = true;
			return false;
		}
		if ($end !== false) {
			$complete = substr($block, 0, $end + 1);
			if ($this->lines === 0) {
				$first = strpos($complete, "\n");
				$line = substr($complete, 0, $first);
				if ($line !== $this->header && $line !== $this->header . "\r") {
					$this->failed = true;
					return false;
				}
				$complete = substr($complete, $first + 1);
				++$this->lines;
			}
			if ($complete !== '' && !preg_match($this->pattern, $complete)) {
				$this->failed = true;
				return false;
			}
			$this->lines += substr_count($complete, "\n");
		}
		return $this->received < $this->size || $this->complete();
	}

	public function finish(): bool {
		$this->finished = true;
		return $this->complete();
	}

	public function finished(): bool {
		return $this->finished && $this->complete();
	}

	public function complete(): bool {
		return !$this->failed && $this->received === $this->size && $this->lines >= 4 && $this->tail === '';
	}
}
