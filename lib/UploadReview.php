<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

/** Administrator evidence from earlier files only. Never used to authorize a write. */
final class UploadReview {
	/** @var list<array{kind: string, fingerprint: string, size: int}|null> */
	private array $observations = [];
	private ?array $reference = null;

	/** @param resource|list<string> $stream */
	public function observe($stream, int $size, string $extension): string {
		$parts = [];
		$assessment = 'unknown';
		if ($size < 1 || (!is_array($stream) && !stream_get_meta_data($stream)['seekable'])) {
			$this->observations[] = null;
			return $assessment;
		}
		if ($size <= ContentSample::MAX_BYTES) {
			if (!rewind($stream)) {
				$this->observations[] = null;
				return $assessment;
			}
			$bytes = stream_get_contents($stream, $size + 1);
			if ($bytes === false || strlen($bytes) !== $size || !feof($stream)) {
				$this->observations[] = null;
				return $assessment;
			}
			$parts = [$bytes];
			if ($size >= ContentSample::MIN_SIZE) {
				$copy = ContentSample::buffer($bytes);
				if ($copy !== null) {
					try {
						$assessment = ContentSample::inspectFile($copy, $size, $extension);
					} finally {
						fclose($copy);
					}
				}
			}
		} else {
			$assessment = ContentSample::inspect($stream, $size, $extension, $parts);
			if (count($parts) !== 3) {
				$this->observations[] = null;
				return 'unknown';
			}
		}
		$this->observations[] = self::describe($parts, $size);
		return $assessment;
	}

	/** @param list<string> $parts */
	private static function describe(array $parts, int $size): ?array {
		$first = $parts[0];
		$header = ContentSample::signature($first);
		if ($header === null && strlen($first) >= 64 && str_starts_with($first, 'MZ')) {
			$offset = unpack('V', substr($first, 60, 4))[1];
			if ($offset >= 64 && $offset <= strlen($first) - 4 && substr($first, $offset, 4) === "PE\0\0") {
				$header = 'pe';
			}
		}
		if ($header === null && strlen($first) >= 7 && ord($first[0]) === 0xff && (ord($first[1]) & 0xf6) === 0xf0) {
			$length = ((ord($first[3]) & 3) << 11) | (ord($first[4]) << 3) | (ord($first[5]) >> 5);
			if ($length >= 7 && $length + 2 <= strlen($first)
				&& substr($first, $length, 2) === substr($first, 0, 2)) {
				$header = 'adts';
			}
		}
		if ($header !== null) {
			return ['kind' => 'header', 'fingerprint' => $header, 'size' => $size];
		}

		// Compare actual field names, never arbitrary common prefixes or entropy alone.
		foreach ($parts as $part) {
			if (preg_match('/[^\x20-\x7e\t\r\n]/', $part)) {
				return null;
			}
		}
		$lines = explode("\n", $first, 5);
		$columns = [];
		if (count($lines) >= 4 && preg_match('/^[A-Za-z][A-Za-z0-9_]{0,30}([,;\t])/', $first, $match)) {
			$format = $match[1];
			$columns = explode($format, rtrim($lines[0], "\r"));
			if (count($columns) > 32 || count(preg_grep('/^[A-Za-z][A-Za-z0-9_]{0,30}$/D', $columns)) !== count($columns)) {
				return null;
			}
			foreach (array_slice($lines, 1, 3) as $line) {
				if (substr_count($line, $format) !== count($columns) - 1) {
					return null;
				}
			}
		} else {
			$format = 'fields';
			foreach (array_slice($lines, 0, 3) as $line) {
				if (!preg_match('/^([A-Za-z][A-Za-z0-9_.-]{0,63})[ \t]*(?:=|:)[ \t]*\S/', $line, $field)) {
					return null;
				}
				$columns[] = $field[1];
			}
		}
		if (count($columns) < 3 || count($columns) !== count(array_unique($columns))) {
			return null;
		}
		return ['kind' => 'fields', 'fingerprint' => hash('sha256', $format . implode("\0", $columns)), 'size' => $size];
	}

	/** Only called for rows from the owner's history, after extension and age checks. */
	public function consider(array $row): void {
		if ($this->reference !== null || !isset($row['fileid'], $row['size'])
			|| count($this->observations) !== 2 || !$this->matches()) {
			return;
		}
		$sizes = array_column($this->observations, 'size');
		$sizes[] = (int)$row['size'];
		if (min($sizes) > 0 && max($sizes) <= 4 * min($sizes)) {
			$this->reference = $row;
		}
	}

	public function reference(): ?array {
		return $this->reference;
	}

	/** Only a generic observation can leave this request. */
	public function result(): ?string {
		return count($this->observations) === 3 && $this->matches() ? $this->observations[0]['kind'] : null;
	}

	private function matches(): bool {
		$first = $this->observations[0];
		foreach ($this->observations as $item) {
			if ($item === null || $first['kind'] !== $item['kind'] || $first['fingerprint'] !== $item['fingerprint']) {
				return false;
			}
		}
		$sizes = array_column($this->observations, 'size');
		return max($sizes) <= 4 * min($sizes);
	}
}
