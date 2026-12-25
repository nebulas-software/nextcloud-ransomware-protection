<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

/** One length-delimited upload. Content is inspected only when a new file would be refused. */
final class PendingUpload {
	/** @var list<?string> Ephemeral profiles from the two earlier account files. */
	private array $profiles = [];
	private ?NumericTable $table = null;
	private ?\Closure $commit = null;

	/** Avoid group and reference lookups when even a perfect history match could not qualify. */
	public function canMatch(string $extension): bool {
		if (count($this->profiles) !== 2) {
			return false;
		}
		if ($this->size <= ContentSample::MAX_BYTES && ContentSample::expectsText($extension)) {
			return true;
		}
		[$first, $second] = $this->profiles;
		return $first !== null && $first === $second
			&& ($this->size <= ContentSample::MAX_BYTES || str_starts_with($first, 'table:'));
	}

	public function streaming(): bool {
		return $this->table !== null;
	}

	/** Complete the reservation once, under Nextcloud's final write hook. */
	public function confirm(): bool {
		$commit = $this->commit;
		$this->commit = null;
		return $commit !== null && $this->table?->finished() && $commit();
	}

	/** Install only after a successful reservation. */
	public function attach(\Closure $commit, \Closure $reject): bool {
		if ($this->table === null || $this->commit !== null) {
			return false;
		}
		$notified = false;
		$once = static function () use (&$notified, $reject): void {
			if (!$notified) {
				$notified = true;
				$reject();
			}
		};
		if (!TableFilter::attach($this->body, $this->table, $once)) {
			return false;
		}
		$this->commit = $commit;
		return true;
	}

	/** @param resource $stream A historical account file. */
	public function matchReference($stream, int $size, string $extension): bool {
		if ($size < 1 || !stream_get_meta_data($stream)['seekable'] || !rewind($stream)) {
			return false;
		}
		if ($size <= ContentSample::MAX_BYTES) {
			$bytes = stream_get_contents($stream, $size + 1);
			if ($bytes === false || strlen($bytes) !== $size || !feof($stream)) {
				return false;
			}
			if ($this->size <= ContentSample::MAX_BYTES) {
				return $this->matches($bytes, $extension);
			}
			$profile = StructuredText::profile($bytes, $extension);
		} elseif (ContentSample::inspectFile($stream, $size, $extension, $profile) !== 'text') {
			return false;
		}
		if ($profile === null || !str_starts_with($profile, 'table:') || $this->profiles !== [$profile, $profile]) {
			return false;
		}
		if ($this->size <= ContentSample::MAX_BYTES) {
			return $this->compareBody(null, $profile, $extension);
		}
		$table = NumericTable::create(substr($profile, 6), $this->size);
		if ($table === null) {
			return false;
		}
		if (is_string($this->body)) {
			// The native bulk parser has already materialized and checksum-checked this part.
			// Inspect it in place with bounded slices, before the Files API writes a byte.
			for ($offset = 0; $offset < $this->size; $offset += 8192) {
				if (!$table->accept(substr($this->body, $offset, 8192))) {
					return false;
				}
			}
			return $table->finish();
		}
		$this->table = $table;
		return true;
	}

	private function __construct(
		private mixed $body,
		public readonly int $size,
		public readonly ?string $owner,
	) {
	}

	public static function from(mixed $body, ?string $length, ?string $owner): ?self {
		$size = (int)$length;
		if (!is_resource($body) || (string)$size !== $length || $size < 1) {
			return null;
		}
		return new self($body, $size, $owner);
	}

	public static function part(string $content, ?string $length, string $owner): ?self {
		$size = strlen($content);
		if ($size === 0 || (string)$size !== $length) {
			return null;
		}
		// PHP strings are copy-on-write. Do not copy the full part into another stream.
		return new self($content, $size, $owner);
	}

	/** @return resource|null Original, filtered or buffered stream. */
	public function stream(): mixed {
		return is_resource($this->body) ? $this->body : null;
	}

	/** @param resource $stream */
	public function inspectEarlier($stream, int $size, string $extension): string {
		$result = ContentSample::inspectFile($stream, $size, $extension, $profile);
		$this->profiles[] = $profile;
		return $result;
	}

	public function matches(string $reference, string $extension): bool {
		if ($this->size > ContentSample::MAX_BYTES || strlen($reference) > ContentSample::MAX_BYTES
			|| !mb_check_encoding($reference, 'UTF-8') || preg_match('/[\x00-\x08\x0b\x0e-\x1f\x7f]/', $reference)) {
			return false;
		}
		$profile = StructuredText::profile($reference, $extension);
		$consistent = $profile !== null && $this->profiles === [$profile, $profile];
		// Exact matching still requires the original text evidence. Unknown extensions
		// need agreement on the structured content of all four files.
		$exact = strlen($reference) === $this->size && ContentSample::expectsText($extension);
		return ($consistent || $exact) && $this->compareBody($exact ? $reference : null, $consistent ? $profile : null, $extension);
	}

	private function compareBody(?string $reference, ?string $profile, string $extension): bool {
		$source = $this->body;
		// If reading fails, never forward a partially consumed stream, even after a concurrent incident update.
		$this->body = null;
		$bytes = is_string($source) ? $source : stream_get_contents($source, $this->size + 1);
		if ($bytes === false || strlen($bytes) !== $this->size || (!is_string($source) && !feof($source))) {
			return false;
		}
		$structured = $profile !== null && StructuredText::profile($bytes, $extension) === $profile;
		if (!$structured && ($reference === null || !hash_equals($reference, $bytes))) {
			return false;
		}
		$copy = ContentSample::buffer($bytes);
		if ($copy === null || (!$structured && ContentSample::inspect($copy, $this->size, $extension) !== 'text')
			|| !rewind($copy)) {
			return false;
		}
		$this->body = $copy;
		return true;
	}
}
