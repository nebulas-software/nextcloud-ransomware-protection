<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

final class ContentSample {
	public const MIN_SIZE = 192;
	private const BYTES = 2048;
	public const MAX_BYTES = 3 * self::BYTES;
	private const SIGNATURES = [
		"PK\x03\x04" => ['zip', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'epub', 'jar'],
		"\x1f\x8b\x08" => ['gz', 'tgz'],
		"7z\xbc\xaf\x27\x1c" => ['7z'],
		"Rar!\x1a\x07" => ['rar'],
		"\x89PNG\r\n\x1a\n" => ['png'],
		"\xff\xd8\xff" => ['jpg', 'jpeg'],
		'GIF8' => ['gif'],
		'%PDF-' => ['pdf'],
		"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" => ['doc', 'xls', 'ppt'],
		'SQLite format 3' => ['db', 'sqlite', 'sqlite3'],
		'ftyp' => ['mov', 'mp4', 'm4a', 'heic', 'avif'],
	];
	private const TEXT = ['txt', 'csv', 'json', 'xml', 'md', 'html', 'log', 'lock', 'yaml', 'yml', 'info', 'rmd'];

	/** Recognized header for the read-only administrator comparison. */
	public static function signature(string $bytes): ?string {
		foreach (self::SIGNATURES as $magic => $_) {
			if (substr($bytes, $magic === 'ftyp' ? 4 : 0, strlen($magic)) === $magic) {
				return $magic;
			}
		}
		return null;
	}

	public static function expectsText(string $extension): bool {
		return in_array($extension, self::TEXT, true);
	}

	/** @param resource|list<string> $stream */
	public static function inspectFile($stream, int $size, string $extension, ?string &$profile = null): string {
		$profile = null;
		if ($size < 1 || (!is_array($stream) && !stream_get_meta_data($stream)['seekable'])) {
			return 'unknown';
		}
		if ($size > self::MAX_BYTES) {
			$parts = [];
			$result = self::inspect($stream, $size, $extension, $parts);
			if ($result === 'text' && ($header = NumericTable::sampledHeader($parts)) !== null) {
				$profile = 'table:' . $header;
			}
			return $result;
		}
		if (!rewind($stream)) {
			return 'unknown';
		}
		$bytes = stream_get_contents($stream, $size + 1);
		if ($bytes === false || strlen($bytes) !== $size || !feof($stream)) {
			return 'unknown';
		}
		$profile = StructuredText::profile($bytes, $extension);
		if ($profile !== null) {
			return 'text';
		}
		// Preserve the original text check for exact copies without rereading storage.
		$copy = self::buffer($bytes);
		if ($copy === null) {
			return 'unknown';
		}
		try {
			return self::inspect($copy, $size, $extension);
		} finally {
			fclose($copy);
		}
	}

	/** @return resource|null */
	public static function buffer(string $bytes): mixed {
		$copy = fopen('php://memory', 'w+b');
		if ($copy === false || fwrite($copy, $bytes) !== strlen($bytes) || !rewind($copy)) {
			return null;
		}
		return $copy;
	}

	/** @param resource|list<string> $stream A readable file or three verified ranges. */
	public static function inspect($stream, int $size, string $extension, ?array &$parts = null): string {
		if ($size < self::MIN_SIZE || (!is_array($stream) && !stream_get_meta_data($stream)['seekable'])) {
			return 'unknown';
		}
		$length = min(self::BYTES, intdiv($size, 3));
		// Limit PHP stream read-ahead between disjoint samples.
		if (!is_array($stream)) {
			stream_set_chunk_size($stream, $length);
		}
		$high = 0;
		$text = 0;
		$structured = true;
		foreach ([0, intdiv($size - $length, 2), $size - $length] as $i => $offset) {
			if (is_array($stream)) {
				$part = $stream[$i] ?? false;
			} else {
				if (fseek($stream, $offset) !== 0 || ftell($stream) !== $offset) {
					return 'unknown';
				}
				$part = fread($stream, $length);
			}
			if ($part === false || strlen($part) !== $length) {
				return 'unknown';
			}
			if ($parts !== null) {
				$parts[] = $part;
			}
			$header ??= substr($part, 0, 32);
			// A slice can begin or end inside a multi-byte character.
			if (!preg_match('/[\x00-\x08\x0b\x0e-\x1f\x7f]/', $part)
				&& mb_check_encoding(preg_replace('/^[\x80-\xbf]{1,3}|[\xc2-\xf4][\x80-\xbf]{0,2}\z/', '', $part), 'UTF-8')) {
				++$text;
				// Printable encoded blobs alone are weak evidence for a routine text upload.
				$structured = $structured && preg_match('/[\t ,:;{}]/', $part) === 1;
			} elseif ($length >= 1024 && self::entropy($part) >= 7.7) {
				++$high;
			}
		}

		$expectsText = self::expectsText($extension);
		$expected = $expectsText;
		foreach (self::SIGNATURES as $magic => $extensions) {
			$matches = in_array($extension, $extensions, true);
			if (substr($header, $magic === 'ftyp' ? 4 : 0, strlen($magic)) === $magic) {
				// Compressed formats routinely have high entropy. A header alone cannot prove safety.
				return $matches ? 'format' : 'unknown';
			}
			$expected = $expected || $matches;
		}
		if ($high === 3 || ($high >= 2 && $expected)) {
			return $expected ? 'unexpected' : 'opaque';
		}
		if ($text === 3 && $structured && (!$expected || $expectsText)) {
			return 'text';
		}
		return 'unknown';
	}

	private static function entropy(string $bytes): float {
		$length = strlen($bytes);
		$bits = 0.0;
		foreach (count_chars($bytes, 1) as $count) {
			$p = $count / $length;
			$bits -= $p * log($p, 2);
		}
		return $bits;
	}
}
