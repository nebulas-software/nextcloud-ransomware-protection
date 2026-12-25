<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

/** Compare complete, small manifests or numeric tables. No general-purpose config parsing or interpolation. */
final class StructuredText {
	private const KEY = '[a-zA-Z][a-zA-Z0-9._/-]{0,63}';
	private const VALUE = '[a-zA-Z0-9._+-]{1,48}';

	/** A table header or the digest of a restricted manifest schema. */
	public static function profile(string $bytes, string $extension): ?string {
		if ($extension === '' || $bytes === ''
			|| strlen($bytes) > ContentSample::MAX_BYTES || preg_match('/[^\x20-\x7e\t\r\n]/', $bytes)) {
			return null;
		}
		$header = NumericTable::header($bytes);
		$table = NumericTable::create($header, strlen($bytes));
		if ($table !== null && $table->accept($bytes) && $table->complete()) {
			return 'table:' . $header;
		}
		$text = trim($bytes, " \t\r\n");
		$json = str_starts_with($text, '{');
		if ($json) {
			// A flat object of scalars only. Parse the original fields too so duplicates cannot disappear.
			if (!is_object(json_decode($text, false, 2))) {
				return null;
			}
			$lines = explode(',', substr($text, 1, -1), 129);
			$pattern = '~^"(' . self::KEY . ')"\h*(:)\h*("?)(' . self::VALUE . ')\3$~D';
		} else {
			$lines = explode("\n", $text, 129);
			$pattern = '~^(' . self::KEY . ')\h*(==|=|:)\h*(["\']?)(' . self::VALUE . ')\3$~D';
		}
		if (count($lines) < 3 || count($lines) > 128) {
			return null;
		}
		$fields = [];
		$variable = false;
		foreach ($lines as $line) {
			if (!preg_match($pattern, trim($line, " \t\r\n"), $parts)) {
				return null;
			}
			[, $key, $operator, $quote, $value] = $parts;
			if (isset($fields[$key])) {
				return null;
			}
			if (preg_match('/^(v?)[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}$/D', $value, $version)) {
				$type = 'version' . $version[1] . substr_count($value, '.');
			} elseif (preg_match('/^(?:0|[1-9][0-9]{0,9})$/D', $value)) {
				$type = 'integer';
			} elseif ($value === 'true' || $value === 'false') {
				$type = 'boolean';
			} elseif ($json && $quote === '') {
				return null;
			} else {
				$type = null;
			}
			$variable = $variable || $type !== null;
			$fields[$key] = [$operator, $quote, $type ?? 'literal:' . $value];
		}
		return $variable ? hash('sha256', json_encode([$extension, $json, $fields], JSON_THROW_ON_ERROR)) : null;
	}
}
