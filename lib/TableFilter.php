<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use Sabre\DAV\Exception\Forbidden;

/** Validate the actual data read by Nextcloud, before its temporary upload can be published. */
final class TableFilter extends \php_user_filter {
	private const NAME = 'ransomware_protection.numeric_table';
	private static bool $registered = false;

	/** @param resource $stream */
	public static function attach($stream, NumericTable $table, \Closure $reject): bool {
		if (!self::$registered) {
			self::$registered = stream_filter_register(self::NAME, self::class);
		}
		return self::$registered && stream_filter_append($stream, self::NAME, STREAM_FILTER_READ, [$table, $reject]) !== false;
	}

	public function filter($in, $out, &$consumed, bool $closing): int {
		[$table, $reject] = $this->params;
		while ($bucket = stream_bucket_make_writeable($in)) {
			if (!$table->accept($bucket->data)) {
				$reject();
				throw new Forbidden('The uploaded data does not match the established file structure.');
			}
			$consumed += $bucket->datalen;
			stream_bucket_append($out, $bucket);
		}
		if ($closing && !$table->finish()) {
			$reject();
			return PSFS_ERR_FATAL;
		}
		return PSFS_PASS_ON;
	}
}
