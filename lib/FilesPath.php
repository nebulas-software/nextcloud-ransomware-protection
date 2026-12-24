<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

final class FilesPath {
	// Sabre supplies decoded paths. Decoding again would change literal percent escapes.
	public static function relative(string $uri, bool $legacy): ?string {
		$path = trim($uri, '/');
		if ($legacy) {
			return $path !== '' ? $path : null;
		}
		$parts = explode('/', $path, 3);
		return $parts[0] === 'files' ? ($parts[2] ?? null) : null;
	}
}
