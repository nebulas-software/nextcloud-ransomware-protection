<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

spl_autoload_register(static function (string $class): void {
	$prefix = 'OCA\\RansomwareProtection\\';
	if (str_starts_with($class, $prefix)) {
		$path = __DIR__ . '/../lib/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
		if (is_file($path)) {
			require $path;
		}
	}
});
