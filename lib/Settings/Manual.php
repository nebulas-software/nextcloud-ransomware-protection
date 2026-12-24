<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Settings;

final class Manual {
	private const PATHS = [
		'en' => '/en/docs/nextcloud-ransomware-protection/',
		'it' => '/it/documentazione/protezione-ransomware-nextcloud/',
		'fr' => '/fr/documentation/protection-rancongiciels-nextcloud/',
		'es' => '/es/documentacion/proteccion-ransomware-nextcloud/',
		'de' => '/de/dokumentation/nextcloud-ransomware-schutz/',
	];

	public static function url(string $language): string {
		$base = explode('_', str_replace('-', '_', strtolower($language)), 2)[0];
		return 'https://nebulas-software.com' . (self::PATHS[$base] ?? self::PATHS['en']);
	}
}
