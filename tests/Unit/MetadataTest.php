<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\Settings\Manual;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleXMLElement;

final class MetadataTest extends TestCase {
	public static function languages(): iterable {
		yield ['en', '/en/docs/nextcloud-ransomware-protection/'];
		yield ['it', '/it/documentazione/protezione-ransomware-nextcloud/'];
		yield ['fr_CA', '/fr/documentation/protection-rancongiciels-nextcloud/'];
		yield ['es-419', '/es/documentacion/proteccion-ransomware-nextcloud/'];
		yield ['DE_de', '/de/dokumentation/nextcloud-ransomware-schutz/'];
		yield ['pl', '/en/docs/nextcloud-ransomware-protection/'];
		yield ['', '/en/docs/nextcloud-ransomware-protection/'];
	}

	#[DataProvider('languages')]
	public function testManualFollowsTheUserLanguageOrFallsBackToEnglish(string $language, string $path): void {
		self::assertSame('https://nebulas-software.com' . $path, Manual::url($language));
	}

	public function testStoreDocumentationOpensTheRelevantManualSection(): void {
		$info = simplexml_load_file(__DIR__ . '/../../appinfo/info.xml');
		$manual = 'https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/';
		self::assertSame($manual . '#respond', (string)$info->documentation->user);
		self::assertSame($manual . '#configure', (string)$info->documentation->admin);
	}

	public function testStoreScreenshotIsServedFromTheMainlineBranch(): void {
		$info = simplexml_load_file(__DIR__ . '/../../appinfo/info.xml');
		$branch = 'https://raw.githubusercontent.com/nebulas-software/nextcloud-ransomware-protection/mainline/';
		$screenshot = (string)$info->screenshot;
		self::assertStringStartsWith($branch, $screenshot);
		self::assertFileExists(__DIR__ . '/../../' . substr($screenshot, strlen($branch)));
	}

	public function testStoreIdentityAndEntryPoints(): void {
		$info = simplexml_load_file(__DIR__ . '/../../appinfo/info.xml');
		self::assertInstanceOf(SimpleXMLElement::class, $info);
		self::assertSame('ransomware_protection', (string)$info->id);
		self::assertSame('Ransomware protection', (string)$info->name);
		self::assertSame('Nebulas Software', (string)$info->author);
		self::assertSame('agpl', (string)$info->licence);
		self::assertGreaterThan(0, version_compare((string)$info->version, '1.14.0'));
		self::assertSame('35', (string)$info->dependencies->nextcloud['min-version']);
		self::assertSame('35', (string)$info->dependencies->nextcloud['max-version']);
		self::assertNotNull($info->types->dav);
		foreach (['sabre/plugins/plugin', 'background-jobs/job', 'commands/command',
			'settings/admin-section', 'settings/admin', 'settings/personal'] as $path) {
			$entries = $info->xpath($path);
			self::assertNotEmpty($entries);
			foreach ($entries as $class) {
				$name = str_replace('OCA\\RansomwareProtection\\', '', (string)$class);
				self::assertFileExists(__DIR__ . '/../../lib/' . str_replace('\\', '/', $name) . '.php');
			}
		}
	}
}
