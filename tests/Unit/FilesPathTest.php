<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\FilesPath;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class FilesPathTest extends TestCase {
	public static function paths(): iterable {
		yield ['files/maria/invoices/balance.xlsx', false, 'invoices/balance.xlsx'];
		yield ['/files/alex/offsite/draft.locked', false, 'offsite/draft.locked'];
		yield ['files/maria/two words/100%25.txt', false, 'two words/100%25.txt'];
		yield ['files/maria', false, null];
		yield ['uploads/maria/chunk-1/00001', false, null];
		yield ['calendars/maria/notes/meeting.ics', false, null];
		yield ['addressbooks/users/maria/card.vcf', false, null];
		yield ['trashbin/maria/trash/photo.jpg', false, null];
		yield ['versions/maria/versions/101/5', false, null];
		yield ['files/one.locked', true, 'files/one.locked'];
		yield ['/sub/one.locked', true, 'sub/one.locked'];
		yield ['one.locked', true, 'one.locked'];
	}

	#[DataProvider('paths')]
	public function testOnlyFinalFilesDestinations(string $path, bool $legacy, ?string $expected): void {
		self::assertSame($expected, FilesPath::relative($path, $legacy));
	}
}
