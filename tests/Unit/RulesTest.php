<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use InvalidArgumentException;
use OCA\RansomwareProtection\Policy;
use OCA\RansomwareProtection\Rules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RulesTest extends TestCase {
	public static function filenames(): iterable {
		yield 'compound extension' => ['budget.xlsx.LOCKED', 'extension'];
		yield 'unicode' => ['report.pdf.已加密', 'extension'];
		yield 'reviewed addition' => ['report.docx.akira', 'extension'];
		yield 'Black Basta' => ['report.docx.basta', 'extension'];
		yield 'GandCrab suffix' => ['budget.xlsx.CrAb', 'extension'];
		yield 'GandCrab note' => ['CRAB-DECRYPT.txt', 'note'];
		yield 'GandCrab suffix inside a name' => ['survey.crab.csv', null];
		yield 'GandCrab note with a prefix' => ['about-CRAB-DECRYPT.txt', null];
		yield 'Medusa' => ['!!!READ_ME_MEDUSA!!!.txt', 'note'];
		yield 'Rhysida' => ['draft.odt.rhysida', 'extension'];
		yield 'unrelated advisory' => ['akira_readme.txt.pdf', null];
		yield 'ambiguous short note' => ['fn.txt', null];
		yield 'Akira note' => ['AKIRA_README.TXT', 'note'];
		yield 'note' => ['your_files_are_locked.txt', 'note'];
		yield 'dynamic note' => ['Unlock_files_12jkl.html', 'note'];
		yield 'short id is not a note' => ['Unlock_files_12j.html', null];
		yield 'reviewed pattern' => ['report.encrypted.42', 'extension'];
		yield 'no substring in normal words' => ['unencrypted.txt', null];
		yield 'ordinary name' => ['Budget 2026.xlsx', null];
		yield 'suffix must be final' => ['Budget.locked.pdf', null];
		yield 'exact note name' => ['copy of YOUR_FILES_ARE_LOCKED.txt', null];
		yield 'readme' => ['README.txt', null];
		yield 'package lock' => ['composer.lock', null];
		yield 'installer' => ['update.bin', null];
		yield 'audio' => ['song.aac', null];
		yield 'library' => ['graphics.dll', null];
		yield 'large input' => [str_repeat('a', 250) . '.jpg', null];
	}

	#[DataProvider('filenames')]
	public function testBuiltInRules(string $name, ?string $kind): void {
		$match = (new Rules(new Policy()))->match($name);
		self::assertSame($kind, $match['kind'] ?? null);
	}

	public function testAmbiguousRulesAreOptionalAndExclusionsTakePriority(): void {
		$rules = new Rules(new Policy(includeCommon: true, excludedExtensions: ['.LOCKED'], excludedNotes: ['info.txt']));
		self::assertSame('note', $rules->match('readME.txt')['kind']);
		self::assertSame('.lock', $rules->match('backup.lock')['rule']);
		self::assertNull($rules->match('picture.locked'));
		self::assertNull($rules->match('INFO.txt'));
		self::assertNotNull($rules->match('picture.locky'));
	}

	public function testKnownLockfilesAreAllowedEvenWithOptionalOrImportedSuffixes(): void {
		foreach ([new Policy(includeCommon: true), Policy::fromArray(['extensions' => ['.LOCK']])] as $policy) {
			$rules = new Rules($policy);
			foreach (['Composer.LOCK', 'yarn.lock', 'Cargo.lock', 'Gemfile.lock', 'poetry.lock', 'uv.lock', 'Podfile.lock', 'Pipfile.lock', 'bun.lock'] as $name) {
				self::assertNull($rules->match($name), $name);
			}
			self::assertSame('.lock', $rules->match('invoice-composer.lock')['rule']);
			self::assertSame('.crab', $rules->match('composer.lock.CRAB')['rule']);
		}
	}

	public function testAllowedNamesAreEditableExactNames(): void {
		$policy = Policy::fromArray(['allowedNames' => [' Build.lock ', 'BUILD.LOCK'], 'extensions' => ['.lock']]);
		self::assertSame(['build.lock'], $policy->allowedNames);
		$rules = new Rules($policy);
		self::assertNull($rules->match('Build.LOCK'));
		self::assertSame('.lock', $rules->match('composer.lock')['rule']);
		self::assertSame('.lock', $rules->match('copy-build.lock')['rule']);
	}

	public function testUpgradingAFullOlderPolicyPreservesTheCustomRules(): void {
		$old = get_object_vars(new Policy());
		unset($old['allowedNames'], $old['nameAllowance']);
		for ($i = 1; strlen(json_encode($old, JSON_THROW_ON_ERROR)) + 258 <= 48000; ++$i) {
			$old['notes'][] = str_pad((string)$i, 255, 'x');
		}
		$upgraded = Policy::fromArray($old);
		self::assertSame($old['notes'], $upgraded->notes);
		self::assertContains('composer.lock', $upgraded->allowedNames);
		self::assertSame(2, $upgraded->nameAllowance);
		self::assertEquals($upgraded, Policy::fromArray(get_object_vars($upgraded)));
		$this->expectException(InvalidArgumentException::class);
		Policy::fromArray($old + ['allowedNames' => [str_repeat('a', 255), str_repeat('b', 255)]]);
	}

	public function testOnlyEnabledAmbiguousSuffixesGetAnAllowance(): void {
		self::assertNull((new Rules(new Policy()))->match('project.lock'));
		foreach ([new Policy(includeCommon: true), Policy::fromArray(['extensions' => ['.lock']])] as $policy) {
			$rules = new Rules($policy);
			self::assertTrue($rules->match('project.LOCK')['ambiguous']);
			foreach (['report.locky', 'report.CRAB', 'CRAB-DECRYPT.txt', 'install_flash_player.exe.lock'] as $name) {
				$match = $rules->match($name);
				self::assertNotNull($match);
				self::assertFalse($match['ambiguous'] ?? false, $name);
			}
		}
		$rules = new Rules(new Policy(includeCommon: true, extensions: ['.studio'], notes: ['notice.lock']));
		self::assertSame('note', $rules->match('notice.lock')['kind']);
		self::assertFalse($rules->match('README.txt')['ambiguous'] ?? false);
		self::assertFalse($rules->match('custom.studio')['ambiguous'] ?? false);
	}

	public function testLocalRulesAreLiteralAndNormalized(): void {
		$policy = Policy::fromArray(['extensions' => [' .Team.Seal ', '.team.seal'], 'notes' => ['New [notice].md']]);
		self::assertSame(['.team.seal'], $policy->extensions);
		$rules = new Rules($policy);
		self::assertSame('.team.seal', $rules->match('archive.TEAM.seal')['rule']);
		self::assertNull($rules->match('archive.seal'));
		self::assertSame('note', $rules->match('new [NOTICE].md')['kind']);
		self::assertNull($rules->match('new n.md'));
		self::assertNull($rules->match('note.txt'));
	}

	public function testBundledDataCanBeLoadedAndHasMeaningfulCoverage(): void {
		$counts = (new Rules(new Policy()))->counts();
		self::assertGreaterThan(300, $counts['extension']);
		self::assertGreaterThan(200, $counts['note']);
	}

	public function testAllLiteralIndicatorsAreReachableAndListsAreUnique(): void {
		$rules = new Rules(new Policy(includeCommon: true));
		foreach (['extensions', 'notes'] as $kind) {
			$values = [];
			foreach (['', 'common-'] as $prefix) {
				$file = __DIR__ . "/../../resources/$prefix$kind.txt";
				foreach (file($file, FILE_IGNORE_NEW_LINES) as $line) {
					self::assertNotSame('', trim($line), $file);
					$values[] = mb_strtolower($line);
					if (!str_starts_with($line, '^') && !str_ends_with($line, '$')) {
						self::assertNotNull($rules->match($line), $line);
					}
				}
			}
			self::assertSame(array_unique($values), $values);
		}
	}

	public static function invalidSettings(): iterable {
		yield 'mode' => [['mode' => 'disabled']];
		yield 'bad boolean' => [['notify' => 'no']];
		yield 'invalid threshold' => [['threshold' => -1]];
		yield 'max threshold' => [['threshold' => 101]];
		yield 'negative allowance' => [['nameAllowance' => -1]];
		yield 'excessive allowance' => [['nameAllowance' => 101]];
		yield 'allowance as text' => [['nameAllowance' => '2']];
		yield 'zero window' => [['windowMinutes' => 0]];
		yield 'excessive hold' => [['holdMinutes' => 1441]];
		yield 'number as text' => [['holdMinutes' => '1']];
		yield 'nested object' => [['extensions' => ['one' => '.ok']]];
		yield 'missing dot' => [['extensions' => ['locked']]];
		yield 'empty suffix' => [['extensions' => ['.']]];
		yield 'wildcard' => [['extensions' => ['.*']]];
		yield 'regex' => [['extensions' => ['^.*$']]];
		yield 'path' => [['notes' => ['files/notice.txt']]];
		yield 'allowed path' => [['allowedNames' => ['src/composer.lock']]];
		yield 'allowed wildcard' => [['allowedNames' => ['*.lock']]];
		yield 'backslash' => [['notes' => ['C:\\notice.txt']]];
		yield 'control character' => [['notes' => ["report\n.txt"]]];
		yield 'overlong name' => [['notes' => [str_repeat('x', 256)]]];
		yield 'too many entries' => [['extensions' => array_fill(0, 1001, '.a')]];
		yield 'conflict' => [['extensions' => ['.Seal'], 'excludedExtensions' => ['.seal']]];
		yield 'unknown option' => [['options' => true]];
	}

	#[DataProvider('invalidSettings')]
	public function testRejectInvalidInput(array $input): void {
		$this->expectException(InvalidArgumentException::class);
		Policy::fromArray($input);
	}
}
