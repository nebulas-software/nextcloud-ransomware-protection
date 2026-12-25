<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\ContentSample;
use OCA\RansomwareProtection\Incident;
use OCA\RansomwareProtection\IncidentAssessment;
use OCA\RansomwareProtection\NumericTable;
use OCA\RansomwareProtection\PendingUpload;
use OCA\RansomwareProtection\Policy;
use OCA\RansomwareProtection\StructuredText;
use OCA\RansomwareProtection\UploadReview;
use PHPUnit\Framework\TestCase;

final class AssessmentTest extends TestCase {
	private static function sample(string $data, string $type, ?int $size = null): string {
		$fp = fopen('php://memory', 'w+b');
		fwrite($fp, $data);
		try {
			return ContentSample::inspect($fp, $size ?? strlen($data), $type);
		} finally {
			fclose($fp);
		}
	}

	public function testIndependentSlicesIncludeTheMiddleAndTail(): void {
		$noise = str_repeat(implode('', array_map(chr(...), range(0, 255))), 8);
		$text = str_repeat('a', 2048);
		$gap = str_repeat('x', 50000);
		$three = $text . $gap . $noise . $gap . $noise;
		self::assertSame('unexpected', self::sample($three, 'txt'));
		self::assertSame('unknown', self::sample($three, 'bin'));
		self::assertSame('unknown', self::sample($text . $gap . $noise . $gap . $text, 'txt'));
		self::assertSame('opaque', self::sample(str_repeat($noise, 3), 'bin'));
		self::assertSame('unexpected', self::sample(str_repeat($noise, 3), 'pdf'));
		self::assertSame('text', self::sample(str_repeat("Nome;Città\n", 900), 'lock'));
		self::assertSame('unknown', self::sample(str_repeat($text, 3), 'pdf'));
	}

	public function testCompressedSignaturesAndShortOrTruncatedFiles(): void {
		$archive = "PK\x03\x04" . random_bytes(10000);
		self::assertSame('format', self::sample($archive, 'docx'));
		self::assertSame('unknown', self::sample($archive, 'lock'));
		self::assertSame('format', self::sample("\x89PNG\r\n\x1a\n" . random_bytes(8192), 'png'));
		self::assertSame('unknown', self::sample('ok', 'lock'));
		self::assertSame('unknown', self::sample($archive, 'zip', 1000000));
		self::assertSame('unknown', self::sample(random_bytes(1000), 'bin'));
		self::assertSame('unexpected', IncidentAssessment::summarize(['text', 'unexpected']));
		self::assertSame('opaque', IncidentAssessment::summarize(['format', 'opaque']));
		self::assertSame('unknown', IncidentAssessment::summarize(['unknown', 'text']));
		self::assertSame('recognizable', IncidentAssessment::summarize(['format', 'text']));
	}

	public function testVerdictsRequireIndependentSignalsAndGiveEncryptionPriority(): void {
		$text = ['text', 'text'];
		self::assertSame('likely_routine', IncidentAssessment::classify('uploads', $text, 'both', true));
		foreach (['account', 'group', 'absent', 'unknown'] as $history) {
			self::assertSame('inconclusive', IncidentAssessment::classify('uploads', $text, $history, true));
		}
		foreach (['filename', 'overwrite', 'delete', 'rename'] as $signal) {
			self::assertSame('inconclusive', IncidentAssessment::classify($signal, $text, 'both', true));
		}
		foreach ([[], ['text'], ['text', 'unknown'], ['format', 'format'], ['text', 'opaque']] as $samples) {
			self::assertSame('inconclusive', IncidentAssessment::classify('uploads', $samples, 'both', true));
		}
		self::assertSame('inconclusive', IncidentAssessment::classify('uploads', $text, 'both', false));
		self::assertSame('possible_encryption', IncidentAssessment::classify('uploads', ['text', 'unexpected'], 'both', true));
		self::assertSame('possible_encryption', IncidentAssessment::classify('uploads', ['opaque'], 'absent', false));
		self::assertSame('unknown', self::sample(str_repeat('0123456789abcdef', 500), 'lock'));
	}

	public function testUnsampledDestinationsAndOtherActivityCanVetoRoutineClassification(): void {
		foreach (['block', 'monitor'] as $mode) {
			$policy = new Policy(mode: $mode, threshold: 4);
			foreach (['third.info', 'third.pdf.lock', 'third.bin', 'third.lock'] as $third) {
				$state = new Incident();
				foreach (['one.lock', 'two.LOCK', $third, 'last.lock'] as $i => $name) {
					$state = Incident::restore($state->encode(), 0)->observe("user\0dir.with.dot/$name", $i, $policy,
						ambiguous: true, newUpload: true, candidate: static fn () => ['index' => $i]);
				}
				self::assertSame($third === 'third.lock', $state->reports['uploads']['consistent']);
				self::assertSame($mode === 'block', $state->uploadsRestricted);
			}
			foreach (['delete', 'overwrite', 'rename'] as $operation) {
				$state = (new Incident())->observe(null, 1, $policy, [$operation => ['file']]);
				for ($i = 1; $i <= 4; ++$i) {
					$state = Incident::restore($state->encode(), 0)->observe("$i.lock", $i, $policy,
						ambiguous: true, newUpload: true);
				}
				self::assertFalse($state->reports['uploads']['consistent']);
			}
		}
	}

	public function testProfilesAloneCannotChangeEnforcementOrConsumeMoreAllowance(): void {
		$baseline = $profiled = new Incident();
		foreach (['a.lock', 'b.lock', 'b.lock', 'c.lock', 'd.lock', 'e.lock', 'f.lock', 'a.lock'] as $i => $path) {
			$baseline = Incident::restore($baseline->encode(), 0, $baseline->uploadsRestricted)
				->observe($path, $i, new Policy(assessIncidents: false), ambiguous: true, newUpload: true,
					candidate: static fn () => self::fail('Disabled profiling prepared a sample'));
			$profiled = Incident::restore($profiled->encode(), 0, $profiled->uploadsRestricted)
				->observe($path, $i, new Policy(), ambiguous: true, newUpload: true, candidate: static fn () => ['index' => $i]);
			self::assertSame($baseline->alerts, $profiled->alerts);
			self::assertSame($baseline->permits($path), $profiled->permits($path));
			self::assertSame($baseline->uploadsRestricted, $profiled->uploadsRestricted);
			self::assertSame($baseline->until, $profiled->until);
		}
		self::assertTrue($profiled->uploadsRestricted);
	}

	public function testCompleteBodyIsBoundedAndReplayedExactly(): void {
		$text = str_repeat("build = 123\n", 512);
		$source = fopen('php://memory', 'w+b');
		fwrite($source, $text);
		rewind($source);
		foreach ([null, '0', '-1', '01', '6144x', '6144,6144'] as $bad) {
			self::assertNull(PendingUpload::from($source, $bad, 'user'));
		}
		$pending = PendingUpload::from($source, '6144', 'user');
		self::assertSame(0, ftell($source));
		self::assertTrue($pending->matches($text, 'lock'));
		self::assertNotSame($source, $pending->stream());
		fclose($source);
		self::assertSame($text, stream_get_contents($pending->stream()));
		fclose($pending->stream());
	}

	public function testChangedShortTrailingAndUnreadableBodiesCannotPass(): void {
		$text = str_repeat("build = 123\n", 100);
		foreach ([substr_replace($text, '9', 600, 1), substr($text, 1), $text . 'Z'] as $data) {
			$source = fopen('php://memory', 'w+b');
			fwrite($source, $data);
			rewind($source);
			$pending = PendingUpload::from($source, (string)strlen($text), null);
			self::assertFalse($pending->matches($text, 'lock'));
			self::assertNull($pending->stream());
			fclose($source);
		}
		foreach ([str_repeat("\x00", 1200), str_repeat('a', 1200), str_repeat("\xff", 1200)] as $data) {
			$source = fopen('php://memory', 'w+b');
			fwrite($source, $data);
			rewind($source);
			self::assertFalse(PendingUpload::from($source, '1200', null)->matches($data, 'lock'));
			fclose($source);
		}
	}

	private static function manifest(int $version, bool $json = false): string {
		$data = ['channel' => 'stable', 'build' => 100 + $version, 'enabled' => $version % 2 === 0];
		foreach (range(1, 16) as $index) {
			$data["package-$index"] = "$version.2.3";
		}
		if ($json) {
			return json_encode($data, JSON_THROW_ON_ERROR);
		}
		$text = '';
		foreach ($data as $key => $value) {
			$text .= $key . ' = ' . (is_bool($value) ? json_encode($value) : $value) . "\n";
		}
		return $text;
	}

	private static function pending(string $body, string $extension, array $earlier): PendingUpload {
		$source = fopen('php://memory', 'w+b');
		fwrite($source, $body);
		rewind($source);
		$upload = PendingUpload::from($source, (string)strlen($body), null);
		foreach ($earlier as $text) {
			$stream = fopen('php://memory', 'w+b');
			fwrite($stream, $text);
			rewind($stream);
			$upload->inspectEarlier($stream, strlen($text), $extension);
			fclose($stream);
		}
		return $upload;
	}

	public function testHistoryReferenceComesOnlyFromEligibleLocalMetadata(): void {
		$base = ['path' => 'files/a.lock', 'mtime' => 1, 'upload_time' => 2, 'mimetype' => 'text/plain'];
		$peers = array_fill(0, 15, $base);
		self::assertSame('common', IncidentAssessment::compare($peers, 'lock', 100, $example));
		self::assertNull($example);
		$local = $base + ['fileid' => 17, 'size' => 300];
		$invalid = [];
		foreach ([['size' => 0], ['size' => -1], ['upload_time' => 0], ['mtime' => 101],
			['path' => 'files/report.pdf.lock'], ['path' => 'files/a.info'], ['path' => 'trash/a.lock']] as $change) {
			$invalid[] = $change + $local;
		}
		self::assertSame('common', IncidentAssessment::compare([...$peers, ...$invalid], 'lock', 100, $example));
		self::assertNull($example);
		self::assertSame('common', IncidentAssessment::compare([...$peers, ...$invalid, $local], 'lock', 100, $example));
		self::assertSame($local, $example);
	}

	public function testNewManifestReplaysDifferentValuesAndSize(): void {
		foreach (['lock', 'info'] as $extension) {
			foreach ([true, false] as $json) {
				$history = self::manifest(1, $json);
				$samples = [self::manifest(2, $json), self::manifest(3, $json)];
				foreach ([5, 120] as $version) {
					$body = self::manifest($version, $json);
					self::assertNotSame($history, $body);
					self::assertSame($version === 5, strlen($history) === strlen($body));
					$upload = self::pending($body, $extension, $samples);
					self::assertTrue($upload->matches($history, $extension));
					self::assertSame($body, stream_get_contents($upload->stream()));
				}
			}
		}
	}

	public function testChangedStructureAndIncompleteEvidenceStayBlocked(): void {
		foreach ([true, false] as $json) {
			$body = self::manifest(4, $json);
			$old = self::manifest(1, $json);
			$a = self::manifest(2, $json);
			$b = self::manifest(3, $json);
			foreach ([
				str_replace('channel', 'another', $body),
				str_replace('stable', 'latest', $body),
				str_replace('4.2.3', '4.2.3.1', $body),
				str_replace('package-3', 'package-2', $body),
				str_replace('true', '1000', $body),
				str_replace('4.2.3', 'AX4b9', $body),
				substr_replace($body, random_bytes(90), 100, 90),
				$body . "\x00", $body . 'extra', substr($body, 0, -3),
			] as $bad) {
				self::assertFalse(self::pending($bad, 'lock', [$a, $b])->matches($old, 'lock'));
			}
			foreach ([[], [$a], [$a, str_replace('stable', 'latest', $b)], [$a, str_repeat("build = 1\n", 800)]] as $samples) {
				self::assertFalse(self::pending($body, 'lock', $samples)->matches($old, 'lock'));
			}
			self::assertFalse(self::pending($body, 'lock', [$a, $b])->matches(str_replace('stable', 'latest', $old), 'lock'));
			self::assertTrue(self::pending($body, 'rmd', [$a, $b])->matches($old, 'rmd'));
		}
	}

	public function testFlatProfilesRejectDuplicatesExcessFieldsAndMalformedDocuments(): void {
		$manifest = self::manifest(1, true);
		foreach ([
			str_repeat('build = 1' . "\n", 30),
			implode("\n", array_map(static fn ($n) => "p$n==1.0", range(1, 129))),
			str_repeat(' ', 6144) . $manifest,
			str_repeat(' ', 200) . '{"one":1,"two":2}',
			str_replace('stable', 'a,b', $manifest),
			str_replace('"stable"', '{"field":1}', $manifest),
			str_replace('101', '000', $manifest),
			str_replace('101', '"1\\u0030"', $manifest),
			str_replace('101', 'null', $manifest),
			str_replace('"package-3"', '"package-2"', $manifest),
			str_repeat('free form data ', 18),
		] as $bad) {
			self::assertNull(StructuredText::profile($bad, 'lock'));
		}
	}

	private static function reviewFile(UploadReview $review, string $data, string $type = 'bin'): string {
		$fp = ContentSample::buffer($data);
		try {
			return $review->observe($fp, strlen($data), $type);
		} finally {
			fclose($fp);
		}
	}

	public function testEveryAmbiguousSuffixCanBeComparedWithoutChangingTheAllowance(): void {
		$small = "id,port,status\n1,2,3\n4,5,6\n7,8,9\n";
		$rules = file(__DIR__ . '/../../resources/common-extensions.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		foreach ($rules as $rule) {
			$extension = $rule[0] === '.' ? substr($rule, 1) : '~';
			$review = new UploadReview();
			$incident = new Incident();
			foreach ([1, 2, 3] as $i) {
				$path = "$i.$extension";
				$incident = $incident->observe($path, $i, new Policy(), ambiguous: true, newUpload: true);
				self::assertSame($i < 3, $incident->permits($path));
				self::assertSame('unknown', self::reviewFile($review, str_replace('7', (string)$i, $small), $extension));
			}
			self::assertSame('fields', $review->result());
		}
	}

	public function testReviewOfLargeFilesReusesTheThreeBoundedReads(): void {
		$file = tmpfile();
		$size = 32 * 1024 * 1024;
		$review = new UploadReview();
		$record = "seq,voltage,current\n" . str_repeat("1,2,3\n", 340);
		foreach ([0, intdiv($size - 2048, 2), $size - 2048] as $offset) {
			fseek($file, $offset);
			fwrite($file, substr($record, 0, 2048));
		}
		for ($i = 0; $i < 3; ++$i) {
			self::assertSame('text', $review->observe($file, $size, 'xyz'));
			self::assertSame($size, ftell($file));
		}
		self::assertSame('fields', $review->result());
		fclose($file);
		$empty = fopen('php://memory', 'r');
		$pending = PendingUpload::from($empty, (string)$size, null);
		self::assertFalse($pending->matches('unverified', 'xyz'));
		self::assertFalse($pending->confirm());
		fclose($empty);
	}

	public function testHeaderAgreementNeverOverridesTheExistingContentAssessment(): void {
		$review = new UploadReview();
		$body = "PK\x03\x04" . str_repeat('z', 400);
		foreach ([$body, $body . 'a'] as $bytes) {
			self::assertSame('unknown', self::reviewFile($review, $bytes));
		}
		$tooLarge = ['fileid' => 1, 'size' => 5000];
		$eligible = ['fileid' => 2, 'size' => 405];
		$review->consider($tooLarge);
		self::assertNull($review->reference());
		$review->consider($eligible);
		self::assertSame($eligible, $review->reference());
		self::assertNull($review->result());
		self::reviewFile($review, $body . 'b');
		self::assertSame('header', $review->result());
		self::assertSame('inconclusive', IncidentAssessment::classify('uploads', ['unknown', 'unknown'], 'both', true));
		$other = new UploadReview();
		foreach ([$body, $body, '%PDF-' . str_repeat('z', 400)] as $bytes) {
			self::reviewFile($other, $bytes);
		}
		self::assertNull($other->result());
	}

	public function testOpaqueMissingOrInconsistentSamplesDoNotMatch(): void {
		$old = "name = project\nid = 525\nactive = true\n";
		foreach (['', "a\nb\nc\n", str_repeat("\x1f", 48), str_replace('name', 'code', $old), str_repeat($old, 5)] as $bad) {
			$review = new UploadReview();
			foreach ([$old, $bad, $old] as $bytes) {
				self::reviewFile($review, $bytes);
			}
			self::assertNull($review->result());
		}
	}

	public function testEveryAmbiguousSuffixNeedsFullContentEvidence(): void {
		$rules = file(__DIR__ . '/../../resources/common-extensions.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
		$policy = new Policy(includeCommon: true);
		$names = new \OCA\RansomwareProtection\Rules($policy);
		$fields = static fn (int $n) => "build=$n\nrelease=1.2.$n\nproduction=true\n";
		foreach ($rules as $rule) {
			$extension = $rule[0] === '.' ? substr($rule, 1) : '~';
			$state = new Incident();
			foreach ([1, 2] as $i) {
				$path = "data-$i.$extension";
				self::assertTrue($names->match($path)['ambiguous'] ?? false);
				$state = $state->observe($path, $i, $policy, ambiguous: true, newUpload: true,
					candidate: static fn () => ['index' => $i]);
			}
			$name = "data-3.$extension";
			foreach ([$fields(3), $fields(3) . "\x00", str_repeat("\xfe", 100), 'unsupported data'] as $bytes) {
				$pending = self::pending($bytes, $extension, [$fields(1), $fields(2)]);
				$result = $state->observe($name, 3, $policy, ambiguous: true, newUpload: true,
					verifyUpload: static fn () => $pending->matches($fields(0), $extension));
				self::assertSame($bytes === $fields(3), $result->permits($name));
			}
		}
	}

	public function testInconclusiveSamplesCanStopBeforeGroupLookups(): void {
		$large = str_repeat("1,2,3\n", 2000);
		$table = "a,b,c\n" . $large;
		foreach ([[$large, $large], [$table, "x,y,z\n" . $large], [$table], []] as $prior) {
			$pending = self::pending($table, 'xyz', $prior);
			self::assertFalse($pending->canMatch('xyz'));
			self::assertSame(0, ftell($pending->stream()));
		}
		self::assertTrue(self::pending($table, 'xyz', [$table, $table])->canMatch('xyz'));
	}

	public function testTableValidatorIsIndependentOfStreamBoundaries(): void {
		foreach ([',', ';', "\t"] as $separator) {
			$header = implode($separator, ['time', 'mass', 'height']);
			$row = implode($separator, ['12345', '0.5', '-5.3']) . "\r\n";
			$bytes = "$header\r\n" . str_repeat($row, 700);
			foreach ([1, 3, 73, 2048, 8192] as $length) {
				$table = NumericTable::create($header, strlen($bytes));
				foreach (str_split($bytes, $length) as $chunk) {
					if (!$table->accept($chunk)) {
						self::fail('A valid split row was rejected');
					}
				}
				self::assertFalse($table->finished());
				self::assertTrue($table->finish());
				self::assertFalse($table->accept("0"));
				self::assertFalse($table->finished());
			}
		}
	}

	public function testInvalidRecordsAndMisreportedSizesCannotFinish(): void {
		foreach (['', 'a,b', 'a,b,a', 'a,b, bad', 'a,b,c;d', 'a,b,' . str_repeat('x', 32)] as $header) {
			self::assertNull(NumericTable::create($header, 1000));
		}
		$record = "time,mass,height\n" . str_repeat("1,2,-3.04\n", 2000);
		foreach ([
			[$record, -1], [$record, 1], ["time,mass,height\n1,2,3\n", 0],
			[substr_replace($record, '!', 4911, 1), 0], [substr_replace($record, "\x00", 1021, 1), 0],
			[str_replace('mass', 'data', $record), 0], [rtrim($record), 0], [$record . "1,2,3,4\n", 0],
			[$record . "1,2,NaN\n", 0], [$record . str_repeat('1', 600), 0],
		] as [$input, $difference]) {
			$table = NumericTable::create('time,mass,height', strlen($input) + $difference);
			foreach (str_split($input, 511) as $chunk) {
				if (!$table->accept($chunk)) {
					break;
				}
			}
			self::assertFalse($table->finish());
		}
	}

	public function testCompleteFilteredBodyAndSuccessfulCommitAreBothRequired(): void {
		$rows = static fn ($value) => "a,b,c\n" . str_repeat("1,2,$value\n", 5000);
		foreach (['good', 'conflict', 'early', 'short'] as $case) {
			$body = $rows(4);
			$stream = ContentSample::buffer($case === 'short' ? substr($body, 0, -6) : $body);
			$pending = PendingUpload::from($stream, (string)strlen($body), 'alice');
			foreach ([1, 2] as $n) {
				$prior = ContentSample::buffer($rows($n));
				self::assertSame('text', $pending->inspectEarlier($prior, strlen($rows($n)), 'xyz'));
				fclose($prior);
			}
			$reference = ContentSample::buffer($rows(3));
			self::assertTrue($pending->matchReference($reference, strlen($rows(3)), 'xyz'));
			fclose($reference);
			self::assertSame(0, ftell($stream));
			$rejected = $commits = 0;
			self::assertTrue($pending->attach(static function () use (&$commits, $case) {
				++$commits;
				return $case !== 'conflict';
			}, static function () use (&$rejected) {
				++$rejected;
			}));
			if ($case === 'early') {
				self::assertFalse($pending->confirm());
			}
			$data = stream_get_contents($stream);
			fclose($stream);
			if ($case !== 'short') {
				self::assertSame($body, $data);
			}
			self::assertSame($case === 'good', $pending->confirm());
			self::assertFalse($pending->confirm());
			self::assertSame((int)($case === 'short'), $rejected);
			self::assertSame((int)in_array($case, ['good', 'conflict'], true), $commits);
		}
	}

	public function testStagingReservesALimitSlotWithoutGrantingAReplayableException(): void {
		$policy = new Policy();
		$state = self::batch($policy);
		$stage = static fn () => Incident::STREAMING;
		foreach (['third.lock', 'fourth.lock'] as $i => $name) {
			$held = $state->observe($name, 3 + $i, $policy, ambiguous: true, newUpload: true, verifyUpload: $stage);
			self::assertFalse($held->permits($name));
			self::assertCount(1, $held->strikes);
			$stored = Incident::restore($held->encode(), 0);
			self::assertNull($stored->afterValidation);
			self::assertFalse($stored->permits($name));
			$other = $stored->observe('other.lock', 4, $policy, ambiguous: true, newUpload: true,
				verifyUpload: static fn () => self::fail('A pending transfer must block further exceptions'));
			self::assertFalse($other->permits('other.lock'));
			$state = $held->afterValidation;
			self::assertFalse($state->permits($name));
			self::assertCount($i + 3, $state->activity['uploads']['files']);
		}
		self::assertTrue($state->observe('fifth.lock', 5, $policy, ambiguous: true, newUpload: true,
			verifyUpload: static fn () => self::fail('Hard limit must win'))->uploadsRestricted);
	}

	public function testBulkPartUsesCheckedBytesAndRejectsAnUncertainLength(): void {
		$old = self::manifest(1);
		$body = self::manifest(10);
		foreach ([null, '0', '01', '-1', (string)(strlen($body) + 1), (string)(strlen($body) - 1)] as $length) {
			self::assertNull(PendingUpload::part($body, $length, 'alice'));
		}
		foreach ([$body, str_replace('stable', 'latest', $body)] as $content) {
			$part = PendingUpload::part($content, (string)strlen($content), 'alice');
			self::assertSame('alice', $part->owner);
			foreach ([2, 3] as $i) {
				$sample = self::manifest($i);
				$fp = ContentSample::buffer($sample);
				$part->inspectEarlier($fp, strlen($sample), 'info');
				fclose($fp);
			}
			self::assertSame($content === $body, $part->matches($old, 'info'));
			self::assertFalse($part->streaming());
		}
	}

	public function testBulkTablesAreFullyValidatedBeforeTheFilesApiWrite(): void {
		$table = "name,quantity,cost\n" . str_repeat("1,2,3.456\n", 8000);
		$changed = str_replace('3.456', '4.321', $table);
		foreach ([$changed, substr_replace($changed, 'X', 8192, 1), substr_replace($changed, "\0", 21005, 1),
			substr($changed, 0, -1), str_replace('quantity', 'pressure', $changed)] as $content) {
			$part = PendingUpload::part($content, (string)strlen($content), 'xyz-user');
			for ($i = 0; $i < 2; ++$i) {
				$fp = ContentSample::buffer($table);
				self::assertSame('text', $part->inspectEarlier($fp, strlen($table), 'xyz'));
				fclose($fp);
			}
			$fp = ContentSample::buffer($table);
			self::assertSame($content === $changed, $part->matchReference($fp, strlen($table), 'xyz'));
			self::assertFalse($part->streaming());
			self::assertFalse($part->confirm());
			fclose($fp);
		}
	}

	private static function batch(Policy $policy): Incident {
		$state = new Incident();
		foreach (['first.lock', 'second.lock'] as $i => $path) {
			$state = $state->observe($path, $i, $policy, ambiguous: true, newUpload: true,
				candidate: static fn () => ['index' => $i]);
		}
		return Incident::restore($state->encode(), 0);
	}

	public function testVerifiedUploadChangesTheDenialOnceButStillCountsTowardBothLimits(): void {
		$policy = new Policy();
		$state = self::batch($policy);
		$unverified = $state->observe('third.lock', 3, $policy, ambiguous: true, newUpload: true);
		self::assertFalse($unverified->permits('third.lock'));
		foreach (['third.lock', 'fourth.lock'] as $i => $name) {
			$state = $state->observe($name, $i + 3, $policy, ambiguous: true, newUpload: true,
				verifyUpload: static fn (array $samples) => $samples === [['index' => 0], ['index' => 1]]);
			self::assertTrue($state->permits($name));
			self::assertSame([], $state->alerts);
			self::assertFalse($state->permits('unrelated.lock'));
			self::assertCount(3 + $i, $state->activity['uploads']['files']);
			self::assertStringNotContainsString($name, $state->encode());
			$state = Incident::restore($state->encode(), 0);
			self::assertFalse($state->permits($name));
			self::assertFalse($state->observe($name, 4, $policy, ambiguous: true, newUpload: true,
				verifyUpload: static fn () => self::fail('Reused a previous exception'))->permits($name));
		}
		$hard = $state->observe('fifth.lock', 5, $policy, ambiguous: true, newUpload: true,
			verifyUpload: static fn () => self::fail('Tried to override the hard limit'));
		self::assertTrue($hard->uploadsRestricted);
		self::assertSame(['uploads'], $hard->alerts);
		self::assertTrue($state->observe('specific.akira', 5, $policy)->held(5));
	}

	public function testProfileBudgetAndSubsequentOverwriteDoNotReuseVerification(): void {
		$policy = new Policy(threshold: 10);
		$state = self::batch($policy);
		foreach (['three.lock', 'four.lock'] as $name) {
			$state = $state->observe($name, 4, $policy, ambiguous: true, newUpload: true, verifyUpload: static fn () => true);
			self::assertTrue($state->permits($name));
			$state = Incident::restore($state->encode(), 0);
		}
		$never = static fn () => self::fail('Attempted to verify an overwrite or exceed the profile budget');
		$extra = $state->observe('five.lock', 5, $policy, ambiguous: true, newUpload: true, verifyUpload: $never);
		self::assertFalse($extra->permits('five.lock'));
		$overwrite = $state->observe('three.lock', 5, $policy, ['overwrite' => ['id:3']], true, verifyUpload: $never);
		self::assertFalse($overwrite->permits('three.lock'));
		self::assertCount(1, $overwrite->activity['overwrite']['files']);
		self::assertSame(['filename'], $overwrite->alerts);
	}

	public function testVerificationCannotOverrideOtherSignalsOrAdministratorLimits(): void {
		$never = static fn () => self::fail('Verification ran for an ineligible request');
		$policy = new Policy();
		$state = self::batch($policy);
		foreach (['changed.info', 'report.pdf.lock', 'file.bin'] as $name) {
			self::assertFalse($state->observe($name, 3, $policy, ambiguous: true, newUpload: true, verifyUpload: $never)->permits($name));
		}
		foreach (['delete', 'overwrite', 'rename'] as $action) {
			$active = $state->observe(null, 3, $policy, [$action => ['other']]);
			self::assertFalse($active->observe('third.lock', 4, $policy, ambiguous: true, newUpload: true, verifyUpload: $never)->permits('third.lock'));
		}
		foreach ([new Policy(nameAllowance: 0), new Policy(threshold: 0), new Policy(assessIncidents: false)] as $strict) {
			self::assertFalse($state->observe('third.lock', 3, $strict, ambiguous: true, newUpload: true, verifyUpload: $never)->permits('third.lock'));
		}
		self::assertFalse($state->observe('third.lock', 3, $policy, ambiguous: true, verifyUpload: $never)->permits('third.lock'));
		self::assertFalse($state->observe('bad.akira', 3, $policy, verifyUpload: $never)->permits('bad.akira'));
		foreach ([new Incident(until: 99), new Incident(uploadsRestricted: true)] as $restricted) {
			self::assertSame($restricted, $restricted->observe('new.lock', 3, $policy, ambiguous: true, newUpload: true, verifyUpload: $never));
		}
		$failed = $state->observe('third.lock', 3, $policy, ambiguous: true, newUpload: true, verifyUpload: static fn () => false);
		self::assertSame(['filename'], $failed->alerts);
		self::assertFalse($failed->permits('third.lock'));
		$next = Incident::restore($failed->encode(), 0)->observe('fourth.lock', 4, $policy, ambiguous: true, newUpload: true, verifyUpload: $never);
		self::assertFalse($next->observe('last.lock', 5, $policy, ambiguous: true, newUpload: true)->reports['uploads']['consistent']);
	}

	public function testOnlyOlderHomeFilesWithServerUploadDatesEstablishHistory(): void {
		$file = ['path' => 'files/a.TXT', 'mimetype' => 'text/plain', 'mtime' => 80, 'upload_time' => 90];
		$match = ['path' => 'files/sub/b.LOCK'] + $file;
		$rows = array_fill(0, 12, $file);
		$rows[] = ['path' => 'files_trashbin/x.lock'] + $file;
		$rows[] = ['mimetype' => 'httpd/unix-directory'] + $match;
		$rows[] = ['upload_time' => 100] + $match;
		$rows[] = ['upload_time' => null] + $match;
		$rows[] = ['mtime' => 101] + $match;
		self::assertSame('absent', IncidentAssessment::compare($rows, 'lock', 100));
		self::assertSame('unknown', IncidentAssessment::compare([$match, $match, $match], 'lock', 100));
		self::assertSame('unknown', IncidentAssessment::compare([...$rows, $match], 'lock', 100));
		self::assertSame('common', IncidentAssessment::compare([...$rows, $match, $match, $match], 'lock', 100));
	}

	public function testOnlyTwoEarlierPermittedFilesReachTheWinningRequest(): void {
		foreach (['block', 'monitor'] as $mode) {
			$policy = new Policy(mode: $mode, threshold: 4, assessIncidents: true);
			$state = new Incident();
			foreach ([1, 1, 2, 3, 4] as $i) {
				$state = Incident::restore($state->encode(), 0)->observe("private-$i.lock", 10 + $i, $policy,
					ambiguous: true, newUpload: true, candidate: static fn () => ['index' => $i]);
				self::assertStringNotContainsString('private', $state->encode());
			}
			self::assertSame([['index' => 1], ['index' => 2]], $state->reports['uploads']['samples']);
			self::assertTrue($state->reports['uploads']['consistent']);
			self::assertSame($mode === 'block', $state->uploadsRestricted);
			self::assertSame([], Incident::restore($state->encode(), 0)->reports);
			self::assertStringNotContainsString('samples', $state->encode());
		}
	}

	public function testFullWindowsAndRetriesSkipFingerprintPreparation(): void {
		$policy = new Policy(assessIncidents: true);
		$state = new Incident();
		$calls = 0;
		foreach (['a', 'a', 'b', 'c', 'd'] as $name) {
			$state = Incident::restore($state->encode(), 0)->observe(null, 10, $policy, ['overwrite' => [$name]],
				candidate: static function () use (&$calls, $name) {
					++$calls;
					return IncidentAssessment::fingerprint('user', "private/$name.txt", null);
				});
		}
		self::assertSame(2, $calls);
		self::assertStringNotContainsString('private', $state->encode());
		self::assertStringNotContainsString('user', $state->encode());
	}

	public function testExpiredAndRefusedCandidatesAreExcluded(): void {
		$policy = new Policy(threshold: 3, windowMinutes: 1, nameAllowance: 1, assessIncidents: true);
		$state = new Incident();
		foreach ([1, 61, 62, 63] as $time) {
			$state = Incident::restore($state->encode(), 0)->observe("path-$time", $time, $policy,
				ambiguous: true, newUpload: true, candidate: static fn () => ['index' => $time]);
		}
		self::assertSame([['index' => 61]], $state->reports['uploads']['samples']);
	}

	public function testDefaultAndLegacyPoliciesProfileButPreserveOptOut(): void {
		self::assertTrue((new Policy())->assessIncidents);
		self::assertTrue(Policy::fromArray(['threshold' => 3])->assessIncidents);
		$off = Policy::fromArray(['threshold' => 1, 'assessIncidents' => false]);
		self::assertFalse($off->assessIncidents);
		self::assertSame([], (new Incident())->observe('a', 1, $off, ambiguous: true, newUpload: true)->reports);
	}

	public function testOptingOutDropsPendingEvidenceWithoutResettingCounters(): void {
		$started = (new Incident())->observe('a.lock', 1, new Policy(threshold: 3), ambiguous: true, newUpload: true,
			candidate: static fn () => ['index' => 1]);
		self::assertArrayHasKey('samples', $started->activity['uploads']);
		$off = $started->observe('b.lock', 2, new Policy(threshold: 3, assessIncidents: false),
			ambiguous: true, newUpload: true);
		self::assertArrayNotHasKey('samples', $off->activity['uploads']);
		self::assertArrayNotHasKey('uploadType', $off->activity['uploads']);
		$restricted = $off->observe('c.lock', 3, new Policy(threshold: 3), ambiguous: true, newUpload: true);
		self::assertTrue($restricted->uploadsRestricted);
		self::assertSame(['samples' => [], 'consistent' => false], $restricted->reports['uploads']);
	}

	public function testSpecificIndicatorsOnlyCompareHistoryAtThePause(): void {
		$policy = new Policy(threshold: 2, assessIncidents: true);
		$first = (new Incident())->observe('blocked', 1, $policy);
		self::assertSame([], $first->reports);
		self::assertSame(['samples' => [], 'consistent' => false], $first->observe('blocked2', 2, $policy)->reports['filename']);
		$quiet = new Policy(threshold: 1, notifyAdmins: false);
		self::assertArrayHasKey('filename', (new Incident())->observe('blocked', 1, $quiet)->reports);
	}

	public function testOverwriteAndRenameHaveSeparateEvidenceAndIgnorePriorMode(): void {
		$limits = Policy::ACTIVITY_DEFAULTS;
		$limits['overwrite']['threshold'] = $limits['rename']['threshold'] = 2;
		$policy = new Policy(mode: 'monitor', activity: $limits, assessIncidents: true);
		$first = (new Incident())->observe(null, 1, $policy, ['overwrite' => ['a']], candidate: static fn () => ['index' => 1]);
		$next = $first->observe(null, 2, $policy, ['rename' => ['b']], candidate: static fn () => ['index' => 2]);
		$both = $next->observe(null, 3, $policy, ['overwrite' => ['c'], 'rename' => ['d']]);
		self::assertSame([['index' => 1]], $both->reports['overwrite']['samples']);
		self::assertSame([['index' => 2]], $both->reports['rename']['samples']);
		$block = new Policy(activity: $limits, assessIncidents: true);
		$reset = $next->observe(null, 3, $block, ['overwrite' => ['new']]);
		self::assertSame([], $reset->observe(null, 4, $block, ['overwrite' => ['other']])->reports['overwrite']['samples']);
	}
}
