<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Tests\Unit;

use OCA\RansomwareProtection\ContentSample;
use OCA\RansomwareProtection\PendingUpload;
use OCA\RansomwareProtection\S3Samples;
use PHPUnit\Framework\TestCase;

final class S3Test extends TestCase {
	private static function rows(int $n = 4000): string {
		return "a,b,c\n" . str_repeat("1,2,-3\n", $n);
	}

	private static function response(string $bytes, array $params): array {
		[$start, $end] = array_map('intval', explode('-', substr($params['Range'], 6)));
		$length = $end - $start + 1;
		return [
			'ETag' => '"original"', 'ContentLength' => $length,
			'ContentRange' => "bytes $start-$end/" . strlen($bytes),
			'Body' => new class(substr($bytes, $start, $length)) {
				public function __construct(public string $rest) {
				}
				public function read(int $length): string {
					$part = substr($this->rest, 0, min(777, $length));
					$this->rest = substr($this->rest, strlen($part));
					return $part;
				}
				public function close(): void {
				}
				public function eof(): bool {
					return $this->rest === '';
				}
			},
		];
	}

	public function testThreeObjectsUseAtMostNineConditionalRangesAndEighteenKiB(): void {
		$reader = new S3Samples();
		$requests = [];
		$text = self::rows();
		$size = strlen($text);
		$get = static function (array $params) use (&$requests, $text) {
			$requests[] = $params;
			return self::response($text, $params);
		};
		$pending = PendingUpload::part($text, (string)$size, 'one');
		$total = 0;
		foreach ([1, 2, 3] as $i) {
			$slices = $reader->read($size, $get);
			$total += array_sum(array_map('strlen', $slices));
			if ($i < 3) {
				self::assertSame('text', $pending->inspectEarlier($slices, $size, 'xyz'));
			} else {
				self::assertTrue($pending->matchReference($slices, $size, 'xyz'));
			}
		}
		self::assertNull($reader->read($size, $get));
		self::assertCount(9, $requests);
		self::assertSame(18432, $total);
		self::assertSame(['Range' => 'bytes=0-2047'], $requests[0]);
		self::assertSame(['Range' => 'bytes=12979-15026', 'IfMatch' => '"original"'], $requests[1]);
		self::assertSame(['Range' => 'bytes=25958-28005', 'IfMatch' => '"original"'], $requests[2]);
	}

	public function testIncompleteRangedResponsesAndChangesCannotEstablishAPattern(): void {
		$text = self::rows();
		foreach (['short', 'long', 'size', 'etag', 'range', 'exception'] as $fault) {
			$count = 0;
			$parts = (new S3Samples())->read(strlen($text), static function ($params) use ($text, $fault, &$count) {
				$result = self::response($text, $params);
				if (++$count === 2) {
					match ($fault) {
						'short' => $result['Body']->rest = 'short',
						'long' => $result['Body']->rest .= 'extra',
						'size' => $result['ContentLength']++,
						'etag' => $result['ETag'] = '"changed"',
						'range' => $result['ContentRange'] = 'bytes 0-2047/28006',
						'exception' => throw new \RuntimeException(),
					};
				}
				return $result;
			});
			self::assertNull($parts);
			self::assertSame(2, $count);
		}
	}

	public function testDirectAndNativeStagingNeverConfirmPartialOrReplayedObjects(): void {
		foreach ([true, false] as $native) {
			foreach (['ok', 'truncated', 'trailing', 'broken', 'concurrent'] as $case) {
				$bytes = self::rows();
				$size = strlen($bytes);
				$input = ContentSample::buffer(match ($case) {
					'truncated' => substr($bytes, 0, -1),
					'trailing' => $bytes . "\n",
					'broken' => substr_replace($bytes, "\0", 9321, 1),
					default => $bytes,
				});
				$upload = $native ? PendingUpload::multipart($size, 'one') : PendingUpload::from($input, (string)$size, 'one');
				for ($i = 1; $i <= 2; ++$i) {
					self::assertSame('text', $upload->inspectEarlier(ContentSample::buffer($bytes), $size, 'xyz'));
				}
				self::assertTrue($upload->matchReference(ContentSample::buffer($bytes), $size, 'xyz'));
				self::assertTrue($upload->prepareS3());
				$attached = $upload->attach(static fn () => $case !== 'concurrent', static fn () => null);
				$accepted = $native ? $upload->validateObject($input) : $attached;
				self::assertSame(in_array($case, ['ok', 'concurrent'], true), $accepted);
				if (!$native && $accepted) {
					self::assertSame($bytes, stream_get_contents($upload->stream()));
				}
				self::assertSame($case === 'ok', $upload->confirm());
				self::assertFalse($upload->confirm());
				self::assertFalse($upload->validateObject($input));
			}
		}
		self::assertNull(PendingUpload::multipart(0, 'one'));
		self::assertNull(PendingUpload::multipart(PendingUpload::MAX_STAGED + 1, 'one'));
	}

	public function testSmallMultipartNeedsTheCompleteBodyAndCorrectStructure(): void {
		$earlier = "a=1\nb=2\nc=3\n";
		foreach (["a=5\nb=6\nc=7\n", "a=5\nb=6\nd=7\n"] as $i => $value) {
			$parts = (new S3Samples())->read(strlen($earlier), static fn ($params) => self::response($earlier, $params));
			self::assertSame([$earlier], $parts);
			$pending = PendingUpload::multipart(strlen($value), 'one');
			for ($j = 0; $j < 2; ++$j) {
				$pending->inspectEarlier(ContentSample::buffer($earlier), strlen($earlier), 'info');
			}
			self::assertTrue($pending->matchReference(ContentSample::buffer($earlier), strlen($earlier), 'info'));
			self::assertTrue($pending->attach(static fn () => true, static fn () => null));
			self::assertSame($i === 0, $pending->validateObject(ContentSample::buffer($value)));
			self::assertSame($i === 0, $pending->confirm());
		}
	}
}
