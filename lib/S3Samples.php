<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OC\Files\ObjectStore\HomeObjectStoreStorage;
use OC\Files\ObjectStore\S3;
use OC\Files\Storage\Wrapper\Encryption;
use OCP\Files\File;
use OCP\Files\Storage\IStorage;

/** Range requests through the configured primary store. No external mounts or peer objects. */
final class S3Samples {
	// One limit per request, including a mixed bulk request and any subsequent alert.
	private int $remaining = 9;

	public static function home(IStorage $storage, string $uid): bool {
		return $storage->instanceOfStorage(HomeObjectStoreStorage::class)
			&& !$storage->instanceOfStorage(Encryption::class)
			&& $storage->getId() === 'object::user:' . $uid
			&& $storage->getObjectStore() instanceof S3;
	}

	/** @return resource|list<string>|null A complete small file or exactly three disjoint samples. */
	public function open(File $file, int $size): mixed {
		$storage = $file->getStorage();
		if ($storage->isLocal()) {
			return $file->fopen('r');
		}
		if ($size < 1 || $this->remaining < ($size <= ContentSample::MAX_BYTES ? 1 : 3)) {
			return null;
		}
		// The caller verified the authenticated home mount, file ID, path, read permission and encryption.
		// Nextcloud's ordinary S3 stream uses open-ended ranges. Specify both endpoints here.
		$store = $storage->getObjectStore();
		$key = $storage->getURN($file->getId());
		$parts = $this->read($size, static fn (array $range) => $store->getConnection()->getObject([
			'Bucket' => $store->getBucket(), 'Key' => $key, '@retries' => 0,
			'@http' => ['connect_timeout' => 1, 'timeout' => 2, 'stream' => true],
		] + $range));
		if ($parts === null || count($parts) === 3) {
			return $parts;
		}
		return ContentSample::buffer($parts[0]);
	}

	/** @return list<string>|null */
	public function read(int $size, callable $get): ?array {
		$small = $size <= ContentSample::MAX_BYTES;
		$length = $small ? $size : intdiv(ContentSample::MAX_BYTES, 3);
		$offsets = $small ? [0] : [0, intdiv($size - $length, 2), $size - $length];
		if ($size < 1 || $this->remaining < count($offsets)) {
			return null;
		}
		$parts = [];
		$etag = null;
		foreach ($offsets as $start) {
			$interval = $start . '-' . ($start + $length - 1);
			$params = ['Range' => 'bytes=' . $interval];
			if ($etag !== null) {
				$params['IfMatch'] = $etag;
			}
			--$this->remaining;
			try {
				$result = $get($params);
				$body = $result['Body'];
				try {
					$etag ??= $result['ETag'] ?? null;
					if (!is_string($etag) || $etag === '' || ($result['ETag'] ?? null) !== $etag
						|| ($result['ContentRange'] ?? null) !== "bytes $interval/$size"
						|| ($result['ContentLength'] ?? null) !== $length) {
						return null;
					}
					$bytes = '';
					while (strlen($bytes) < $length) {
						$part = $body->read($length - strlen($bytes));
						if ($part === '' || !is_string($part)) {
							return null;
						}
						$bytes .= $part;
					}
					if (strlen($bytes) !== $length || $body->read(1) !== '' || !$body->eof()) {
						return null;
					}
					$parts[] = $bytes;
				} finally {
					$body->close();
				}
			} catch (\Throwable) {
				return null;
			}
		}
		return $parts;
	}
}
