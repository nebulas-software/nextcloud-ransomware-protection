<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OC\Files\Storage\Wrapper\Wrapper;
use OCP\Files\Storage\IStorage;
use Sabre\DAV\Exception\Forbidden;

/** Installed only around one Node::move. View holds the destination lock during rename. */
final class S3Publication extends Wrapper {
	public function __construct(
		IStorage $storage,
		private readonly string $source,
		private readonly string $destination,
		private readonly int $id,
		private readonly PendingUpload $pending,
	) {
		parent::__construct(['storage' => $storage]);
	}

	#[\Override]
	public function rename(string $source, string $target): bool {
		$cache = $this->getWrapperStorage()->getCache();
		if ($source !== $this->source || $target !== $this->destination
			|| $cache->getId($source) !== $this->id || $cache->getId($target) !== -1
			|| !$this->pending->confirm()) {
			throw new Forbidden('The upload or account protection changed.');
		}
		return parent::rename($source, $target);
	}

	#[\Override]
	public function moveFromStorage(IStorage $sourceStorage, string $sourceInternalPath, string $targetInternalPath): bool {
		if ($sourceStorage !== $this) {
			throw new Forbidden('Cross-storage publication is not allowed.');
		}
		return $this->rename($sourceInternalPath, $targetInternalPath);
	}
}
