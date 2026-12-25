<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\Files\File;
use OCP\Files\Folder;
use OCP\Files\IRootFolder;
use OCP\Files\Node;
use OCP\Files\NotFoundException;

final readonly class FileActivity {
	public function __construct(private IRootFolder $root) {
	}

	/**
	 * @param array<string, string> $targets User-relative paths by operation.
	 * @return array{array<string, list<string>>, ?File} Identities by operation and the original overwrite target.
	 */
	public function identify(string $uid, array $targets, Policy $policy, bool $checkUpload = false): array {
		$changes = [];
		$existing = null;
		foreach ($targets as $operation => $path) {
			// Chunk assembly and bulk writes may replace an existing file even if overwrite limits are off.
			if ($policy->activity[$operation]['threshold'] === 0 && !($checkUpload && $operation === 'overwrite')) {
				continue;
			}
			$home ??= $this->root->getUserFolder($uid);
			try {
				$node = $home->get($path);
			} catch (NotFoundException) {
				// New COPY, MOVE, chunk and bulk destinations are not overwrites.
				continue;
			}
			$changes[$operation] = $this->identities($node, $operation);
			if ($operation === 'overwrite' && $node instanceof File) {
				$existing = $node;
			}
		}
		return [$changes, $existing];
	}

	/** @return list<string> */
	private function identities(Node $node, string $operation): array {
		if ($node instanceof Folder && $operation !== 'rename') {
			// Deleting or replacing a folder can destroy many files in a single request.
			// Use a bounded index lookup instead of recursively listing the storage.
			$files = [];
			foreach ($node->getRecent(Policy::MAX_ACTIVITY_THRESHOLD) as $child) {
				if (!$child instanceof Folder) {
					$files[] = $this->identity($child);
				}
			}
			return $files;
		}
		return [$this->identity($node)];
	}

	private function identity(Node $node): string {
		$id = $node->getId();
		return $id > 0 ? 'id:' . $id : 'path:' . $node->getPath();
	}
}
