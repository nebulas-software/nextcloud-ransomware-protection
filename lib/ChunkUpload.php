<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCA\DAV\Connector\Sabre\Directory;
use OCA\DAV\Upload\AssemblyStream;
use OCA\DAV\Upload\ChunkingPlugin;
use OCA\DAV\Upload\UploadFile;
use OCA\DAV\Upload\FutureFile;
use OCA\DAV\Upload\UploadFolder;
use OCP\Files\Storage\IChunkedFileWrite;
use Sabre\DAV\Exception\Forbidden;
use Sabre\DAV\Server;

/** One authenticated Nextcloud assembly, bound to its source, destination and original byte stream. */
final readonly class ChunkUpload {
	private function __construct(
		private string $from,
		private string $to,
		private FutureFile $source,
		public PendingUpload $pending,
		private ?S3Multipart $native = null,
	) {
	}

	public static function prepare(Server $server, string $from, string $to): ?self {
		$request = $server->httpRequest;
		$expected = $request->getHeader('OC-Total-Length');
		$source = explode('/', ltrim($from, '/'));
		$target = explode('/', ltrim($to, '/'), 3);
		if ($request->getMethod() !== 'MOVE' || $expected === null || (string)(int)$expected !== $expected
			|| (int)$expected < 1 || $request->getHeader('Content-Encoding')
			|| count($source) !== 4 || $source[0] !== 'uploads'
			|| $source[2] === '' || $source[3] !== '.file' || count($target) !== 3 || $target[0] !== 'files'
			|| $source[1] !== $target[1] || !$server->getPlugin(ChunkingPlugin::class) instanceof ChunkingPlugin) {
			return null;
		}
		$folder = $server->tree->getNodeForPath(dirname($from));
		if (!$folder instanceof UploadFolder || $folder->getName() !== $source[2]) {
			return null;
		}
		$node = $server->tree->getNodeForPath($from);
		if (!$node instanceof FutureFile) {
			return null;
		}

		$storage = $folder->getStorage();
		if (!$storage->isLocal()) {
			if (!S3Samples::home($storage, $source[1]) || (int)$expected > PendingUpload::MAX_STAGED) {
				return null;
			}
			if ($folder->childExists('.target')) {
				$native = S3Multipart::prepare($server, $folder, $source[1], $to);
				$pending = PendingUpload::multipart((int)$expected, $source[1]);
				return $native && $pending ? new self($from, $to, $node, $pending, $native) : null;
			}
			// Older clients store individual chunks. Never assemble unrelated entries.
			$children = $folder->getChildren();
			if (count($children) < 2 || count($children) > 129) {
				return null;
			}
			$chunks = [];
			foreach ($children as $child) {
				if ($child instanceof FutureFile) {
					continue;
				}
				if (!$child instanceof UploadFile || !ctype_digit($child->getName()) || $child->getSize() < 1) {
					return null;
				}
				$chunks[] = $child;
			}
			usort($chunks, static fn ($a, $b) => strnatcmp($a->getName(), $b->getName()));
			$first = (int)$chunks[0]->getName();
			foreach ($chunks as $i => $chunk) {
				if ($first > 1 || (int)$chunk->getName() !== $first + $i) {
					return null;
				}
			}
			// Bind the assembly to the exact snapshot inspected above.
			$stream = AssemblyStream::wrap($chunks);
		} else {
			if ($storage->instanceOfStorage(IChunkedFileWrite::class)) {
				return null;
			}
			$stream = $node->get();
		}
		if (!is_resource($stream)) {
			return null;
		}
		$size = fstat($stream)['size'] ?? null;
		if (!is_int($size) || $expected !== (string)$size) {
			fclose($stream);
			return null;
		}
		$pending = PendingUpload::from($stream, (string)$size, $source[1]);
		return $pending === null ? null : new self($from, $to, $node, $pending);
	}

	/** Use the Files DAV writer, its locks and its part-file publication hook. */
	public function publish(Server $server, string $from, string $to): bool {
		if ($this->from !== $from || $this->to !== $to || $server->tree->nodeExists($to)
			|| $server->tree->getNodeForPath($from) !== $this->source) {
			throw new Forbidden('The upload destination or source changed.');
		}
		[$parentPath, $name] = \Sabre\Uri\split($to);
		$parent = $server->tree->getNodeForPath($parentPath);
		$stream = $this->pending->stream();
		if (!$parent instanceof Directory || ($this->native === null && !is_resource($stream))) {
			throw new Forbidden('Could not verify the assembled upload.');
		}
		if ($this->native !== null) {
			$this->native->publish($server, $parent, $name, $this->pending);
		} else {
			// Calling Tree::move() here would reopen the source and discard the checked stream.
			$parent->createFile($name, $stream);
		}
		$server->tree->markDirty($parentPath);
		$server->tree->getNodeForPath($to);
		$this->source->delete();
		$server->tree->markDirty(dirname($from));
		$server->emit('afterMove', [$from, $to]);
		$server->emit('afterUnbind', [$from]);
		$server->emit('afterBind', [$to]);
		$server->httpResponse->setHeader('Content-Length', '0');
		$server->httpResponse->setStatus(201);
		return false;
	}
}
