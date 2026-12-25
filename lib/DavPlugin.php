<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\Events\Node\BeforeNodeWrittenEvent;
use OCP\Files\NotFoundException;
use OCP\HintException;
use Sabre\DAV\Exception\Forbidden;
use Sabre\DAV\ICollection;
use Sabre\DAV\Server;
use Sabre\DAV\ServerPlugin;
use Sabre\HTTP\RequestInterface;
use Sabre\HTTP\ResponseInterface;

final class DavPlugin extends ServerPlugin {
	public function __construct(
		private readonly Guard $guard,
		private readonly IEventDispatcher $events,
		private readonly BulkUpload $bulk,
	) {
	}

	public function initialize(Server $server): void {
		$legacy = str_ends_with(rtrim($server->getBaseUri(), '/'), '/webdav');
		$relative = static fn (string $uri) => FilesPath::relative($uri, $legacy);
		$check = function (?string $destination, array $targets = []): void {
			$message = $this->guard->denial($destination, $targets);
			if ($message !== null) {
				throw new Forbidden($message);
			}
		};
		$chunk = null;
		$write = function (string $uri, ?string $from = null, bool $move = false) use ($relative, $check, $server, &$chunk): void {
			$destination = $relative($uri);
			$targets = $destination === null ? [] : ['overwrite' => $destination];
			$isFolder = false;
			if ($from !== null && ($source = $relative($from)) !== null) {
				if ($move) {
					$targets['rename'] = $source;
				}
				$isFolder = $destination !== null && $server->tree->getNodeForPath($from) instanceof ICollection;
			}
			if ($targets) {
				// Folder transfers still count toward activity limits and respect active pauses.
				$assembly = $move && $from !== null && str_starts_with(ltrim($from, '/'), 'uploads/') && !isset($targets['rename']);
				if ($assembly && $destination !== null) {
					$chunk = null;
					$prepare = static function () use ($server, $from, $uri, &$chunk): ?PendingUpload {
						$chunk = ChunkUpload::prepare($server, $from, $uri);
						return $chunk?->pending;
					};
					$message = $this->guard->denial($destination, $targets, upload: true, prepare: $prepare);
					if ($message !== null) {
						$chunk = null;
						throw new Forbidden($message);
					}
					if ($chunk !== null && !$chunk->pending->multipart) {
						$this->watchPublication($destination, $chunk->pending);
					}
					return;
				}
				$check($isFolder ? null : $destination, $targets);
			}
		};

		$server->on('beforeCreateFile', function (string $uri, mixed &$data) use ($relative, $server, $legacy): void {
			$path = $relative($uri);
			if ($path === null) {
				return;
			}
			$request = $server->httpRequest;
			$pending = null;
			if ($request->getMethod() === 'PUT' && !$request->getHeader('Transfer-Encoding') && !$request->getHeader('Content-Encoding')) {
				$owner = $legacy ? null : explode('/', trim($uri, '/'), 3)[1];
				$pending = PendingUpload::from($data, $request->getHeader('Content-Length'), $owner);
			}
			$message = $this->guard->denial($path, upload: true, pending: $pending);
			if ($message !== null || ($pending !== null && $pending->stream() === null)) {
				throw new Forbidden($message ?? 'Could not verify the upload.');
			}
			if ($pending !== null && ($pending->streaming() || $pending->stream() !== $data)) {
				$data = $pending->stream();
				$this->watchPublication($path, $pending);
			}
		}, 5);
		$server->on('beforeWriteContent', static fn (string $uri) => $write($uri), 5);
		// Check before chunk assembly. A source under uploads/ is not a renamed file.
		$server->on('beforeMove', static fn (string $from, string $to) => $write($to, $from, move: true), 5);
		// Run after earlier MOVE checks, before native S3 (90) or standard assembly (100).
		$server->on('beforeMove', static function (string $from, string $to) use ($server, &$chunk): bool {
			$ready = $chunk;
			$chunk = null;
			return $ready === null || $ready->publish($server, $from, $to);
		}, 89);
		$server->on('beforeCopy', static fn (string $from, string $to) => $write($to, $from), 5);
		// Sabre also unbinds the source and/or destination during MOVE and COPY.
		$method = $server->httpRequest->getMethod();
		if ($method === 'DELETE' || $method === 'MKCOL') {
			$event = $method === 'DELETE' ? 'beforeUnbind' : 'beforeBind';
			$server->on($event, static function (string $uri) use ($relative, $check, $method): void {
				if (($path = $relative($uri)) !== null) {
					$check(null, $method === 'DELETE' ? ['delete' => $path] : []);
				}
			}, 5);
		}

		if (!$legacy) {
			$server->on('method:POST', fn (RequestInterface $request, ResponseInterface $response) =>
				$this->bulk->handle($server, $request, $response, $this->guard, $this->events), 9);
		}
	}

	private function watchPublication(string $path, PendingUpload $pending): void {
		// Recheck under Nextcloud's write lock in case another client created the destination.
		$this->events->addListener(BeforeNodeWrittenEvent::class, static function (BeforeNodeWrittenEvent $event) use ($path, $pending): void {
			$node = $event->getNode();
			$parts = explode('/', ltrim($node->getPath(), '/'), 3);
			if (($parts[1] ?? null) !== 'files' || ($parts[2] ?? null) !== $path) {
				return;
			}
			if ($pending->owner !== null && $parts[0] !== $pending->owner) {
				$message = 'Upload account changed before publication.';
				throw new HintException($message, $message);
			}
			try {
				$node->getId();
			} catch (NotFoundException) {
				// For part files this event precedes publication. On a direct write it
				// fires before reading, so the stream cannot be confirmed.
				if ($pending->streaming() && !$pending->confirm()) {
					$message = 'Upload verification is incomplete or protection changed.';
					throw new HintException($message, $message);
				}
				return;
			} catch (\Throwable) {
				// Treat an uncertain destination as an existing file.
			}
			// Nextcloud propagates HintException through the filesystem write hook.
			$message = 'A verified upload cannot replace an existing file.';
			throw new HintException($message, $message);
		});
	}
}
