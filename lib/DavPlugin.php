<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\Events\Node\BeforeNodeWrittenEvent;
use OCP\HintException;
use Sabre\DAV\Exception\Forbidden;
use Sabre\DAV\ICollection;
use Sabre\DAV\Server;
use Sabre\DAV\ServerPlugin;
use Sabre\HTTP\RequestInterface;

final class DavPlugin extends ServerPlugin {
	public function __construct(
		private readonly Guard $guard,
		private readonly IEventDispatcher $events,
	) {
	}

	public function initialize(Server $server): void {
		$legacy = str_ends_with(rtrim($server->getBaseUri(), '/'), '/webdav');
		$relative = static fn (string $uri) => FilesPath::relative($uri, $legacy);
		$check = function (?string $destination, array $targets = [], bool $upload = false): void {
			$message = $this->guard->denial($destination, $targets, $upload);
			if ($message !== null) {
				throw new Forbidden($message);
			}
		};
		$write = static function (string $uri, ?string $from = null, bool $move = false) use ($relative, $check, $server): void {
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
				$check($isFolder ? null : $destination, $targets, $assembly);
			}
		};

		$server->on('beforeCreateFile', static function (string $uri) use ($relative, $check): void {
			if (($path = $relative($uri)) !== null) {
				$check($path, upload: true);
			}
		}, 5);
		$server->on('beforeWriteContent', static fn (string $uri) => $write($uri), 5);
		// Check before chunk assembly. A source under uploads/ is not a renamed file.
		$server->on('beforeMove', static fn (string $from, string $to) => $write($to, $from, move: true), 5);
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
			$server->on('method:POST', $this->protectBulk(...), 5);
		}
	}

	// Nextcloud's bulk endpoint writes each part through the Files API, outside Sabre's PUT hooks.
	public function protectBulk(RequestInterface $request): void {
		if ($request->getPath() !== 'bulk') {
			return;
		}
		$this->events->addListener(BeforeNodeWrittenEvent::class, function (BeforeNodeWrittenEvent $event): void {
			$parts = explode('/', ltrim($event->getNode()->getPath(), '/'), 3);
			if (($parts[1] ?? null) !== 'files' || !isset($parts[2])) {
				return;
			}
			// Bulk uploads emit a provisional node even when this path already exists.
			$message = $this->guard->denial($parts[2], ['overwrite' => $parts[2]], upload: true);
			if ($message !== null) {
				throw new HintException($message, $message);
			}
		});
	}
}
