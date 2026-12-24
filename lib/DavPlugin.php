<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\Events\Node\BeforeNodeWrittenEvent;
use OCP\HintException;
use Sabre\DAV\Exception\Forbidden;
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
		$check = function (string $uri, bool $checkName = true) use ($legacy): void {
			$path = FilesPath::relative($uri, $legacy);
			if ($path !== null && ($message = $this->guard->denial($checkName ? $path : null)) !== null) {
				throw new Forbidden($message);
			}
		};
		$write = static fn (string $uri) => $check($uri);
		$transfer = static fn (string $source, string $destination) => $check($destination);

		$server->on('beforeCreateFile', $write, 5);
		$server->on('beforeWriteContent', $write, 5);
		// Run before the DAV chunk assembler can complete a move.
		$server->on('beforeMove', $transfer, 5);
		$server->on('beforeCopy', $transfer, 5);
		$server->on('beforeUnbind', static fn (string $uri) => $check($uri, false), 5);
		if ($server->httpRequest->getMethod() === 'MKCOL') {
			$server->on('beforeBind', static fn (string $uri) => $check($uri, false), 5);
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
			$message = $this->guard->denial($parts[2]);
			if ($message !== null) {
				throw new HintException($message, $message);
			}
		});
	}
}
