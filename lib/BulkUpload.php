<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCA\DAV\BulkUpload\BulkUploadPlugin;
use OCA\DAV\BulkUpload\MultipartRequestParser;
use OCA\DAV\Connector\Sabre\MtimeSanitizer;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\DavUtil;
use OCP\Files\Events\Node\BeforeNodeWrittenEvent;
use OCP\Files\Folder;
use OCP\Files\IRootFolder;
use OCP\HintException;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;
use Sabre\DAV\Server;
use Sabre\HTTP\RequestInterface;
use Sabre\HTTP\ResponseInterface;

/** Bind the original checksum-checked part to exactly one Files API write. */
final readonly class BulkUpload {
	public function __construct(
		private IRootFolder $root,
		private IUserSession $session,
		private Configuration $config,
		private LoggerInterface $logger,
	) {
	}

	public function handle(
		Server $server, RequestInterface $request, ResponseInterface $response,
		Guard $guard, IEventDispatcher $events,
	): bool {
		if ($request->getPath() !== 'bulk') {
			return true;
		}

		$active = null;
		$events->addListener(BeforeNodeWrittenEvent::class, static function (BeforeNodeWrittenEvent $event) use (&$active, $guard): void {
			$parts = explode('/', ltrim($event->getNode()->getPath(), '/'), 3);
			if (($parts[1] ?? null) !== 'files' || !isset($parts[2])) {
				return;
			}
			$path = $parts[2];
			$prepare = null;
			if ($active !== null && $parts[0] === $active['owner'] && $path === $active['path']) {
				$part = $active;
				$active = null;
				$prepare = static fn () => PendingUpload::part($part['bytes'], $part['length'], $part['owner']);
			}
			// A provisional node can represent an overwrite. Always resolve the actual target.
			$message = $guard->denial($path, ['overwrite' => $path], upload: true, prepare: $prepare);
			if ($message !== null) {
				throw new HintException($message, $message);
			}
		});

		// Leave routing, authentication and disabled/monitor behavior to Nextcloud.
		$policy = $this->config->get();
		$uid = $this->session->getUser()?->getUID();
		if (!$policy->assessIncidents || $policy->mode !== 'block' || $uid === null
			|| !$server->getPlugin(BulkUploadPlugin::class) instanceof BulkUploadPlugin
			|| !class_exists(MultipartRequestParser::class) || $request->getHeader('Content-Encoding')) {
			return true;
		}

		// Nextcloud 35's write event does not expose the body. Use the same native parser
		// and Files API as its bulk plugin, consuming each part only once.
		$folder = $this->root->getUserFolder($uid);
		$parser = new MultipartRequestParser($request, $this->logger);
		$results = [];
		$status = 200;
		while (!$parser->isAtLastBoundary()) {
			try {
				[$headers, $content] = $parser->parseNextPart();
				$path = $headers['x-file-path'] ?? '';
				if ($path === '' || (string)strlen($content) !== $headers['content-length']) {
					$status = 400;
					break;
				}
			} catch (\Exception $error) {
				$this->logger->warning('Bulk upload parsing failed.', ['error' => $error::class]);
				$status = 400;
				break;
			}
			try {
				$timestamp = $headers['x-file-mtime'] ?? $headers['x-oc-mtime'] ?? null;
				$mtime = $timestamp === null ? null : MtimeSanitizer::sanitizeMtime($timestamp);
				if (!isset($headers['content-encoding']) && !isset($headers['transfer-encoding'])) {
					$active = ['owner' => $uid, 'path' => ltrim($path, '/'), 'length' => $headers['content-length'], 'bytes' => $content];
				}
				try {
					$file = $folder->newFile($path, $content);
				} finally {
					// Never retain a part across a failed write, a touch, or the next iteration.
					$active = null;
					unset($content);
				}
				$file->touch($mtime);
				$results[$path] = self::metadata($folder, $file->getId());
			} catch (\Exception $error) {
				$this->logger->warning('Bulk upload part failed.', ['error' => $error::class]);
				$results[$path] = ['error' => true, 'message' => $error->getMessage()];
			}
		}
		$response->setStatus($status);
		$response->setBody(json_encode($results, JSON_THROW_ON_ERROR));
		return false;
	}

	private static function metadata(Folder $folder, int $id): array {
		$file = $folder->getFirstNodeById($id);
		return [
			'error' => false,
			'etag' => $file->getEtag(),
			'fileid' => DavUtil::getDavFileId($id),
			'permissions' => DavUtil::getDavPermissions($file, $file->getParent()),
		];
	}
}
