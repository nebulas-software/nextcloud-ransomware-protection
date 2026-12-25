<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OC\Files\Filesystem;
use OC\Files\View;
use OCA\DAV\Connector\Sabre\Directory;
use OCA\DAV\Upload\ChunkingV2Plugin as V2;
use OCA\DAV\Upload\UploadFile;
use OCA\DAV\Upload\UploadFolder;
use OCP\Files\File;
use OCP\Files\IMimeTypeDetector;
use OCP\Files\IRootFolder;
use OCP\ICacheFactory;
use OCP\Server;
use Sabre\DAV\Exception\Forbidden;
use Sabre\DAV\Exception\InsufficientStorage;
use Sabre\DAV\Server as DavServer;

/** Nextcloud 35 native multipart completion, only for new primary S3 home files. */
final readonly class S3Multipart {
	private function __construct(
		private UploadFolder $folder,
		private string $uid,
		private string $to,
		private int $id,
		private string $upload,
	) {
	}

	public static function prepare(DavServer $server, UploadFolder $folder, string $uid, string $to): ?self {
		if (!$server->getPlugin(V2::class) instanceof V2 || !$folder->childExists('.target')) {
			return null;
		}
		$target = $folder->getChild('.target');
		$session = self::session($folder);
		$id = $session[V2::UPLOAD_TARGET_ID] ?? null;
		$upload = $session[V2::UPLOAD_ID] ?? null;
		if (!$target instanceof UploadFile || !is_int($id) || $id <= 0 || $id !== $target->getId()
			|| $target->getInternalPath() !== 'uploads/' . $folder->getName() . '/.target'
			|| !is_string($upload) || $upload === '' || ($session[V2::UPLOAD_TARGET_PATH] ?? null) !== $to) {
			return null;
		}
		return new self($folder, $uid, $to, $id, $upload);
	}

	private static function session(UploadFolder $folder): ?array {
		$data = Server::get(ICacheFactory::class)->createDistributed(V2::CACHE_KEY)->get($folder->getName());
		return is_array($data) ? $data : null;
	}

	public function publish(DavServer $server, Directory $parent, string $name, PendingUpload $pending): void {
		$storage = $this->folder->getStorage();
		$directory = $parent->getNode();
		$relative = FilesPath::relative($this->to, false);
		$dest = '/' . $this->uid . '/files/' . $relative;
		$hook = Filesystem::getView()?->getRelativePath($dest);
		$current = self::prepare($server, $this->folder, $this->uid, $this->to);
		if (!$pending->multipart || $pending->owner !== $this->uid || !$relative || !$hook
			|| $directory->getPath() !== dirname($dest) || !$directory->isCreatable()
			|| $directory->getStorage()->getId() !== $storage->getId()
			|| $current?->id !== $this->id || $current->upload !== $this->upload) {
			throw new Forbidden('Multipart session changed.');
		}
		$meta = ['mimetype' => Server::get(IMimeTypeDetector::class)->detectPath($name)];
		foreach (['X-OC-MTime' => 'mtime', 'X-OC-CTime' => 'creation_time'] as $header => $key) {
			$value = $server->httpRequest->getHeader($header);
			if ($value !== null) {
				if (!is_numeric($value)) {
					throw new Forbidden('Invalid upload time.');
				}
				$meta[$key] = (int)$value;
				$server->httpResponse->setHeader($header, 'accepted');
			}
		}
		$free = $directory->getFreeSpace();
		if ($free >= 0 && $pending->size > $free) {
			throw new InsufficientStorage('Insufficient space for upload.');
		}
		$bytes = 0;
		$number = 1;
		$parts = $storage->getObjectStore()->getMultipartUploads($storage->getURN($this->id), $this->upload);
		foreach ($parts as $part) {
			if ($part['PartNumber'] !== $number++ || $part['Size'] < 1) {
				throw new Forbidden('Incomplete multipart upload.');
			}
			$bytes += $part['Size'];
		}
		if ($bytes !== $pending->size) {
			throw new Forbidden('Unexpected multipart size.');
		}

		// View locks do not cover uploads/. Detach the temporary file from the client
		// session. A file directly below uploads/ is not an addressable DAV collection.
		// Same-store moves retain the file ID (S3 key) and do not copy object data.
		$root = Server::get(IRootFolder::class);
		$uploads = '/' . $this->uid . '/uploads/';
		$target = $root->get($uploads . $this->folder->getName() . '/.target');
		$private = $uploads . '.rp-' . bin2hex(random_bytes(24));
		if (!$target instanceof File || $target->getId() !== $this->id || $root->nodeExists($private)) {
			throw new Forbidden('Invalid temporary upload.');
		}
		$view = new View();
		$detached = false;
		try {
			if ($root->nodeExists($dest)) {
				throw new Forbidden('The destination already exists.');
			}
			$run = true;
			foreach ([Filesystem::signal_create, Filesystem::signal_write] as $signal) {
				\OC_Hook::emit(Filesystem::CLASSNAME, $signal, [
					Filesystem::signal_param_path => $hook, Filesystem::signal_param_run => &$run,
				]);
				if (!$run) {
					throw new Forbidden('Upload refused.');
				}
			}
			$file = $target->move($private);
			$detached = true;
			$internal = $file->getInternalPath();
			if ($file->getId() !== $this->id || $internal !== 'uploads/' . basename($private)
				|| $storage->getCache()->getId($internal) !== $this->id
				|| $storage->completeChunkedWrite($internal, $this->upload) !== $pending->size) {
				throw new Forbidden('Multipart assembly changed.');
			}
			$stream = $storage->fopen($internal, 'r');
			try {
				if (!is_resource($stream) || !$pending->validateObject($stream)) {
					throw new Forbidden('Could not verify complete multipart upload.');
				}
			} finally {
				if (is_resource($stream)) {
					fclose($stream);
				}
			}
			// Node::move takes its own exclusive lock. Check the final destination and
			// commit the reservation inside that lock, at the same-store rename.
			$mount = $view->getMount($private);
			$original = $mount->getStorage();
			if ($mount !== $view->getMount($dest) || $original !== $storage
				|| $mount->getInternalPath($dest) !== 'files/' . $relative || $root->nodeExists($dest)) {
				throw new Forbidden('The upload mount or destination changed.');
			}
			$guard = new S3Publication($storage, $internal, 'files/' . $relative, $this->id, $pending);
			$mount->wrapStorage(static fn () => $guard);
			try {
				if ($view->getMount($private)->getStorage() !== $guard || $view->getMount($dest)->getStorage() !== $guard) {
					throw new Forbidden('Cannot guard the final move.');
				}
				$root->get($private)->move($dest);
			} finally {
				$mount->wrapStorage(static fn ($path, $current) => $current === $guard ? $original : $current);
			}
			$detached = false;
			foreach ([Filesystem::signal_post_create, Filesystem::signal_post_write] as $signal) {
				\OC_Hook::emit(Filesystem::CLASSNAME, $signal, [Filesystem::signal_param_path => $hook]);
			}
			$view->putFileInfo($dest, $meta);
		} finally {
			if ($detached && $root->nodeExists($private) && ($left = $root->get($private))->getId() === $this->id) {
				$left->delete();
			}
		}
	}
}
