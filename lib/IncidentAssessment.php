<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\Files\Config\IUserMountCache;
use OCP\Files\File;
use OCP\Files\Folder;
use OCP\Files\NotFoundException;
use OCP\Files\IRootFolder;
use OCP\IDBConnection;
use OCP\IGroupManager;
use OCP\IUser;
use Throwable;

final readonly class IncidentAssessment {
	public function __construct(
		private IDBConnection $db,
		private IRootFolder $root,
		private IUserMountCache $mounts,
		private IGroupManager $groups,
		private S3Samples $samples = new S3Samples(),
	) {
	}

	/** @return array{index: string, digest: string, before: ?string}|null */
	public static function fingerprint(string $uid, string $destination, ?File $existing): ?array {
		try {
			$tag = $existing?->getEtag();
		} catch (Throwable) {
			return null;
		}
		if ($existing !== null && ($tag === null || $tag === '')) {
			return null;
		}
		return [
			// Match Nextcloud's (storage, path_hash) index, then verify the account-scoped digest.
			'index' => md5('files/' . $destination),
			'digest' => hash('sha256', $uid . "\0" . $destination),
			'before' => $tag === null ? null : hash('sha256', (string)$tag),
		];
	}

	/**
	 * @param array{samples: array, consistent: bool} $report
	 * @return array{content: string, history: string, verdict: string, resemblance?: string}
	 */
	public function assess(IUser $user, string $signal, array $report, string $destination, int $now): array {
		$storage = $this->homeStorage($user);
		$review = $signal === 'uploads' && $storage !== null ? new UploadReview() : null;
		$result = $this->evaluate($user, $signal, $report, $destination, $now, $storage, null, $example, $review);
		// Only the post-decision administrator report reaches this code. Never alter the verdict.
		if ($review !== null && $result['history'] === 'both' && $result['verdict'] !== 'possible_encryption'
			&& ($row = $review->reference()) !== null) {
			try {
				$file = $this->accountFile($user, $storage, $row);
				if ($file !== null && $file->getSize() === (int)$row['size'] && $file->getUploadTime() > 0
					&& max($file->getUploadTime(), $file->getMtime()) < $now - 86400) {
					$this->inspect($file, strtolower(pathinfo($file->getName(), PATHINFO_EXTENSION)), null, $review);
					if (($match = $review->result()) !== null) {
						$result['resemblance'] = $match;
					}
				}
			} catch (Throwable) {
				// A stale history row must not hide an existing warning.
			}
		}
		return $result;
	}

	private function evaluate(
		IUser $user, string $signal, array $report, string $destination, int $now,
		?int $storage, ?PendingUpload $pending, ?array &$example, ?UploadReview $review = null,
	): array {
		$extension = strtolower(pathinfo($destination, PATHINFO_EXTENSION));
		$extensions = [$extension];
		$content = [];
		if ($pending !== null && $this->history($user, $storage, $extension, $now - 86400, $example, null, $pending->size) !== 'both') {
			return ['content' => 'unknown', 'history' => 'unknown', 'verdict' => 'inconclusive'];
		}
		foreach (array_slice($report['samples'], 0, 2) as $sample) {
			try {
				$file = $storage === null ? null : $this->resolve($user, $storage, $sample);
				if ($file === null) {
					$content[] = 'unknown';
					continue;
				}
				$type = strtolower(pathinfo($file->getName(), PATHINFO_EXTENSION));
				$extensions[] = $type;
				$content[] = $this->inspect($file, $type, $pending, $review);
			} catch (Throwable) {
				// A file may disappear or become unreadable while the incident is being recorded.
				$content[] = 'unknown';
			}
		}

		$history = 'unknown';
		try {
			if ($extension !== '' && count(array_unique($extensions)) === 1
				&& ($pending === null || ($content === ['text', 'text'] && $pending->canMatch($extension)))) {
				$history = $pending !== null ? 'both' : $this->history($user, $storage, $extension, $now - 86400, $example, $review, $pending?->size);
			}
		} catch (Throwable) {
			// A group backend outage must not suppress available content evidence.
		}
		return [
			'content' => self::summarize($content),
			'history' => $history,
			'verdict' => self::classify($signal, $content, $history, $report['consistent']),
		];
	}

	/** Check buffered bytes or prepare a complete streaming validator. A profile alone cannot approve a write. */
	public function verifyUpload(IUser $user, array $samples, string $destination, PendingUpload $pending, int $now): bool {
		$uid = $user->getUID();
		if (($pending->owner !== null && $pending->owner !== $uid) || count($samples) !== 2
			|| preg_match('~(?:^|/)\.{0,2}(?:/|$)|[\\\\\x00]~', $destination)) {
			return false;
		}
		$storage = $this->homeStorage($user);
		if ($storage === null) {
			return false;
		}
		$extension = strtolower(pathinfo($destination, PATHINFO_EXTENSION));
		$cutoff = $now - 86400;
		$report = ['samples' => $samples, 'consistent' => true];
		$result = $this->evaluate($user, 'uploads', $report, $destination, $now, $storage, $pending, $example);
		if ($result['verdict'] !== 'likely_routine') {
			return false;
		}

		// Prefer a same-size reference for existing exact copies. Reuse the account sample
		// for different lengths without another query or opening any peer files.
		$reference = $this->reference($user, $storage, $extension, $pending->size, $cutoff, $example);
		if ($reference === null) {
			return false;
		}
		$size = $reference->getSize();
		$stream = is_int($size) ? $this->samples->open($reference, $size) : null;
		if (!is_resource($stream) && !is_array($stream)) {
			return false;
		}
		try {
			if (!$pending->matchReference($stream, $size, $extension)) {
				return false;
			}
		} finally {
			if (is_resource($stream)) {
				fclose($stream);
			}
		}

		// Check the destination before allowing staging. Never authorize a replacement or a share.
		$home = $this->root->getUserFolder($uid);
		$dir = dirname($destination);
		$parent = $dir === '.' ? $home : $home->get($dir);
		if (!$parent instanceof Folder || $parent->getMountPoint()->getNumericStorageId() !== $storage
			|| ($parent->getStorage()->isLocal()
				? ($pending->streaming() && !$parent->getStorage()->needsPartFile())
				: (!S3Samples::home($parent->getStorage(), $uid) || !$pending->prepareS3()))
			|| $parent->getInternalPath() !== dirname('files/' . $destination)) {
			return false;
		}
		try {
			$home->get($destination);
			return false;
		} catch (NotFoundException) {
			return true;
		}
	}

	private function reference(IUser $user, int $storage, string $extension, int $size, int $cutoff, ?array $example): ?File {
		// Use the (storage, size, fileid) index. Never search the full tree or open peer files.
		$qb = $this->db->getQueryBuilder();
		$result = $qb->select('f.fileid', 'f.path', 'f.mtime', 'f.size', 'e.upload_time')->from('filecache', 'f')
			->leftJoin('f', 'filecache_extended', 'e', $qb->expr()->eq('f.fileid', 'e.fileid'))
			->where($qb->expr()->eq('f.storage', $qb->createNamedParameter($storage, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('f.size', $qb->createNamedParameter($size, IQueryBuilder::PARAM_INT)))
			->orderBy('f.fileid')->setMaxResults(8)->executeQuery();
		$rows = $result->fetchAllAssociative();
		$result->closeCursor();
		if ($example !== null) {
			$rows[] = $example;
		}
		foreach ($rows as $row) {
			$name = basename($row['path']);
			if (!str_starts_with($row['path'], 'files/') || substr_count($name, '.') !== 1
				|| strtolower(pathinfo($name, PATHINFO_EXTENSION)) !== $extension
				|| (int)$row['upload_time'] <= 0 || max((int)$row['upload_time'], (int)$row['mtime']) >= $cutoff) {
				continue;
			}
			$file = $this->accountFile($user, $storage, $row);
			if ($file !== null && $file->getSize() === (int)$row['size'] && $file->getUploadTime() > 0
				&& max($file->getUploadTime(), $file->getMtime()) < $cutoff) {
				return $file;
			}
		}
		return null;
	}

	/** @param list<string> $content Independent results for the earlier files. */
	public static function classify(string $signal, array $content, string $history, bool $consistent): string {
		if (in_array('unexpected', $content, true)
			|| ($history === 'absent' && in_array('opaque', $content, true))) {
			return 'possible_encryption';
		}
		if ($signal === 'uploads' && $consistent && $history === 'both' && $content === ['text', 'text']) {
			return 'likely_routine';
		}
		return 'inconclusive';
	}

	public static function summarize(array $content): string {
		if (in_array('unexpected', $content, true)) {
			return 'unexpected';
		}
		if (in_array('opaque', $content, true)) {
			return 'opaque';
		}
		return $content && !in_array('unknown', $content, true) ? 'recognizable' : 'unknown';
	}

	private function homeStorage(IUser $user): ?int {
		return $this->mounts->getMountAtPath($user, '/' . $user->getUID() . '/')?->getStorageId();
	}

	private function resolve(IUser $user, int $storage, array $sample): ?File {
		$qb = $this->db->getQueryBuilder();
		$result = $qb->select('path', 'fileid')->from('filecache')
			->where($qb->expr()->eq('storage', $qb->createNamedParameter($storage, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('path_hash', $qb->createNamedParameter($sample['index'])))
			->setMaxResults(1)->executeQuery();
		$row = $result->fetchAssociative();
		$result->closeCursor();
		if (!$row || !str_starts_with($row['path'], 'files/')) {
			return null;
		}
		$path = substr($row['path'], 6);
		$uid = $user->getUID();
		if (hash('sha256', $uid . "\0" . $path) !== $sample['digest']) {
			return null;
		}
		$file = $this->accountFile($user, $storage, $row);
		return $file !== null && hash('sha256', (string)$file->getEtag()) !== $sample['before'] ? $file : null;
	}

	private function accountFile(IUser $user, int $storage, array $row): ?File {
		$file = $this->root->getUserFolder($user->getUID())->get(substr($row['path'], 6));
		if (!$file instanceof File || $file->getId() !== (int)$row['fileid'] || $file->getInternalPath() !== $row['path']
			|| $file->getMountPoint()->getNumericStorageId() !== $storage
			|| !$file->isReadable() || $file->isEncrypted()
			|| (!$file->getStorage()->isLocal() && !S3Samples::home($file->getStorage(), $user->getUID()))) {
			return null;
		}
		return $file;
	}

	private function inspect(File $file, string $type, ?PendingUpload $pending, ?UploadReview $review): string {
		$size = $file->getSize();
		if (!is_int($size) || $size < ($review === null && $pending === null ? ContentSample::MIN_SIZE : 1)) {
			return 'unknown';
		}
		$stream = $this->samples->open($file, $size);
		if (!is_resource($stream) && !is_array($stream)) {
			return 'unknown';
		}
		try {
			if ($review !== null) {
				return $review->observe($stream, $size, $type);
			}
			return $pending !== null ? $pending->inspectEarlier($stream, $size, $type)
				: ContentSample::inspectFile($stream, $size, $type);
		} finally {
			if (is_resource($stream)) {
				fclose($stream);
			}
		}
	}

	private function history(IUser $user, ?int $storage, string $extension, int $cutoff, ?array &$example, ?UploadReview $review, ?int $targetSize): string {
		$own = $storage === null ? 'unknown' : self::compare($this->population($storage, true), $extension, $cutoff, $example, $review, $targetSize);
		$seen = [$user->getUID() => $own];
		$groups = array_diff(array_unique($this->groups->getUserGroupIds($user)), ['admin']);
		sort($groups, SORT_STRING);
		foreach (array_slice($groups, 0, 2) as $gid) {
			$members = $this->groups->get($gid)?->searchUsers('', 3) ?? [];
			$peers = [];
			foreach (array_slice($members, 0, 3) as $peer) {
				$uid = $peer->getUID();
				if ($uid === $user->getUID()) {
					continue;
				}
				if (!isset($seen[$uid])) {
					$id = $this->homeStorage($peer);
					$seen[$uid] = $id === null ? 'unknown' : self::compare($this->population($id), $extension, $cutoff);
				}
				$peers[$uid] = $seen[$uid];
				if (count($peers) === 2) {
					break;
				}
			}
			// Two independent peers in the same group must agree. Never pool unrelated groups.
			if (array_values($peers) === ['common', 'common']) {
				return $own === 'common' ? 'both' : 'group';
			}
		}
		return $own === 'common' ? 'account' : $own;
	}

	private function population(int $storage, bool $own = false): iterable {
		// Traverse a fixed prefix of the (storage, path_hash) index. Apply all filters
		// after LIMIT so even an empty or very sparse history has bounded work.
		$qb = $this->db->getQueryBuilder();
		$qb->select('f.path', 'f.mtime', 'e.upload_time', 'm.mimetype');
		if ($own) {
			$qb->addSelect('f.size', 'f.fileid');
		}
		$result = $qb->from('filecache', 'f')
			->leftJoin('f', 'filecache_extended', 'e', $qb->expr()->eq('f.fileid', 'e.fileid'))
			->leftJoin('f', 'mimetypes', 'm', $qb->expr()->eq('f.mimetype', 'm.id'))
			->where($qb->expr()->eq('f.storage', $qb->createNamedParameter($storage, IQueryBuilder::PARAM_INT)))
			->orderBy('f.path_hash')->setMaxResults(96)->executeQuery();
		try {
			yield from $result->iterateAssociative();
		} finally {
			$result->closeCursor();
		}
	}

	public static function compare(iterable $rows, string $extension, int $cutoff, ?array &$example = null, ?UploadReview $review = null, ?int $targetSize = null): string {
		$example = null;
		$total = $matches = 0;
		foreach ($rows as $row) {
			if (!str_starts_with($row['path'], 'files/') || $row['mimetype'] === 'httpd/unix-directory'
				|| (int)$row['upload_time'] <= 0 || max((int)$row['upload_time'], (int)$row['mtime']) >= $cutoff) {
				continue;
			}
			++$total;
			if (strtolower(pathinfo($row['path'], PATHINFO_EXTENSION)) === $extension) {
				++$matches;
				$review?->consider($row);
				// Only the account query selects file IDs and sizes.
				// Keep just the nearest eligible size, without sorting or opening more files.
				if (isset($row['fileid'], $row['size']) && (int)$row['size'] > 0
					&& ($example === null || ($targetSize !== null
						&& abs($targetSize - (int)$row['size']) < abs($targetSize - (int)$example['size'])))
					&& substr_count(basename($row['path']), '.') === 1) {
					$example = $row;
				}
			}
		}
		if ($total < 12) {
			return 'unknown';
		}
		return $matches >= 3 ? 'common' : ($matches === 0 ? 'absent' : 'unknown');
	}
}
