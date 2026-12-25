<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection;

use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;
use OCP\PreConditionNotMetException;
use RuntimeException;

final readonly class IncidentStore {
	private const TABLE = 'rp_incidents';

	public function __construct(private IDBConnection $db) {
	}

	public function held(string $uid, int $now): bool {
		$qb = $this->db->getQueryBuilder();
		$result = $qb->select('hold_until')->from(self::TABLE)
			->where($qb->expr()->eq('account', $qb->createNamedParameter(hash('sha256', $uid))))
			->executeQuery();
		$until = $result->fetchOne();
		$result->closeCursor();
		return (int)$until > $now;
	}

	public function uploadsRestricted(string $uid): bool {
		$qb = $this->db->getQueryBuilder();
		$result = $qb->select('uploads_restricted')->from(self::TABLE)
			->where($qb->expr()->eq('account', $qb->createNamedParameter(hash('sha256', $uid))))
			->executeQuery();
		$restricted = $result->fetchOne();
		$result->closeCursor();
		return (bool)$restricted;
	}

	/** @param array<string, list<string>> $changes Existing file identities by operation. */
	public function record(
		string $uid,
		?string $scopedPath,
		int $now,
		Policy $policy,
		array $changes,
		bool $ambiguous = false,
		bool $newUpload = false,
		?callable $candidate = null,
		?callable $verifyUpload = null,
		?string &$reservation = null,
	): Incident {
		$reservation = null;
		$account = hash('sha256', $uid);
		foreach ($changes as $operation => $files) {
			$changes[$operation] = array_map(static fn (string $id): string => $uid . "\0" . $id, $files);
		}
		// A competing DAV request may have added a file or already started a pause.
		for ($attempt = 0; $attempt < 8; ++$attempt) {
			$qb = $this->db->getQueryBuilder();
			$result = $qb->select('strikes', 'hold_until', 'expires_at', 'uploads_restricted', 'revision')->from(self::TABLE)
				->where($qb->expr()->eq('account', $qb->createNamedParameter($account)))
				->executeQuery();
			$row = $result->fetchAssociative();
			$result->closeCursor();
			$restricted = (bool)($row['uploads_restricted'] ?? false);
			$current = $row && (int)$row['expires_at'] > $now
				? Incident::restore($row['strikes'], (int)$row['hold_until'], $restricted)
				: new Incident(uploadsRestricted: $restricted);
			// A conflicting update invalidates the proof. Never re-read the request or replay an approval.
			$next = $current->observe($scopedPath, $now, $policy, $changes, $ambiguous, $newUpload, $candidate,
				$attempt === 0 ? $verifyUpload : null);
			if ($current === $next) {
				return $current;
			}

			$values = $this->values($next, $next->expiresAt($policy));
			if ($this->save($account, $row['revision'] ?? null, $values)) {
				if ($next->afterValidation !== null) {
					$reservation = $values['revision'];
				}
				return $next;
			}
		}
		throw new RuntimeException('Concurrent incident updates did not settle.');
	}

	/** Never retry a stale reservation or replace a new hold, restriction or concurrent activity. */
	public function confirm(string $uid, Incident $reserved, string $revision, Policy $policy, int $now): bool {
		$confirmed = $reserved->afterValidation;
		if ($confirmed === null || $confirmed->expiresAt($policy) <= $now) {
			return false;
		}
		return $this->save(hash('sha256', $uid), $revision, $this->values($confirmed, $confirmed->expiresAt($policy)));
	}

	private function save(string $account, ?string $revision, array $values): bool {
		if ($revision === null) {
			try {
				$this->db->setValues(self::TABLE, ['account' => $account], $values, ['revision' => 'absent']);
				return true;
			} catch (PreConditionNotMetException) {
				return false;
			}
		}

		// Avoid a failed INSERT on every update of an active window.
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE)
			->where($qb->expr()->eq('account', $qb->createNamedParameter($account)))
			->andWhere($qb->expr()->eq('revision', $qb->createNamedParameter($revision)));
		foreach ($values as $key => $value) {
			$type = is_int($value) ? IQueryBuilder::PARAM_INT : IQueryBuilder::PARAM_STR;
			$qb->set($key, $qb->createNamedParameter($value, $type));
		}
		return $qb->executeStatement() === 1;
	}

	public function setHold(string $uid, int $until): void {
		if ($until === 0) {
			$this->clear($uid);
			return;
		}
		$values = $this->values(new Incident(until: $until), $until);
		// A manual pause must not release an existing upload restriction.
		unset($values['uploads_restricted']);
		$this->db->setValues(self::TABLE, ['account' => hash('sha256', $uid)], $values);
	}

	public function clear(string $uid): void {
		$qb = $this->db->getQueryBuilder();
		$qb->delete(self::TABLE)
			->where($qb->expr()->eq('account', $qb->createNamedParameter(hash('sha256', $uid))))
			->executeStatement();
	}

	public function clearUploads(string $uid): void {
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE)
			->set('uploads_restricted', $qb->createNamedParameter(0, IQueryBuilder::PARAM_INT))
			->set('revision', $qb->createNamedParameter(bin2hex(random_bytes(16))))
			->where($qb->expr()->eq('account', $qb->createNamedParameter(hash('sha256', $uid))))
			->executeStatement();
	}

	public function expire(int $now): void {
		$qb = $this->db->getQueryBuilder();
		$qb->delete(self::TABLE)
			->where($qb->expr()->lte('expires_at', $qb->createNamedParameter($now, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('uploads_restricted', $qb->createNamedParameter(0, IQueryBuilder::PARAM_INT)))
			->executeStatement();

		// Drop expired fingerprints even when an administrator still needs to review the restriction.
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE)
			->set('hold_until', $qb->createNamedParameter(0, IQueryBuilder::PARAM_INT))
			->set('strikes', $qb->createNamedParameter((new Incident())->encode()))
			->set('expires_at', $qb->createNamedParameter(0, IQueryBuilder::PARAM_INT))
			->set('revision', $qb->createNamedParameter(bin2hex(random_bytes(16))))
			->where($qb->expr()->eq('uploads_restricted', $qb->createNamedParameter(1, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter(0, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lte('expires_at', $qb->createNamedParameter($now, IQueryBuilder::PARAM_INT)))
			->executeStatement();
	}

	private function values(Incident $incident, int $expires): array {
		return [
			'revision' => bin2hex(random_bytes(16)),
			'strikes' => $incident->encode(),
			'hold_until' => $incident->until,
			'uploads_restricted' => (int)$incident->uploadsRestricted,
			'expires_at' => $expires,
		];
	}
}
