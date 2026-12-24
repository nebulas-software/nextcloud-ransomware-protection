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

	/** Return the changed window, or null for retries of the same file. */
	public function record(string $uid, string $path, int $now, Policy $policy): ?Incident {
		$account = hash('sha256', $uid);
		// Parallel DAV requests must not overwrite another request's strike or extend a hold.
		for ($attempt = 0; $attempt < 8; ++$attempt) {
			$qb = $this->db->getQueryBuilder();
			$result = $qb->select('strikes', 'hold_until', 'expires_at', 'revision')->from(self::TABLE)
				->where($qb->expr()->eq('account', $qb->createNamedParameter($account)))
				->executeQuery();
			$row = $result->fetchAssociative();
			$result->closeCursor();
			$current = $row && (int)$row['expires_at'] > $now
				? new Incident(json_decode($row['strikes'], true, flags: JSON_THROW_ON_ERROR), (int)$row['hold_until'])
				: new Incident();
			$next = $current->observe($uid . "\0" . $path, $now, $policy);
			if ($current === $next) {
				return null;
			}

			$expires = $next->until ?: $now + 60 * $policy->windowMinutes;
			try {
				$this->db->setValues(self::TABLE, ['account' => $account],
					$this->values($next, $expires), ['revision' => $row['revision'] ?? 'absent']);
				return $next;
			} catch (PreConditionNotMetException) {
				continue;
			}
		}
		throw new RuntimeException('Concurrent incident updates did not settle.');
	}

	public function setHold(string $uid, int $until): void {
		$this->db->setValues(self::TABLE, ['account' => hash('sha256', $uid)],
			$this->values(new Incident(until: $until), $until));
	}

	public function expire(int $now): void {
		$qb = $this->db->getQueryBuilder();
		$qb->delete(self::TABLE)
			->where($qb->expr()->lte('expires_at', $qb->createNamedParameter($now, IQueryBuilder::PARAM_INT)))
			->executeStatement();
	}

	private function values(Incident $incident, int $expires): array {
		return [
			'revision' => bin2hex(random_bytes(16)),
			'strikes' => json_encode($incident->strikes, JSON_THROW_ON_ERROR),
			'hold_until' => $incident->until,
			'expires_at' => $expires,
		];
	}
}
