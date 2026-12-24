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

	/** @param array<string, list<string>> $changes Existing file identities by operation. */
	public function record(string $uid, ?string $path, int $now, Policy $policy, array $changes): Incident {
		$account = hash('sha256', $uid);
		$match = $path === null ? null : $uid . "\0" . $path;
		foreach ($changes as $operation => $files) {
			$changes[$operation] = array_map(static fn (string $id): string => $uid . "\0" . $id, $files);
		}
		// A competing DAV request may have added a file or already started a pause.
		for ($attempt = 0; $attempt < 8; ++$attempt) {
			$qb = $this->db->getQueryBuilder();
			$result = $qb->select('strikes', 'hold_until', 'expires_at', 'revision')->from(self::TABLE)
				->where($qb->expr()->eq('account', $qb->createNamedParameter($account)))
				->executeQuery();
			$row = $result->fetchAssociative();
			$result->closeCursor();
			$current = $row && (int)$row['expires_at'] > $now
				? Incident::restore($row['strikes'], (int)$row['hold_until'])
				: new Incident();
			$next = $current->observe($match, $now, $policy, $changes);
			if ($current === $next) {
				return $current;
			}

			$values = $this->values($next, $next->expiresAt($policy));
			if ($this->save($account, $row['revision'] ?? null, $values)) {
				return $next;
			}
		}
		throw new RuntimeException('Concurrent incident updates did not settle.');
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
			'strikes' => $incident->encode(),
			'hold_until' => $incident->until,
			'expires_at' => $expires,
		];
	}
}
