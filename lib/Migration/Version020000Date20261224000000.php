<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Schema\ColumnType;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

final class Version020000Date20261224000000 extends SimpleMigrationStep {
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();
		if ($schema->hasTable('rp_incidents')) {
			return null;
		}
		$table = $schema->createTable('rp_incidents');
		$table->addColumn('account', ColumnType::String, ['length' => 64, 'notnull' => true]);
		$table->addColumn('revision', ColumnType::String, ['length' => 32, 'notnull' => true]);
		$table->addColumn('strikes', ColumnType::Text, ['notnull' => true]);
		$table->addColumn('hold_until', ColumnType::Bigint, ['notnull' => true]);
		$table->addColumn('expires_at', ColumnType::Bigint, ['notnull' => true]);
		$table->setPrimaryKey(['account']);
		$table->addIndex(['expires_at'], 'rp_expiry');
		return $schema;
	}
}
