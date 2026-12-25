<?php

declare(strict_types=1);

// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later

namespace OCA\RansomwareProtection\Command;

use OCA\RansomwareProtection\Configuration;
use OCA\RansomwareProtection\IncidentStore;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IUserManager;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class Block extends Command {
	public function __construct(
		private readonly IUserManager $users,
		private readonly Configuration $config,
		private readonly IncidentStore $incidents,
		private readonly ITimeFactory $clock,
	) {
		parent::__construct();
	}

	protected function configure(): void {
		$this->setName('ransomware_protection:block')
			->setDescription('Pause WebDAV file changes for one user for the configured duration')
			->addArgument('user-id', InputArgument::REQUIRED, 'User ID')
			->addOption('clear', null, InputOption::VALUE_NONE, 'Clear all restrictions, recent matches and activity')
			->addOption('clear-uploads', null, InputOption::VALUE_NONE, 'Clear only the restriction on new uploads with ambiguous extensions');
	}

	protected function execute(InputInterface $input, OutputInterface $output): int {
		$user = $this->users->get($input->getArgument('user-id'));
		if ($user === null) {
			$output->writeln('<error>Unknown user ID.</error>');
			return self::INVALID;
		}
		$clear = $input->getOption('clear');
		if ($input->getOption('clear-uploads')) {
			if ($clear) {
				$output->writeln('<error>Choose either --clear or --clear-uploads.</error>');
				return self::INVALID;
			}
			$this->incidents->clearUploads($user->getUID());
			$output->writeln('Restriction on new uploads with ambiguous extensions cleared.');
			return self::SUCCESS;
		}
		$policy = $this->config->get();
		if (!$clear && $policy->mode !== 'block') {
			$output->writeln('<error>Monitor mode does not enforce pauses.</error>');
			return self::FAILURE;
		}
		$until = $clear ? 0 : $this->clock->getTime() + 60 * $policy->holdMinutes;
		$this->incidents->setHold($user->getUID(), $until);
		$output->writeln($clear ? 'Restrictions, matches and activity cleared.' : 'WebDAV file changes paused until ' . gmdate('c', $until));
		return self::SUCCESS;
	}
}
