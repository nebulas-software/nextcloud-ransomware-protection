# Ransomware protection

**A free, open source app for Nextcloud by [Nebulas Software](https://nebulas-software.com/).**

This project is developing a Nextcloud 35 successor to the [original app](https://github.com/nextcloud/ransomware_protection).
It checks file names for ransomware-associated suffixes and ransom notes. The rules run
locally. They cannot identify every incident. Keep independent, tested backups.

**Development status** · The [maintainership request](https://github.com/nextcloud/ransomware_protection/issues/144#issuecomment-8023286423)
is pending. There is no signed Nebulas release in the Nextcloud App Store yet.

## Development

Run `phpunit` from this directory with PHP 8.3–8.5, mbstring and PHPUnit 12.
See [rule provenance and maintenance](NOTICE.md) before contributing indicators.

© 2026 Nebulas Software and the [original contributors](NOTICE.md).
Licensed under [AGPL-3.0-or-later](COPYING).
