# Ransomware protection

**Free, open source ransomware protection for Nextcloud 35 by [Nebulas Software](https://nebulas-software.com/).**

Block a suspicious upload or rename before it replaces a file. If several different
files match known ransomware naming patterns, temporarily pause changes from the
affected account while keeping files readable.

> **Development version** · The [request to take over maintenance](https://github.com/nextcloud/ransomware_protection/issues/144#issuecomment-8023286423)
> of the [original app](https://apps.nextcloud.com/apps/ransomware_protection) is pending.
> No signed Nebulas release is available in the Nextcloud App Store yet.

![Preview of the Nextcloud administrator settings with a sample ransomware rule match](docs/admin-settings.png)

## What the app checks

The app checks destination file names on authenticated Nextcloud Files WebDAV requests.
It covers uploads, overwrites, moves, copies, completed chunked uploads, individual
bulk upload entries and the legacy WebDAV endpoint. It does not rely on a specific
client's user-agent string.

| With the default settings | Result |
| --- | --- |
| An upload ends in `.akira` or a file is named `YOUR_FILES_ARE_LOCKED.txt` | The write is refused. Nextcloud notifies the user on the first match. |
| A client retries the same path | The file remains blocked. The retry adds no new strike. |
| Five distinct paths match within 30 minutes | The account's WebDAV writes and deletions pause for 60 minutes. Administrators and the user receive a notification. |
| A user downloads a file during a pause | Reading stays available. Other accounts can continue working. |

**Keep independent, tested backups.** File names alone cannot detect all ransomware.
The app does not scan file contents, inspect every child of a renamed folder, stop
direct storage changes, cover anonymous uploads or restore files. A file can be
damaged without changing its name. See [responding to an alert](SECURITY.md).

## Configure protection

Open **Administration settings → Ransomware protection**. Changes apply across the instance.

1. Choose **Block matches** to reject matching writes. To assess false positives first,
   choose **Monitor only**. Monitoring logs matches and allows changes, including during
   existing pauses. It does not count new strikes or send alerts.
2. Set the number of distinct matches, time window and pause length. Turning off automatic
   pauses keeps individual file blocking enabled. Existing pauses run until cleared or expired.
3. Under **Custom rules**, paste literal suffixes such as `.team.seal` or exact note names,
   one per line. Matching ignores case. Each list accepts up to 1,000 entries. Wildcards
   and administrator-supplied regular expressions are unsupported.
4. Use **Exclusions** to remove individual literal rules. Other indicators can still match.
   Common names such as `README.txt` and suffixes such as `.lock` and `.bin` are opt-in.
5. **Test a file name** against the unsaved settings, then **Save changes**. The preview
   runs on your Nextcloud server without uploading a file or recording a strike.

Users can see their protection status under **Personal settings → Security**.
Only administrators can lift a pause early. From the Nextcloud directory, replace
`alice` with the affected user ID and run the appropriate command as the web server user.

```sh
# Pause changes for the configured duration
php occ ransomware_protection:block alice

# Clear the pause and recent matches after investigating
php occ ransomware_protection:block alice --clear
```

### Privacy and upgrades

The app has no subscription, analytics or remote rule service. It stores short-lived
account and path fingerprints with timestamps. An hourly Nextcloud job removes expired
records. Alerts omit file names and paths. Administrator alerts identify the account.
Normal server logs and notification delivery follow your Nextcloud settings.

The app retains the ID `ransomware_protection`. Do not install two copies. The first
load reads compatible 1.x literal additions and exclusions. The settings page warns
about entries that require manual review. Original keys stay intact. Review older
regular expressions, ambiguous names and client policies before rollout. Old personal
pauses and strike histories are not imported.

## Test a build

Use a disposable Nextcloud 35 instance. The package builder needs a Git checkout
and Python 3.11 or newer. Run these commands from the repository root.

```sh
python3 scripts/package.py
tar -xzf build/ransomware_protection-2.0.0-unsigned.tar.gz -C /path/to/nextcloud/apps
php /path/to/nextcloud/occ app:enable ransomware_protection
```

### Development checks

CI runs PHP 8.3, 8.4 and 8.5. Install PHPUnit 12 and the PHP extensions required by
Nextcloud, including mbstring and SQLite. The integration test downloads a
checksum-verified Nextcloud 35.0.4 release, installs the packaged app in a temporary
directory and tests real HTTP requests on loopback.

```sh
phpunit
python3 tests/package_test.py
python3 tests/Integration/nextcloud.py
```

See [rule maintenance and credits](NOTICE.md), [release signing](docs/releasing.md)
and [private security reporting](SECURITY.md). For ordinary bugs or feature requests,
[open an issue](https://github.com/nebulas-software/nextcloud-ransomware-protection/issues).

© 2026 Nebulas Software and the [original contributors](NOTICE.md).
Licensed under [AGPL-3.0-or-later](COPYING).
