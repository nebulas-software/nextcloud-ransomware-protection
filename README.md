# Ransomware protection

**Free, open source ransomware protection for Nextcloud 35 by [Nebulas Software](https://nebulas-software.com/).**

Detect bursts of overwrites, deletions and renames even when file names and extensions
look ordinary. Stop repeated uploads with ambiguous extensions across sync retries
while ordinary uploads continue. Nextcloud alerts administrators and keeps files readable.

> **Development version** · The [request to take over maintenance](https://github.com/nextcloud/ransomware_protection/issues/144#issuecomment-8023286423)
> of the [original app](https://apps.nextcloud.com/apps/ransomware_protection) is pending.
> No signed Nebulas release is available in the Nextcloud App Store yet.

[Read the manual](https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/) ·
[Configure protection](https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/#configure) ·
[Respond to a sync pause](https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/#respond)

![Nextcloud settings showing 22 allowed names, two ambiguous paths per user in 30 minutes and a 50-file limit per activity](docs/admin-settings.png)

## What the app checks

The app checks authenticated Nextcloud Files WebDAV requests, including the legacy
endpoint, completed chunked uploads and individual bulk upload entries. It checks
destination names against ransomware rules and tracks file activity separately for
each account across clients.

| With the default settings | Result |
| --- | --- |
| A user overwrites, deletes or renames 50 distinct files within five minutes | The 50th change of that kind is refused. Changes pause for 60 minutes and the user and administrators receive alerts. |
| A user repeatedly saves one document | The document counts once in the overwrite window. Each edit refreshes its timestamp. |
| A user uploads new files or copies files to new destinations | These do not count as overwrites. File name rules still apply. |
| A project contains `composer.lock`, `Cargo.lock` or `yarn.lock` | These exact names skip file name checks. They still count toward activity limits and respect active pauses. |
| A user writes three other distinct paths ending in `.lock` in 30 minutes, with the `.lock` rule enabled | The first two are allowed. The third is refused. The allowance is shared across enabled ambiguous suffixes. |
| An upload ends in `.akira` or a file is named `YOUR_FILES_ARE_LOCKED.txt` | The first write is refused. Nextcloud notifies the user on the first block. |
| A client retries the same new path | The path counts once. Retries refresh its upload timestamp. |
| A user attempts five distinct new uploads with enabled ambiguous extensions within 30 minutes | The first two count toward the five. The fifth triggers an alert and restricts this user's new ambiguous uploads until an administrator clears the restriction. Ordinary uploads and allowed names can continue. |
| Five other or mixed name matches reach the limit within 30 minutes | The fifth write is refused. Changes pause for 60 minutes. Administrators and the user receive a notification. |
| A user downloads a file during a pause | Reading stays available. Other accounts can continue working. |

For example, if a client syncs 100 new `.lock` files with that rule enabled, the first
two can reach storage. The third and fourth are refused. The fifth triggers the
restriction. Retrying the remaining 98 after an hour or a week still fails. A batch
of photos and exact allowed names such as `composer.lock` can still sync. For a
legitimate import, review the files and add only the necessary exact names to
**Allowed file names**. Batches that stay below the detection threshold in every
rolling window can go undetected.

Each activity has its own rolling window. For example, 30 overwrites and 20 deletions
stay below both default limits. A move counts the source as a rename. If it replaces
an existing file, it also counts the destination as an overwrite. Replacing a file by
copy, chunk assembly or bulk upload also counts as an overwrite. File name exclusions
have no effect on activity checks.

The app identifies files by Nextcloud file ID, falling back to the path when an ID is
unavailable. File name rules skip folder names. Renaming a folder still counts once
toward the rename limit. When deleting or replacing a folder, the
app checks up to 250 entries from Nextcloud's recent file index under that folder.
That count can be incomplete on storage with a partial or outdated index.

**Keep independent, tested backups.** These checks count attempts before the server
changes files. Even a request that later fails can count. Earlier changes and requests
already in progress can affect files. This app cannot detect every attack, scan file
contents, protect direct storage writes or anonymous uploads, or restore damaged files.
See [responding to an alert](SECURITY.md).

## Configure protection

Open **Administration settings → Ransomware protection**. Changes apply across the instance.

1. Choose **Block matches** to enforce the limits. Use **Monitor only** to assess normal
   batch jobs first. Monitoring allows changes even during a pause or restriction,
   logs matches and can alert administrators once per activity window. Switching
   back to blocking enforces existing restrictions again. Monitored uploads and edits
   do not count toward new restrictions or pauses in blocking mode.
2. Under **File activity per user**, set each count to 1–250 files and each window to
   1–1,440 minutes. Set a count to 0 to disable that check. Large imports, cleanups
   and reorganizations can trigger a limit if they change existing files.
3. Choose a shared pause duration of 1–1,440 minutes and who receives notifications.
   **Detect repeated name matches** uses the same limit (1–100 distinct paths) and
   name match window (1–1,440 minutes) for new ambiguous uploads and other matches.
   Turning it off prevents new upload restrictions and name-based pauses. Existing
   restrictions, single-name rules and separate file activity limits still apply.
4. Under **Custom rules**, paste literal suffixes such as `.team.seal` or exact note names,
   one per line. Matching ignores case. Each list accepts up to 1,000 entries. Wildcards
   and administrator-supplied regular expressions are unsupported.
5. Use **Exclusions** to remove individual literal rules. Other indicators can still match.
   Common names such as `README.txt` and suffixes such as `.lock` and `.bin` are opt-in.
6. Review **Allowed file names**. The 22 defaults cover dependency lockfiles. Each
   entry matches the complete name, ignoring case, in any folder. For example,
   `composer.lock.CRAB` still triggers the GandCrab rule. Remove an entry to apply
   the normal file name checks to it again.
7. Under **File name limits per user**, choose how many distinct paths with
   [ambiguous suffixes](resources/common-extensions.txt) may pass within the name
   match window. This applies when a common rule is enabled, including by a custom
   or imported rule. Set the allowance to 0 for immediate blocking. Ransom notes
   and specific ransomware indicators always take priority over ambiguous suffixes.
   A permitted write can still be harmful. Review the allowance before deployment.
8. **Test a file name** against the unsaved rules, then **Save changes**. The preview
   checks names only. It neither uploads a file nor records activity.

Users can see their protection status under **Personal settings → Security**.
Only administrators can release restricted uploads or lift a pause early. From the Nextcloud directory, replace
`alice` with the affected user ID and run the appropriate command as the web server user.

```sh
# Pause changes for the configured duration
php occ ransomware_protection:block alice

# Release only new ambiguous uploads after investigating. Other limits still apply.
php occ ransomware_protection:block alice --clear-uploads

# Clear all restrictions, recent name matches and activity windows after investigating
php occ ransomware_protection:block alice --clear
```

### Privacy and upgrades

The app has no subscription, analytics or remote rule service. It stores file ID and
path fingerprints with timestamps. An hourly Nextcloud job removes expired activity.
For restricted uploads the account fingerprint and restriction flag persist until
administrator release or account deletion. Administrator activity alerts identify the account, operation, limit,
window and any pause duration. Alerts omit file names and paths.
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
tar -xzf build/ransomware_protection-2.2.0-unsigned.tar.gz -C /path/to/nextcloud/apps
php /path/to/nextcloud/occ app:enable ransomware_protection
```

After an upgrade, check the web interface as well as `occ`. If PHP-FPM has
`opcache.validate_timestamps=0`, refresh the app’s cached PHP files on each web
server using your deployment procedure. With the default settings, use
**Test a file name** to confirm that `composer.lock` is allowed and
`report.docx.akira` would be blocked. Verify both with a disposable WebDAV account.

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
