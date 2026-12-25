# Ransomware protection

**Free, open source ransomware protection for Nextcloud 35 by [Nebulas Software](https://nebulas-software.com/).**

Detect bursts of overwrites, deletions and renames even when file names and extensions
look ordinary. Stop repeated uploads with ambiguous extensions across sync retries
while ordinary uploads continue. Nextcloud alerts administrators and keeps files readable.

> **Development version** Â· The [request to take over maintenance](https://github.com/nextcloud/ransomware_protection/issues/144#issuecomment-8023286423)
> of the [original app](https://apps.nextcloud.com/apps/ransomware_protection) is pending.
> No signed Nebulas release is available in the Nextcloud App Store yet.

[Read the manual](https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/) Â·
[Configure protection](https://nebulas-software.com/en/docs/nextcloud-ransomware-protection/#configure) Â·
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
| A user writes three other distinct paths ending in `.lock` in 30 minutes, with the `.lock` rule enabled | The first two are allowed. The third requires content verification. The allowance is shared across enabled ambiguous suffixes. |
| An upload ends in `.akira` or a file is named `YOUR_FILES_ARE_LOCKED.txt` | The first write is refused. Nextcloud notifies the user on the first block. |
| A client retries the same new path | The path counts once. Retries refresh its upload timestamp. |
| A user attempts five distinct new uploads with enabled ambiguous extensions within 30 minutes | The first two count toward the five. The fifth triggers an alert and restricts this user's new ambiguous uploads until an administrator clears the restriction. Ordinary uploads and allowed names can continue. |
| Five other or mixed name matches reach the limit within 30 minutes | The fifth write is refused. Changes pause for 60 minutes. Administrators and the user receive a notification. |
| A user downloads a file during a pause | Reading stays available. Other accounts can continue working. |

For example, if a client syncs 100 new `.lock` files with that rule enabled, the first
two can reach storage. The third and fourth require content verification.
The fifth triggers the restriction even if both copies were verified.
Retrying new ambiguous uploads after an hour or a week still fails. A batch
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
already in progress can affect files. This app cannot detect every attack, protect
direct storage writes or anonymous uploads, or restore damaged files.
See [responding to an alert](SECURITY.md).

## Configure protection

Open **Administration settings â†’ Ransomware protection**. Changes apply across the instance.

1. Choose **Block matches** to enforce the limits. Use **Monitor only** to assess normal
   batch jobs first. Monitoring allows changes even during a pause or restriction,
   logs matches and can alert administrators once per activity window. Switching
   back to blocking enforces existing restrictions again. Monitored uploads and edits
   do not count toward new restrictions or pauses in blocking mode.
2. Under **File activity per user**, set each count to 1â€“250 files and each window to
   1â€“1,440 minutes. Set a count to 0 to disable that check. Large imports, cleanups
   and reorganizations can trigger a limit if they change existing files.
3. Choose a shared pause duration of 1â€“1,440 minutes and who receives notifications.
   **Detect repeated name matches** uses the same limit (1â€“100 distinct paths) and
   name match window (1â€“1,440 minutes) for new ambiguous uploads and other matches.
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

Users can see their protection status under **Personal settings â†’ Security**.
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

### Automatic classification

Profiling is on by default for new installations and older policies without a saved
preference. A saved opt-out stays in effect. To disable it, clear **Profile
activity and verify new structured files and exact copies** under **Pause and
notifications**. Administrator notifications are controlled separately.

#### When a new file can pass

After the per-user allowance runs out, the app can accept up to two additional
new files per name window across direct WebDAV PUTs, chunk assemblies
and bulk upload parts combined. The account must have at least two permitted
paths and a consistent text upload profile. The two earlier files must look like
text and the extension must be common for the user and two peers in one group.
Any recent refusal or concurrent tracked change rules out the exception.

Every enabled ambiguous suffix is eligible for a complete content check on a
new, length-delimited upload to local or primary S3 home storage. The app compares one older
account file of the same extension, uploaded and last modified more than a day
ago. The extension, a familiar header or samples alone cannot approve a write.
The following validators are available.

- **Numeric tables of any size.** The same header must occur in both earlier
  uploads and the older account file. The app requires 3–16 unique ASCII
  column names separated by commas, semicolons or tabs, and at least three
  newline-terminated data rows. Each row must have exactly the expected number
  of signed or unsigned decimal values, with at most ten integer digits and
  eight fractional digits. Quoted cells, formulas and free text do not qualify.
  For example, new measurements in a `.xyz` file can qualify even when the
  row count and every measurement differ.
- **Small structured files.** For flat JSON or one-field-per-line manifests,
  the historical file, both earlier uploads and the new upload must fit within
  6 KiB and share the same structure. The app accepts key-value records
  using `=`, `==` or `:`. It checks 3–128 distinct fields with simple ASCII
  names and values. Field names, order, separators, quoting and fixed text
  must agree. Only bounded integers, booleans and dotted numeric versions
  with the same number of components can vary. Spacing and file size may
  change. For example, a dependency can move from `library==1.2.3` to
  `library==12.2.4`. Adding a field or changing free text does not qualify.
- **Exact copies.** For recognized text extensions, a complete byte match with
  an older account text file of 192–6,144 bytes can still qualify when the two
  earlier uploads contain recognizable text.

#### How transfers are checked

- **Direct PUT to local storage.** Up to 6 KiB, the app verifies the full upload in memory and
  forwards exactly those bytes. For larger tables, it checks each row while
  Nextcloud writes its temporary part file.
- **Chunked upload to local storage.** One final MOVE from the authenticated user's `.file`
  counts as a single file. Individual chunks earn no approval. For a profile
  exception the app requires `OC-Total-Length` to agree with the assembly
  size. It uses Nextcloud's ordered local assembly stream, including rows and
  headers split across chunks. The DAV writer receives that same checked
  stream or the verified small buffer. There is no second assembly pass.
  A backend that completes multipart uploads internally without exposing an
  inspectable stream cannot qualify.
- **Bulk upload.** Nextcloud's multipart parser checks the checksum of each
  part. The app matches that part to its owner and path for one Files API
  write only. It checks all of the bytes before writing, using 8 KiB slices
  for large tables. Nextcloud already holds the part in memory. The validator
  does not allocate another full-size copy. A refusal applies to that part.
  A malformed multipart request or checksum failure stops parsing.

#### Primary S3 storage

Nextcloud 35's primary S3 home storage supports the same account and group
requirements. The app checks indexed history first when considering an
exception. If it qualifies, the app requests one bounded range per small
history file or three 2 KiB ranges per large file, using the first response's
ETag for subsequent ranges. Wrong lengths, changed versions and missing
evidence fail closed. Only readable, unencrypted home files are eligible.
External mounts and other object stores do not qualify.

- **Direct PUT and standard chunks.** The app checks large tables in 8 KiB
  blocks and retains the verified bytes in a temporary server file before
  handing them to the normal DAV writer. Standard assembly can use up to 128
  numbered chunks. The app reads each chunk once. No S3 read of the final
  destination is needed.
- **Native S3 multipart.** The app requires the upload session, account,
  private target ID, destination, part numbers and total size to agree.
  It isolates the temporary target inside the same home store, completes
  the multipart write and reads that object once for a full check. It uses
  a metadata move to publish the same file ID after verification.
- **Cost limits.** Only uploads that would otherwise be blocked qualify for
  these checks. Direct and chunked S3 exceptions are limited to 64 MiB each.
  Larger files keep the normal block after the allowance. Bulk parts use
  Nextcloud's existing buffer and need no additional object read for the
  uploaded bytes. Sampling costs up to nine range requests and 18 KiB per
  comparison. Storage providers can charge separately for requests, data
  retrieval and encryption. There are no scheduled object scans.

A streamed PUT or assembly counts as a refusal until validation finishes.
Before publication the app requires the expected byte count, a complete last
row, end of stream, an absent destination and unchanged account protection
state. A failed transfer cannot grant another request permission. Large
streams without temporary storage, opaque binaries, unsupported structures
and missing evidence keep the normal block. A valid structure alone cannot
establish the intent of a user.

The app considers up to eight indexed entries of the same size first. For
structured files it can also use an eligible different-size entry from the
existing account history sample. It opens at most one reference file.
A missed match or insufficient evidence keeps the normal block.

A verified upload counts toward both name and upload limits. The approval is for
one file only. Overwrites, ordinary moves and copies, specific indicators,
active restrictions and the file reaching the hard limit are never exempt. Turning off repeated name detection or setting the
allowance below two disables this exception. Monitor mode does not enforce limits.

#### How to read an alert

When an activity limit triggers a comparison, the app records a verdict in the
server log and includes the result in enabled administrator notifications.

| Verdict | Meaning and response |
| --- | --- |
| Likely routine | Two earlier uploads contain readable text in all sampled regions. The burst uses one recognized text extension, with no appended suffix or concurrent tracked file changes. The extension is common in the account and for two other members of the same group. Administrators receive a review request. With administrator notifications enabled the upload-limit log entry is informational. |
| Possible encryption | A file contains unexpected high-entropy regions for its type, or a sample looks compressed or encrypted and the extension was absent from the account history sample. The warning highlights possible encryption even if the group routinely uses that file type. |
| Inconclusive | Evidence is insufficient or conflicting. The original warning remains. |

The verdict describes the batch. An alert never authorizes a write or clears a
restriction. The request that reaches the hard limit is refused in block mode.

At the ambiguous upload limit, the administrator report also compares earlier
files of any nonzero size and any enabled ambiguous extension. When the account
and group history agree, the app looks for the same recognizable binary header,
table columns or initial field names in both earlier uploads and one older account
file. The largest of the three files can be at most four times the smallest.
This size comparison is a heuristic. Large files are sampled, and a common
header does not establish that the remaining contents are intact. Unrecognized
or opaque data can remain inconclusive.

This observation describes earlier files only. It never approves the pending
upload, changes an enforcement limit or reduces the severity of a warning.
Only the type of resemblance appears in administrator notifications. File data,
field names and peer identities stay out of alerts.

The comparison uses two sources of evidence.

- **File samples.** At an overwrite, rename or ambiguous upload limit, the app
  checks up to two earlier permitted destinations still in the rolling window.
  The administrator comparison can read any file up to 6 KiB in full. For
  larger files it reads at most 2 KiB each from the beginning, middle and end.
  It checks the header against the extension,
  looks for readable text, and measures byte entropy in sufficiently large slices.
  Compressed files can look encrypted. A matching header can also survive damage.
  The triggering request has not written its bytes yet. Below 192 bytes
  a complete supported structure is required for verification. Missing files, unchanged
  overwrites, external mounts, unsupported streams and files marked encrypted
  by Nextcloud provide no content evidence.
- **File history.** For a consistent extension the app compares up to 96 indexed
  entries per home, including the affected account and up to two peers in each
  of the first two non-admin groups by group ID. Only home files with a recorded
  upload time and with both upload and modification times older than one day
  qualify. An extension needs at least three examples among at least 12 qualifying
  files. Two peers in the same group must independently meet this condition.
  Sparse or missing history is inconclusive. A pause from specific name matches
  uses history alone. Deletions have no content comparison.

For example, readable lockfiles with an extension common to the team could be a
routine import. Random-looking contents in a series of text files warrant closer
inspection even when the extension is common. Check with the user before releasing
restrictions in either case.

The app reuses the existing per-account record for candidate fingerprints. Profile
checks run at a limit or when verifying an eligible new upload. A verification can read up to
6 KiB from each of two earlier uploads and one historical file. The current
upload is checked in full. Streaming validation uses bounded memory and its CPU
cost grows with the number of bytes. At the hard upload limit the app reuses the same
two samples and indexed history query for the comparison. One additional account
sample brings the maximum to 18 KiB. Storage and group directory latency can delay that
response. There is no recurring scan or separate profile database.

### Privacy and upgrades

The app has no subscription, analytics or remote rule service. It stores file ID and
path fingerprints with timestamps. With comparisons enabled, the activity window
also holds hashes of relative paths, the common upload extension and prior overwrite ETags.
History samples stay in memory. Temporary S3 staging files are closed after the request. The app reads only metadata from peer accounts. Administrator
alerts contain assessment categories without sample bytes, extensions, group names
or peer identities. An hourly Nextcloud job removes expired activity.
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
tar -xzf build/ransomware_protection-2.4.0-unsigned.tar.gz -C /path/to/nextcloud/apps
php /path/to/nextcloud/occ app:enable ransomware_protection
```

After an upgrade, check the web interface as well as `occ`. If PHP-FPM has
`opcache.validate_timestamps=0`, refresh the appâ€™s cached PHP files on each web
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

Â© 2026 Nebulas Software and the [original contributors](NOTICE.md).
Licensed under [AGPL-3.0-or-later](COPYING).
