# Security

Please [report a security issue privately](https://github.com/nebulas-software/nextcloud-ransomware-protection/security/advisories/new).
Include the Nextcloud, PHP and app versions, the affected operation, the expected behavior and
a minimal reproduction using harmless sample names. Remove credentials, customer names, real
file paths and server logs. Do not attach live malware.

Development targets Nextcloud 35. No Nebulas release has been signed or published yet.
For issues in the original app, please use [Nextcloud's security process](https://nextcloud.com/security/).

## Primary S3 storage

The app uses Nextcloud's configured primary S3 connection to request limited
ranges of eligible home files. It never requests peer objects. File IDs and
read permissions must agree with the authenticated home mount. External
storage, Nextcloud-encrypted files and ambiguous upload sessions do not
qualify. S3 staging uses private temporary storage. Protect the server's
temporary directory to the same standard as uploaded data. Existing object
versioning and retention can preserve rejected multipart data.

## Responding to an alert

Stop sync on the affected device and isolate it for inspection. Confirm whether the
user planned a large edit, cleanup or reorganization. An activity alert identifies
the account, type of change and limit reached. A monitor alert means the app allowed
the changes. In block mode the app refuses the triggering request. Earlier requests
and those already in progress may still have changed data.

A **likely routine** assessment describes earlier uploads in the batch. Verify the
pending files separately before clearing a restriction. For any ambiguous extension, the app
can accept a new file if it validates the complete contents against an
established structure. Direct uploads, final chunk assemblies and individual
bulk parts share the same counters. For streamed tables, every row must pass
before Nextcloud publishes the temporary file. For bulk requests, the app
checks the entire parsed part before writing. A client checksum alone cannot
authorize an upload. A pending transfer still counts toward limits and is
never a reusable permission. Opaque or unsupported inputs keep
the normal block. A consistent structure
does not prove intent or validate the meaning of the values. An older file can
itself be unsafe. A **possible encryption** warning requires investigation even if
the extension is common in the group. Inconclusive evidence leaves the warning in place.

Check all devices syncing the account and compare the files with independent backups.
Investigate changes outside authenticated Files WebDAV too. The checks count distinct
file identities in rolling windows. They cannot establish intent, identify every
slow or small incident, or guarantee a complete count of files in a folder operation.

A restriction on **new uploads with ambiguous extensions** lasts until an administrator
clears it, even if the client retries days later. Ordinary uploads, exact allowed names
and reads remain available unless another rule intervenes. Check the first files that
passed under the allowance. After review, use
`occ ransomware_protection:block <user-id> --clear-uploads` to lift only this restriction.
Review the pending batch before resuming sync. A new burst can trigger it again.

A pause on **all file changes** expires automatically. Administrators can pause writes
again with `occ ransomware_protection:block <user-id>`. If compromise is suspected,
follow your incident response process and restrict access independently of this app.
Once the device and account are safe, `occ ransomware_protection:block <user-id> --clear`
clears both restrictions and resets the account's recent activity.
