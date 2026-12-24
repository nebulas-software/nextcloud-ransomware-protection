# Security

Please [report a security issue privately](https://github.com/nebulas-software/nextcloud-ransomware-protection/security/advisories/new).
Include the Nextcloud, PHP and app versions, the affected operation, the expected behavior and
a minimal reproduction using harmless sample names. Remove credentials, customer names, real
file paths and server logs. Do not attach live malware.

Development targets Nextcloud 35. No Nebulas release has been signed or published yet.
For issues in the original app, please use [Nextcloud's security process](https://nextcloud.com/security/).

## Responding to an alert

Stop sync on the affected device and isolate it for inspection. Confirm whether the
user planned a large edit, cleanup or reorganization. An activity alert identifies
the account, type of change and limit reached. A monitor alert means the app allowed
the changes. In block mode the app refuses the triggering request. Earlier requests
and those already in progress may still have changed data.

Check all devices syncing the account and compare the files with independent backups.
Investigate changes outside authenticated Files WebDAV too. The checks count distinct
file identities in rolling windows. They cannot establish intent, identify every
slow or small incident, or guarantee a complete count of files in a folder operation.

A pause is temporary and expires automatically. Administrators can pause writes for a
specific user again with `occ ransomware_protection:block <user-id>`. If compromise is
suspected, follow your incident response process and restrict access independently of
this app. Once the device and account are safe, use
`occ ransomware_protection:block <user-id> --clear` to clear the pause and reset the
account's recent activity.
