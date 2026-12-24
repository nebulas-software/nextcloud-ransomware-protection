# Security

Please [report a security issue privately](https://github.com/nebulas-software/nextcloud-ransomware-protection/security/advisories/new).
Include the Nextcloud, PHP and app versions, the affected operation, the expected behavior and
a minimal reproduction using harmless sample names. Remove credentials, customer names, real
file paths and server logs. Do not attach live malware.

Development targets Nextcloud 35. No Nebulas release has been signed or published yet.
For issues in the original app, please use [Nextcloud's security process](https://nextcloud.com/security/).

## Responding to an alert

Stop sync on the affected device and isolate it for inspection. A name match alone cannot
confirm an infection. Check other devices and verify the state of the files
against independent backups. Investigate changes outside the app's coverage too.

A pause is temporary and expires automatically. Administrators can pause writes for a
specific user again with `occ ransomware_protection:block <user-id>`. If compromise is
suspected, follow your incident response process and restrict access independently of
this app. Clear the pause only after the device and account are safe.
