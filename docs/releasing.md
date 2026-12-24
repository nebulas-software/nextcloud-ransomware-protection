# Releasing Ransomware protection

## Establish publishing rights first

The [original App Store listing](https://apps.nextcloud.com/apps/ransomware_protection)
belongs to the existing maintainers. The [handover request](https://github.com/nextcloud/ransomware_protection/issues/144#issuecomment-8023286423)
covers the existing ID, publishing rights and the certificate process. A source fork grants
no App Store permissions.

1. Coordinate co-maintenance or an [owner transfer](https://nextcloudappstore.readthedocs.io/en/latest/developer.html#transferring-your-app-to-a-new-owner) with the owner. For a transfer the owner must unlock the app. The new owner registers it with the certificate and a signature over the app ID.
2. Agree on a signing arrangement with Nextcloud. An authorized existing signer can sign the exact reviewed tree. If a new certificate is needed, coordinate a CSR for `CN=ransomware_protection` with the owner and Nextcloud. Never request private keys in an issue. Keep signing keys off the repository, developer worktrees and CI.
3. Preserve release history. The App Store [warns that certificate replacement can delete previous releases](https://nextcloudappstore.readthedocs.io/en/latest/developer.html#updating-and-revoking-a-certificate). Do not initiate a revocation or replacement as part of a routine update.

## Prepare the candidate

- Review the [app rules](https://docs.nextcloud.com/server/35/developer_manual/app_publishing_maintenance/publishing.html), latest stable release, public API changes and the [indicator sources](../NOTICE.md). Verify a new server archive against the official release checksum before updating the integration fixture.
- Set a new version in `appinfo/info.xml`, date its `CHANGELOG.md` entry and check the published screenshot URLs.
- Run the README checks. Review the exact candidate, the packaged file list, a clean install and upgrades from supported versions. Require owner approval of the candidate SHA before merging. Obtain separate release approval before publishing or activating a release.

## Sign and verify

From a clean checkout of the approved commit, run the following on the authorized signing host with Python 3.11+, Git, OpenSSL and an installed Nextcloud instance. Use the account that owns the Nextcloud configuration.

```sh
python3 scripts/package.py \
  --occ /path/to/nextcloud/occ \
  --key /protected/path/ransomware_protection.key \
  --certificate /protected/path/ransomware_protection.crt
```

The script builds an allowlisted app tree, runs Nextcloud's `integrity:sign-app` and
`integrity:check-app`, then signs the final compressed bytes with SHA-512. It verifies
the detached signature with the certificate's public key before writing the archive,
its SHA-256 checksum and the base64 App Store signature under `build/`.
An unsigned package is for testing only.

## Publish after approval

1. Tag the verified, approved commit and attach the signed archive and checksum to the GitHub release. Use a version-specific asset URL. Never replace the archive behind an existing version.
2. Download the published asset and verify the checksum. Follow the [App Store upload instructions](https://nextcloudappstore.readthedocs.io/en/latest/developer.html#uploading-an-app-release) using the download URL and the contents of the corresponding `.signature` file. Never enter a private key in the release form.
3. Verify the app ID, version, attribution, compatibility range, download and integrity check from a clean Nextcloud test instance. Confirm the live listing before announcing availability.
