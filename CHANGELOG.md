# Changelog

## [2.4.1] - 2026-12-25

### Fixed

- Make the shield in the administration sidebar visible in both light and dark themes. The app and notification icons are unchanged.

## [2.4.0] - 2026-12-25

### Added

- Profile new files on Nextcloud's primary S3 home storage. Check bounded account samples and group metadata before a full check of the pending upload. Direct uploads, standard and native chunked uploads, and bulk parts share existing limits. S3 direct and chunked exceptions have a 64 MiB staging limit.
- Test local and S3-backed DAV upload decisions on disposable Nextcloud 35 installations.

## [2.3.0] - 2026-12-25

### Added

- Classify upload bursts automatically using local file samples and older extensions in the account and its groups. Likely routine batches receive a review request. Possible encryption is highlighted. Profiling defaults to on, respects saved opt-outs and samples at most 18 KiB per upload alert. Administrator reports can compare the headers, field names and sizes of earlier files for any ambiguous suffix, without changing block decisions. After the allowance, up to two files across direct PUTs, local chunk assemblies and bulk parts combined can pass when the profile agrees and the complete content can be verified. Every ambiguous suffix is eligible for small structured files and numeric tables of any size. Large PUTs and assemblies require temporary part files. Each bulk part is checked before its Files API write. Exact text copies remain eligible. All uploads still count toward the hard limit.

## [2.2.0]

### Added

- Detect bursts of new uploads with enabled ambiguous extensions across WebDAV, chunk assembly and bulk requests. At five distinct paths in 30 minutes by default, alert administrators and restrict only that user's new ambiguous uploads across retries. Administrators can release them with `occ ransomware_protection:block <user-id> --clear-uploads`.
- Allow 22 common dependency lockfiles by exact name, including `composer.lock`. Administrators can edit the list. Activity limits and active pauses still apply.
- Allow two distinct paths with enabled ambiguous suffixes per user in 30 minutes by default. Further uploads require verification. Known ransomware suffixes and ransom notes remain blocked immediately.
- Nextcloud 35 support for authenticated Files WebDAV uploads, overwrites, copies, moves, assembled chunks and bulk requests.
- Independent per-user limits for overwrites, deletions and renames, including edits with unchanged names. Each defaults to 50 distinct files in five minutes.
- Automatic blocking at the configured limit and administrator alerts with the affected account, activity, time window and pause duration. Monitor mode reports bursts without blocking changes.
- A monitor-only mode, a file name preview, local rule lists, configurable pause timing and administrator notifications.
- Automatic expiry of activity fingerprints and an administrator command to clear a pause.
- Links to the Nebulas Software manual from administrator and personal settings in English, Italian, French, Spanish and German.
- Reviewed indicators for Akira, Black Basta, GandCrab, Medusa and Rhysida.

### Changed

- Rebuilt the app around public Nextcloud and SabreDAV APIs. The original app ID is retained.
- Count distinct destinations and pause on the configured match for other or mixed indicators. Retries do not extend a pause.
- Keep reads available during a pause. Users can review their status in personal security settings. Only administrators can clear an active pause.
- Make ambiguous indicators optional and treat local additions as literals. Review legacy rules before rollout.

### Fixed

- Allow moving and copying folders with names that match file rules. Activity limits and account pauses still apply.
