# Changelog

## [Unreleased]

### Added

- Detect bursts of new uploads with enabled ambiguous extensions across WebDAV, chunk assembly and bulk requests. At five distinct paths in 30 minutes by default, alert administrators and restrict only that user's new ambiguous uploads across retries. Administrators can release them with `occ ransomware_protection:block <user-id> --clear-uploads`.
- Allow 22 common dependency lockfiles by exact name, including `composer.lock`. Administrators can edit the list. Activity limits and active pauses still apply.
- Allow two distinct paths with enabled ambiguous suffixes per user in 30 minutes by default. The third is refused. Known ransomware suffixes and ransom notes remain blocked immediately.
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
