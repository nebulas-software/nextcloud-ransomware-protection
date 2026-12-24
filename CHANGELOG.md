# Changelog

## [Unreleased]

### Added

- Nextcloud 35 support for authenticated Files WebDAV uploads, overwrites, copies, moves, assembled chunks and bulk requests.
- A monitor-only mode, a file name preview, local rule lists, configurable pause timing and administrator notifications.
- Automatic expiry of incident records and an administrator command to clear a pause.
- Reviewed indicators for Akira, Black Basta, Medusa and Rhysida.

### Changed

- Rebuilt the app around public Nextcloud and SabreDAV APIs. The original app ID is retained.
- Count distinct destinations and pause on the configured match, including the fifth by default. Retries do not extend a pause.
- Keep reads available during a pause. Users can review their status in personal security settings. Only administrators can clear an active pause.
- Make ambiguous indicators optional and treat local additions as literals. Review legacy rules before rollout.
