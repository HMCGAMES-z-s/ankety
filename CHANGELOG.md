# Changelog

All notable changes to this project are documented in this file by Google Gemini.

## [2026-12-19]

### Added

- Poll counter badges (`1/5`) next to poll titles using `tabular-nums` styling.
- Quick-insert emoji toolbar below poll creation fields with cursor-aware insertion (UTF-16 offset handling), grouped/sorted icons, a configurable preview limit, and a reveal/hide toggle.
- Automatic author prefix (`username:&nbsp;`) on newly created polls when a username is available.
- Confirmation dialog before deleting a poll.
- Centered footer link to `CHANGELOG.md` with a GitHub icon.
- Append-only Apache-style operation log (`access.log` alongside `DATA_FILE`) recording poll creation, voting, and deletion (including client IP, status, and actor username).
- Automatic `https://` linkification in poll questions opening in a new tab, with inline thumbnails (aligned to baseline) for image URLs and shortened labels without the `https://` prefix.

### Changed

- Refined the dark theme palette with a subtle vertical gradient background, distinct poll-creation and username input styling, and HMC logo header integration.
- Aligned the **Create poll** submit button to the right side of the creation action bar.
- Updated poll option buttons with proportional vote bars and vote-share styling.
- Streamlined `<head>` icon links to keep only the core sizes needed for desktop, iOS, and Android installation.
