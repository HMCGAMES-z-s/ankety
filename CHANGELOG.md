# Changelog

*All notable changes to this project are documented in this file by Google Gemini.*

## [2026-12-29]

- Added a 5-minute `Edit` window for poll authors (email from the auth cookie) on polls with zero votes, deleting and prefilling the creation form after confirmation with server-side enforcement.
- Added image/CDN detection for Google (`gstatic.com`) and Netflix (`nflxso.net`) URLs.
- Focused newly added option inputs automatically (and updated the emoji insert target).
- Minor UI and code tweaks to improve the user experience.

## [2026-12-27]

- Added context-aware icons to external links with a dedicated `.q-link-icon` span (`aria-hidden="true"`).
- Replaced the poll question input with an auto-expanding textarea (`maxlength="500"`, `520`-character backend guard, `Enter` to submit, `Shift+Enter` for newlines, and emoji toolbar integration).
- Stripped inline Markdown (`**` / `*`) from voter summary labels alongside `URL` replacement.
- Minified CSS rules to one line per rule, unified `.scroll-top-btn` styling, and fine-tuned link icon vertical alignment.

## [2026-12-26]

- Added a green border and a special badge for the last voted poll.

## [2026-12-25]

- Support for Markdown `**` and `*` notation in questions and answers.

## [2026-12-24]

- Displayed the logged-in user's email from the HMAC cookie in the header.
- Added optional security PIN protection for usernames (stored hashed), with support for setting and changing the PIN.
- Disallowed spaces in usernames and trimmed whitespace on both usernames and PINs.
- Added a confirmation dialog before creating a new poll.
- Refined poll reveal animations on page load and scroll.
- Minor UI improvements.

## [2026-12-23]

- Added HMAC-SHA256 signed cookie (`hmcg_anketa`) auth middleware with redirect loop to `ankety.hmcgames.com` OAuth 2.0 gateway.
- Added `401 Unauthorized` JSON response for `/api/*` routes and frontend auth redirect handler.
- Added `DEV_MODE` env flag to bypass auth locally.
- Embedded `hmcg_secret` in Docker image with proper non-root ownership (`65534:65534`).
- Added cross-domain logout link to the footer.

## [2026-12-19]

### Added

- Collapsible poll creation form behind a `+ Vytvořit anketu` launcher button (with a `Zavřít` action to hide it again).
- Scroll-triggered fade-in animation (`-30px` vertical offset via `IntersectionObserver`, respecting `prefers-reduced-motion`) for poll cards.
- Smooth scroll-up button (`↑`) fading in/out after scrolling past `100px`.
- Floating red reload banner button (`↻ Nové změny`) at the top when polling `/api/polls` (every 12s, `Cache-Control: no-store`) detects remote changes.
- Border sweep flash animation (`vote-flash`) on a poll card after casting a vote.
- Poll counter badges (`1/5`) next to poll titles using `tabular-nums` styling.
- Quick-insert emoji toolbar below poll creation fields with cursor-aware insertion (UTF-16 offset handling), grouped/sorted icons, a configurable preview limit, and a reveal/hide toggle.
- Automatic author prefix (`username:`) on newly created polls when a username is available.
- Confirmation dialog before deleting a poll.
- Centered footer link to `CHANGELOG.md` with a GitHub icon.
- Append-only Apache-style operation log (`access.log` alongside `DATA_FILE`) recording poll creation, voting, and deletion (including client IP, status, and actor username).
- Automatic `https://` linkification in poll questions and options opening in a new tab, with inline thumbnails (aligned to baseline) for image URLs and shortened labels without the `https://` prefix.

### Changed

- CSS styles proper minification.
- Enlarged the current index numeral inside `.poll-index` relative to the total count and updated its numbering formula.
- Removed full-list re-renders and fade-in flicker when typing `username`, updating vote states in place and preserving already-revealed cards across reloads.
- Enforced a minimum poll question length of 10 characters on both client and server.
- Hid the `+ další odpověď` button once the 10-option limit is reached.
- Refined the dark theme palette with a subtle vertical gradient background, distinct poll-creation and username input styling, and HMC logo header integration.
- Aligned the **Vytvořit anketu** submit button to the right side of the creation action bar.
- Updated poll option buttons with proportional vote bars and vote-share styling.
- Streamlined `<head>` icon links to keep only the core sizes needed for desktop, iOS, and Android installation.
