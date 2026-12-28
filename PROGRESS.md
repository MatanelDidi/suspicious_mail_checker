# Progress

Last updated: 2026-12-28.

## Phases

| # | Phase | Status | Commit |
|---|---|---|---|
| 1 | Skeleton and parser | ✅ done | `311a518` |
| 2 | Headers and authentication analyzer | ✅ done | `e26f48d` |
| 3 | Links and domains analyzer | ✅ done | `b0cb21a` |
| 4 | Attachments analyzer | ✅ done | `d1a31ab`, `6e8dc57` |
| 5 | Content analyzer (code checks + structured-output model) | ✅ done | `61018fa` |
| 6 | Rule engine and verdict | ✅ done | `290a346` |
| 7 | Mailbox service: IMAP ingest, sender gate, Hebrew reply, SQLite storage, 30-day retention | ✅ done | `760460e` |
| 8 | Manager dashboard | 🔶 built, tests pass; waiting for your check with real data | not committed |
| 9 | Report button in the mail client | not started | |

Phases 8 and 9 come from [PROMPT-additions.md](PROMPT-additions.md), where
they are numbered 7 and 8. They were renumbered because phase 7 was already
used for the mailbox service.

Phases 1 to 7 passed CI (tests on Python 3.12 and 3.13, Docker build and
smoke test). Test count after phase 8: 503, fully offline.

## Phase 8 "done when"

- [x] Tests: login, access without login refused, an email with script tags
  in subject and body shown as harmless text.
- [x] Opened locally on demo data (fixtures through the real service path).
- [ ] You opened the dashboard locally and saw **real** data: needs the
  mailbox service running against a real mailbox first.

## Not yet verified against real services

- The mailbox service against a real mailbox (IMAP/SMTP); tested only with
  fakes.
- The dashboard under Docker Compose (gunicorn, read-only volume): built in
  CI only after the next push; tested locally with Flask's own server.
- The live Claude call in the content analyzer (`CONTENT_MODEL=claude`);
  tested only with a fake SDK client.

## Known limitations

- Organizational domain is an approximation, not the Public Suffix List.
- URLhaus covers mostly malware URLs; no phishing-focused reputation source yet.
- PDF names inside compressed objects, RAR/7z contents and remote Word
  templates are not inspected (inspecting them would mean decompressing).
- Inline forwards lose the original headers (`headers_unavailable`); phase 9
  addresses this.
- No LICENSE or SECURITY.md yet.
