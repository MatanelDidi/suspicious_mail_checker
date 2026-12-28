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
| 8 | Manager dashboard | 🔶 built and in CI; waiting for your check with real data | `9c55cf3` |
| 9 | Report button in Outlook (Entra ID token, full headers) | 🔶 built and tested offline; not committed; waiting for the test on your mailbox | |

Phases 8 and 9 come from [PROMPT-additions.md](PROMPT-additions.md), where
they are numbered 7 and 8. They were renumbered because phase 7 was already
used for the mailbox service.

Phases 1 to 8 passed CI (tests on Python 3.12 and 3.13, Docker build and
smoke test). Test count after phase 8: 503, fully offline; after phase 9:
585, fully offline.

## Phase 8 "done when"

- [x] Tests: login, access without login refused, an email with script tags
  in subject and body shown as harmless text.
- [x] Opened locally on demo data (fixtures through the real service path).
- [ ] You opened the dashboard locally and saw **real** data: needs the
  mailbox service running against a real mailbox first.

## Phase 9 "done when"

- [x] Chose Outlook first (you test on a Microsoft 365 business account) and
  an Entra ID token, not a shared secret, for the endpoint.
- [x] Endpoint: token, allow-list, size limit, hourly limits; same gate,
  analysis, reply and storage as the mailbox path; forwarding still works.
- [x] Offline tests: a report through the API, the queue and the loop gets a
  full analysis with `headers_unavailable` false and a Hebrew reply by email.
- [x] README: installation step by step (Entra registration, API, sideload,
  organization-wide deployment).
- [ ] A message reported with the button from **your** mailbox: needs the
  public HTTPS address, the app registration and the mail service running.

What the documentation did not confirm, to settle in that test:
- Nested app authentication inside the spam-reporting handler. Microsoft
  documents it for event-based handlers (same separate runtime) and says
  spam-reporting add-ins can use SSO, but has no sample for exactly this.
- The MSAL.js browser bundle loaded as a plain script in classic Outlook's
  JavaScript-only runtime (Microsoft's sample bundles it with webpack).
- Whether `acquireTokenSilent` always succeeds there once admin consent is
  granted; there is no way to show a sign-in prompt from the handler.
- The manifest was written from Microsoft's sample and checked as XML by the
  tests, but not yet run through Microsoft's validator or uploaded.

## Not yet verified against real services

- The mailbox service against a real mailbox (IMAP/SMTP); tested only with
  fakes.
- The dashboard under Docker Compose (gunicorn, read-only volume): the image
  builds in CI, but the dashboard was run only locally with Flask's own server.
- The report API under Docker Compose: CI will start it with gunicorn (read-only
  filesystem, queue volume) after the next push; never run against Outlook.
- The live Claude call in the content analyzer (`CONTENT_MODEL=claude`);
  tested only with a fake SDK client.

## Known limitations

- Organizational domain is an approximation, not the Public Suffix List.
- URLhaus covers mostly malware URLs; no phishing-focused reputation source yet.
- PDF names inside compressed objects, RAR/7z contents and remote Word
  templates are not inspected (inspecting them would mean decompressing).
- Inline forwards lose the original headers (`headers_unavailable`); the
  phase 9 button avoids this in Outlook. No button for Gmail yet: its only
  documented way to read the raw message needs access to the whole mailbox.
- The report button identifies the reporter by the token's
  `preferred_username` (the sign-in name). In tenants where that differs from
  the email address, `ALLOWED_SENDERS` and replies use the sign-in name.
- No LICENSE or SECURITY.md yet.
