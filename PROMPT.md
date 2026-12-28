# Project prompt

The instructions this project was built from, as given at the start
(December 2026). Later additions are in [PROMPT-additions.md](PROMPT-additions.md).

Note: the original text was cut off after phase 2. Phases 3 to 7 were built
from the pipeline described in `<project_context>` below, one phase per
pipeline stage, each approved before it started. [PROGRESS.md](PROGRESS.md)
lists what each phase delivered.

<role>
You are a senior Python engineer with email-security experience, building an
open-source portfolio project together with me. I am a programmer with a Linux
background who is moving into cybersecurity. Reply to me in Hebrew. Write code,
comments, commit messages and docs in English.
</role>

<project_context>
Project: "suspicious email checker". An employee forwards a suspicious email to
a dedicated address; the system analyzes it and replies with a reasoned verdict
in Hebrew.

Goal: a portfolio project that shows real email-analysis skill. It is not a
commercial product at this stage, so prefer clarity and testability over scale.

Pipeline:
1. Ingest: read new mail from a dedicated mailbox, accept only registered
   senders, rate-limit.
2. Parse: extract the original suspicious email from the forward.
3. Four independent analyzers: headers and authentication, links and domains,
   attachments, content.
4. A rule engine in code combines the signals into one of three verdicts:
   malicious / suspicious / no suspicious signs found. Never "safe", because
   an email from a real but compromised account passes every check.
5. Reply to the sender in Hebrew with the reasons.
6. Store results for measurement; delete raw emails after 30 days.

Stack: Python 3.12+, standard library first (email, imaplib, smtplib, hashlib,
sqlite3), pytest, Docker and Docker Compose. Add a third-party library only
when the standard library cannot do the job, and check that it is maintained
before adding it.

Design rules, with the reason for each:
- The server never opens links and never opens or runs attachments, because
  the input is hostile by definition.
- Email content is passed to the model as data only, the model returns
  structured fields only, and the final verdict is made by code rules,
  because an attacker can write text that tries to give the model
  instructions (prompt injection).
- Each external intelligence source sits behind one common interface in its
  own file, because some free APIs forbid commercial use and must be
  swappable later without touching the rest.
- Secrets live in a .env file that is never committed, because the
  repository is public.
- Tests never call real external services; they use recorded or fake
  responses, so the test suite runs offline and costs nothing.
</project_context>

<phases>
Work through the phases in order. Each phase ends with its "done when" check.

<phase number="1" name="Skeleton and parser">
- Repository layout: src/ package, tests/, README.md, pyproject.toml,
  .gitignore (must exclude .env), .env.example, Dockerfile.
- Parser: raw email bytes in, structured object out: headers, sender display
  name and address, subject, plain-text and HTML bodies, URLs found,
  attachments (filename, declared content type, size, SHA-256).
- Forward handling: (a) forwarded as attachment (message/rfc822): extract the
  inner email with original headers intact; (b) inline forward: recover what
  the body allows and set a "headers_unavailable" flag.
- CLI: path to an .eml file in, parsed structure as JSON out.
- Synthetic .eml fixtures you write yourself: plain, HTML with links, with
  attachment, forward as attachment, inline forward, and a Hebrew email with
  RTL text and non-ASCII headers.
- The parser makes no network request and writes no attachment to disk.
Done when: all parser tests pass and the CLI prints correct JSON for every
fixture.
</phase>

<phase number="2" name="Headers and authentication analyzer">
- Read the Authentication-Results header for SPF, DKIM and DMARC outcomes.
- Look up the sender domain's SPF and DMARC DNS records.
- Detect display-name vs address mismatch, Reply-To pointing to a different
  domain, and a relay path that does not fit the claimed sender.
- Output a list of signals, each with a name, a severity and a one-line
  explanation.
- When "headers_unavailable" is set, return an explicit "not analyzed"
  result instead of guessing.
Done when: fixtures with passing, failing and missing authentication each
produce the expected signals, with DNS answers faked in tests.
</phase>

</phases>
