# Suspicious email checker

[![CI](https://github.com/MatanelDidi/suspicious_mail_checker/actions/workflows/ci.yml/badge.svg)](https://github.com/MatanelDidi/suspicious_mail_checker/actions/workflows/ci.yml)

An employee forwards a suspicious email to a dedicated address. The system
analyzes it and replies with a reasoned verdict in Hebrew:
**malicious**, **suspicious**, or **no suspicious signs found**.

It never says "safe": an email sent from a real but compromised account
passes every technical check.

> Status: **phase 4 of the roadmap**: parser and three analyzers (headers and authentication, links and domains, attachments).

## Pipeline

```
mailbox ──► ingest ──► parse ──► analyzers ──► rule engine ──► reply (Hebrew)
            (allow-list,  (find the    headers/auth   code rules,     │
             rate limit)   forwarded   links/domains  not the model   ▼
                           original)   attachments                 store results,
                                       content                     delete raw after 30d
```

## Design rules

| Rule | Why |
|------|-----|
| The server never opens links and never opens or runs attachments. | The input is hostile by definition. |
| Email content goes to the model as data only; the model returns structured fields; code rules make the verdict. | Attackers can write text that tries to instruct the model (prompt injection). |
| Each external intelligence source sits behind one interface, in its own file. | Some free APIs forbid commercial use and must be swappable. |
| Secrets live in `.env`, which is never committed. | The repository is public. |
| Tests never call real services. | The suite runs offline and costs nothing. |

## Phase 1: parser

`emailcheck.parse_submission(raw_bytes)` takes what the employee sent and
finds the original suspicious email:

| How it was forwarded | What we recover | `headers_unavailable` |
|---|---|---|
| As attachment (`message/rfc822`, or an attached `.eml` file) | The full original, headers intact (`Received`, `Authentication-Results`, ...) | `false` |
| Inline (Gmail, Outlook, Apple Mail; English and Hebrew markers) | Pseudo-headers From / Date / Subject / To, the body below the marker | `true` |
| Not a forward | The message itself | `false` |

For the original email it extracts: all headers (RFC 2047 decoded),
sender display name and address, Reply-To, To, Cc, subject, plain-text
and HTML bodies, URLs (with the visible link text, for later mismatch
checks), and attachments (filename, declared content type, size, SHA-256).

The parser makes no network request and writes nothing to disk:
attachments are hashed in memory. A test enforces this by making socket
and file-write calls fail during parsing.

Email-specific details handled:

- `message/rfc822` parts that were base64-encoded (forbidden by RFC 2046, sent anyway by some clients)
- Hebrew legacy charsets: `iso-8859-8-i` is common in Israeli mail but unknown to Python's codecs
- RFC 2231 encoded attachment names (`filename*=UTF-8''...`)
- Bidi marks (RLM/LRM) that clients insert around Hebrew names in inline forwards
- Malformed MIME (missing boundaries, bad base64, unknown charsets): best-effort output plus a `defects` list, never a crash

## Phase 2: headers and authentication analyzer

`analyze_headers(email, resolver, config)` returns an `AnalyzerResult` with a
list of signals: `name`, `severity` (`info` / `low` / `medium` / `high`)
and a one-line `explanation`. Analyzers never decide the verdict.

| Check | Example signals |
|---|---|
| SPF / DKIM / DMARC from `Authentication-Results` | `spf_pass`, `spf_softfail`, `dkim_none`, `dmarc_fail` |
| The sender domain's DNS | `sender_domain_nxdomain`, `spf_record_missing`, `spf_policy_permissive` (`+all`), `dmarc_record_missing`, `dmarc_policy_none` |
| Display name | `display_name_address_mismatch`, `display_name_domain_mismatch`, `display_name_bidi_override`, `display_name_invisible_chars` |
| Reply-To | `reply_to_different_domain`, `reply_to_freemail` |
| Relay path | `relay_unrelated_to_sender`, `relay_no_reverse_dns`, `received_missing` |

Things worth knowing:

- **Forged headers.** A sender can write `Authentication-Results` and
  `Received` headers into their own email. Only headers added by our own
  servers are used (`TRUSTED_AUTHSERV_IDS`, `INTERNAL_MAIL_HOSTS` in `.env`);
  the rest are ignored and reported as `auth_results_untrusted`.
- **Passing authentication is not "safe".** `display_name_spoof.eml` passes
  SPF, DKIM and DMARC for the attacker's own domain, while its display name
  shows `security@contoso-bank.example`. Both facts are reported.
- **Inline forwards** return `status: "not_analyzed"` with a reason, and no
  DNS lookup is made: the original headers are gone, so there is nothing
  real to check.
- **DNS** goes through the `DnsResolver` interface (`intel/dns.py`). The
  real implementation uses [dnspython](https://www.dnspython.org) (the
  stdlib cannot query TXT records); tests replay `tests/fixtures/dns_records.json`
  and fail on any unexpected lookup.
- **Organizational domain** (`mail.bank.co.il` → `bank.co.il`) is an
  approximation without the Public Suffix List; see `analyzers/domains.py`.

## Phase 3: links and domains analyzer

`analyze_links(email, domain_age=..., reputation=[...], config=...)` never
opens a link. It works from the URL strings, plus outside sources that are
asked about a domain or URL (never the site itself).

| Check | Example signals |
|---|---|
| Link text vs. real destination | `link_text_mismatch` (shows `contoso-bank.example`, goes elsewhere) |
| Deceptive URL structure | `url_ip_host`, `url_ip_obfuscated` (`http://3325256727/`), `url_userinfo` (`https://bank.example@evil.example`), `url_dangerous_scheme` (`javascript:`, `data:`), `url_mixed_scripts`, `url_punycode` |
| Look-alikes of `PROTECTED_DOMAINS` | `url_lookalike_homoglyph` (`c0ntoso`, Cyrillic `о`), `url_lookalike_typo`, `url_lookalike_brand_in_subdomain`, `url_lookalike_brand_in_name` |
| Other | `url_shortener`, `form_in_email` |
| Domain age (RDAP) | `url_domain_new` (< 30 days), `url_domain_recent` (< 90 days) |
| Reputation lists | `url_known_malicious` |

Design points:

- **URLs are read like a browser reads them**: `\` counts as `/`,
  `3325256727` and `0xC6.0x33.0x64.0x17` are IP addresses, and the host
  is what follows the `@`, not what precedes it.
- **Reports are defanged**: explanations show `hxxp://evil[.]example`, so a
  reply can never contain a clickable malicious link.
- **Privacy**: domain age is looked up for the organizational domain only
  (`evil.example`, never `victim-8842.evil.example`), so a per-victim
  token does not leave the system. Reputation sources do receive the full
  URL; that trade-off is documented in `intel/reputation.py`.
- **Swappable sources**: `DomainAgeSource` (RDAP via rdap.org, stdlib
  `urllib`) and `UrlReputationSource` (URLhaus) each sit behind an
  interface in their own file. URLhaus's free tier is fair-use only, which
  is exactly why it must be replaceable. It is enabled only when
  `ABUSECH_AUTH_KEY` is set.
- **Limits**: at most 10 domain-age and 20 reputation lookups per email,
  so one email with 1000 links cannot flood outside services.
- Links are analyzed for inline forwards too: unlike headers, links survive
  in the forwarded body.

## Phase 4: attachments analyzer

`analyze_attachments(email, reputation=[...])` never runs, renders,
decompresses or saves an attachment. It reads the name, the declared type
and the bytes as data, in memory.

| Check | Example signals |
|---|---|
| File name | `attachment_executable` (`.exe`, `.js`, `.lnk`, `.hta`...), `attachment_double_extension` (`invoice.pdf.exe`), `attachment_filename_bidi` (`invoice[RTL]fdp.exe` shows as `invoiceexe.pdf`), `attachment_disk_image`, `attachment_html`, `attachment_onenote` |
| Real type (magic bytes) vs. name | `attachment_executable_content` (a `.pdf` that is a Windows program), `attachment_type_mismatch` |
| Archives (ZIP table of contents) | `attachment_archive_dangerous_entry`, `attachment_encrypted_archive` (+ "the email mentions a password"), `attachment_nested_archive`, `attachment_archive_unscanned` (RAR/7z) |
| Office | `attachment_macro_office` (`.docm`, or a `.docx` that really holds `vbaProject.bin`, or legacy OLE with VBA), `attachment_office_embedded_object` |
| PDF | `pdf_javascript` (also `/J#61vaScript`), `pdf_launch_action`, `pdf_embedded_file`, `pdf_auto_action`, `pdf_form_submit` |
| Hash reputation | `attachment_known_malware` (MalwareBazaar) |

Design points:

- **Zip bombs cost nothing**: archives are read from their central
  directory (names, flags, declared sizes); no member is ever inflated. A
  test lists a 50 MB entry with `ZipFile.open`/`read` patched to fail.
- **Only the hash leaves the system**: MalwareBazaar is asked about the
  SHA-256, never sent the file, which may hold the employee's private data.
  "Unknown" is not "safe": most phishing attachments are new.
- **File names are shown safely**: direction characters are made visible
  as `[RTL]`, so a report cannot be visually reversed.
- **Known limitation**: PDF names inside compressed object streams are not
  seen, since finding them would mean decompressing the file.
- Attachment bytes stay in memory on `Attachment.content`, which is left
  out of JSON output, equality and `repr`.

## Usage

Requires Python 3.12+. One runtime dependency: `dnspython`.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

emailcheck parse tests/fixtures/forward_attachment.eml
emailcheck parse --direct tests/fixtures/html_links.eml   # skip forward detection
emailcheck analyze tests/fixtures/display_name_spoof.eml  # signals (live DNS)
emailcheck analyze --offline tests/fixtures/no_auth.eml   # no network at all
PROTECTED_DOMAINS=contoso-bank.example emailcheck analyze --offline tests/fixtures/link_tricks.eml
emailcheck analyze --offline tests/fixtures/malware_attachments.eml
pytest
```

With [uv](https://docs.astral.sh/uv/): `uv venv --python 3.12 && uv pip install -e ".[dev]"`.

With Docker:

```bash
docker build -t emailcheck .
docker run --rm -v "$PWD/tests/fixtures:/data:ro" emailcheck parse /data/hebrew.eml
```

Example output (trimmed):

```json
{
  "forwarder": {"display_name": "Yossi Cohen", "address": "yossi@fabrikam.example"},
  "forward_type": "inline",
  "original": {
    "from_address": {"display_name": "Contoso Bank Security", "address": "security@c0ntoso-bank.example"},
    "subject": "Action required: your account is locked",
    "headers_unavailable": true,
    "urls": [
      {"url": "http://c0ntoso-bank.example/verify?id=8842", "source": "html_href", "display_text": "Verify now"}
    ],
    "attachments": []
  },
  "forwarder_note": "Is this legit? Looks weird to me.",
  "notes": ["Inline forward: original headers are not available. ..."]
}
```

## Test fixtures

`tests/fixtures/*.eml` are synthetic and generated by
`tests/fixtures/build_fixtures.py` (a test checks they are up to date).
All domains use the reserved `.example` TLD, IPs come from documentation
ranges, and brands are fictional.

| Fixture | Covers |
|---|---|
| `plain.eml` | Plain text, full auth headers |
| `html_links.eml` | HTML whose link text differs from its href, form action, tracking pixel, Reply-To on another domain |
| `attachment.eml` | PDF + macro-enabled Word file with a Hebrew RFC 2231 filename |
| `forward_attachment.eml` | Forward as `message/rfc822`, plus an outer inline logo that must not leak into the original |
| `inline_forward.eml` | Gmail-style inline forward (text + HTML) |
| `hebrew.eml` | RTL Hebrew bodies, base64 + Q encoded Hebrew headers |
| `hebrew_inline_forward.eml` | Hebrew Gmail inline forward in `iso-8859-8-i`, RLM marks |
| `no_auth.eml` | No authentication results, sender domain does not exist, relay without reverse DNS |
| `display_name_spoof.eml` | All authentication passes, but the display name shows another domain's address |
| `link_tricks.eml` | IP and decimal-IP links, `user@host` trick, Cyrillic look-alike (punycode), brand in subdomain, typo domain, `javascript:` link |
| `malware_attachments.eml` | `.pdf.exe`, RTL-override name, program disguised as PDF, `.lnk` inside ZIP, encrypted ZIP + password in body, `.docx` with macros, PDF with JavaScript, HTML page (inert placeholders) |

## Layout

```
src/emailcheck/
  models.py    dataclasses: ParsedEmail, Submission, Address, Attachment, FoundUrl
  parser.py    MIME → ParsedEmail (no forward logic)
  forward.py   find the original inside a forward (attachment / inline)
  urls.py      URL extraction from text and HTML (strings only)
  signals.py   Signal and AnalyzerResult
  analyzers/
    headers.py       the headers and authentication analyzer
    auth_results.py  Authentication-Results parsing and trust
    received.py      Received parsing, boundary hop
    domains.py       organizational domain, free mailbox list
    links.py         the links and domains analyzer
    url_parts.py     browser-accurate URL splitting, defanging
    lookalike.py     homoglyphs, typos, brand-in-subdomain
    attachments.py   the attachments analyzer
    file_types.py    magic bytes, ZIP listing, OLE/PDF checks
  intel/
    dns.py                 DnsResolver interface
    dnspython_resolver.py  real implementation
    domain_age.py          DomainAgeSource interface
    rdap_domain_age.py     RDAP implementation (stdlib)
    reputation.py          UrlReputationSource interface
    urlhaus.py             URLhaus implementation (stdlib)
    file_reputation.py     FileReputationSource interface
    malwarebazaar.py       MalwareBazaar implementation (stdlib)
  cli.py       `emailcheck parse`, `emailcheck analyze`
tests/
  fakes.py     FakeResolver, FakeDomainAge, FakeReputation, FakeFileReputation
```

## Roadmap

1. ✅ Skeleton and parser
2. ✅ Headers and authentication analyzer (SPF / DKIM / DMARC, display-name and Reply-To tricks, relay path)
3. ✅ Links and domains analyzer
4. ✅ Attachments analyzer
5. Content analyzer (model returns structured fields only)
6. Rule engine → verdict
7. Ingest (IMAP, allow-list, rate limit), Hebrew reply (SMTP), storage and 30-day retention
