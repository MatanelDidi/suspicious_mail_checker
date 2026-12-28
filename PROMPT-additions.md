<context>
This continues the "suspicious email checker" project in this repository.
Read PROMPT.md and PROGRESS.md first. Everything in PROMPT.md still applies:
the role, the design rules, the workflow (plan, wait for my approval, build,
test, summarize, stop) and the constraints. Reply to me in Hebrew.

Start these phases only if PROGRESS.md shows phases 1 to 6 as done. If it
does not, tell me which phase is open and stop.

Why these additions: the system so far is invisible, which is good for
employees but gives a manager nothing to look at, and a normal forward loses
the original headers so part of the analysis is partial. Phase 7 fixes the
first problem, phase 8 the second.
</context>

<phases>

<phase number="7" name="Manager dashboard">
- A small read-only web dashboard for one organization.
- Pages: (a) overview: emails checked per week, split by verdict, and how
  many analyses were partial; (b) list of checked emails with date, reporting
  employee, claimed sender, subject, verdict, filterable by verdict and date;
  (c) detail page for one email: the signals that fired and the reply that
  was sent.
- Reads from the existing SQLite database. Add no new write paths except
  login.
- Server-rendered HTML with a minimal framework. Propose the framework and
  why, check that it is maintained, and wait for my approval. No JavaScript
  framework and no build step.
- Hebrew, right-to-left layout.
- Login required for every page. Passwords stored only as salted hashes
  with a standard library made for that purpose. Session cookies marked
  HttpOnly, Secure and SameSite. Rate-limit login attempts.
- Everything shown on screen comes from hostile emails. Escape all output
  and never render email HTML, because a malicious subject line or body
  must not be able to run script in the manager's browser (stored XSS).
- Never show attachment contents and never make links from the email
  clickable; show them as plain text.
- The app listens on localhost only. Document in the README how to put it
  behind a reverse proxy with TLS; do not expose it yourself.
- Add the dashboard as a second service in Docker Compose, non-root.
Done when: tests cover login, access without login being refused, and an
email whose subject and body contain script tags being shown as harmless
text; and I have opened the dashboard locally and seen real data.
</phase>

<phase number="8" name="Report button in the mail client">
- Goal: an employee clicks one "report" button inside the mail client, and
  the system receives the full original message with all headers, instead
  of a lossy forward.
- Before any code, research and report to me: what Outlook add-ins and
  Gmail add-ons can do today, whether each can get the complete raw message
  with headers, what account type and admin rights each needs, and how each
  is installed for a small organization. Use the current official Microsoft
  and Google documentation, give me the links, and say what you could not
  confirm. Do not rely on memory; these platforms change.
- Then recommend which one to build first and wait for my decision.
- The button sends the raw message to a new authenticated endpoint on our
  server, which feeds it into the existing pipeline as a full-headers email.
- The endpoint accepts only requests that carry a valid per-organization
  secret or token, enforces a size limit, and applies the same registered
  sender and rate-limit rules as the mailbox path.
- The reply still goes back to the employee by email, so the experience
  stays the same.
- Keep the forward-to-address path working. The button is an addition, not
  a replacement.
Done when: a message reported with the button arrives with
"headers_unavailable" false and gets a full analysis, tested on my own
mailbox; and the README explains installation step by step.
</phase>

</phases>

<out_of_scope>
Multiple organizations in one deployment, payment, user self-registration,
editing or deleting records from the dashboard, mobile apps, publishing the
add-in to a public store.
</out_of_scope>

<reminder>
1. One phase at a time: plan, wait for approval, build, test, summarize, stop.
2. Every value shown in the dashboard is hostile input: escape it, never
   render it.
3. For phase 8, research with current official docs first and tell me what
   you could not confirm.
Begin by reading PROMPT.md and PROGRESS.md and telling me where the project
stands.
</reminder>
