# Vendored: MSAL.js for the browser

`msal-browser.min.js` is the unmodified `lib/msal-browser.min.js` from the npm
package `@azure/msal-browser` 5.32.0 (published 2026-12-18), under the MIT
license in `MSAL-LICENSE.txt`.

It is kept in the repository so the add-in needs no Node.js build step and
loads no script from a third-party CDN. The server serves it inside
`/addin/spamreporting.js`, because classic Outlook on Windows loads only that
one file.

Integrity of the npm tarball, checked when it was added:

```
sha512-y1d1a7pmVUU9Wm3QrZA5Ci0eO2wcdFsp3kpOb7qOTBeM2VdMJqWXdFKAvZep+CqyNecuZn854aKLIS9W8efkhw==
```

To update: download the new tarball from the npm registry, compare its
`sha512` with the `dist.integrity` the registry lists, copy
`package/lib/msal-browser.min.js` and `package/LICENSE` here, and update this
file and `tests/test_report_api.py` (which checks the version line).
