# DocVault Semgrep rules

Project-specific rules, run by `scripts/ci/scan.sh semgrep` next to the public packs `p/default` and `p/owasp-top-ten`. They are blocking (`ERROR`).

The public packs found only two of the seven planted flaws (F02, F07). These rules encode the patterns behind three of the flaws they missed, so the same mistakes cannot come back unnoticed:

| Rule | Flaw | What it flags |
| --- | --- | --- |
| `docvault-route-missing-access-check` | F01 | A route with `{document_id}` in its path that loads a document with `get_document()` and no `can_read()` check |
| `docvault-jinja-safe-filter` | F03 | The `|safe` filter in a template, which turns off output escaping |
| `docvault-cookie-not-httponly` | F03 | A cookie set with `httponly=False` |
| `docvault-path-from-request` | F04 | A file path built with `os.path.join()` from a client's file name or a string route parameter |

They were written after the flaws were known, so they prove that the patterns are now guarded, not that a rule writer could have predicted them. The F01 rule knows this code base's helpers (`get_document`, `can_read`); it is a regression guard, not a general access-control checker.

Each rule has a test file with the same name: `# ruleid:` marks a line that must match, `# ok:` a line that must not. `scan.sh` runs `semgrep --test` on this folder before the scan, and excludes the folder from the scan itself, since its test files are deliberately vulnerable.
