# Contributing to the phishing triage toolkit

Small changes to message parsing, scoring, disclosure controls and reporting are welcome. Include a synthetic message that reproduces the behavior and explain the expected analyst decision.

## Reproduce a result offline

Run these commands from the repository root with Python 3.10 or newer. CI covers 3.10 and 3.13. The standard library is sufficient.

```sh
python -m unittest discover -s tests -v
python phishing_triage.py samples/emails/credential-harvest.eml --intel-file samples/demo-intel.json --format json
```

The tests should finish with `OK`. The demo writes JSON to stdout with a score of 100 and a `malicious` verdict. Inspect `findings`, `authentication`, `intelligence` and `recommended_actions` to understand the score. The generation time varies. A successful report exits 0 even for a malicious verdict. Missing input files and argument errors exit 2. Handled processing and write errors exit 1.

## Before submitting

- Use invented messages and local intelligence fixtures. Keep online enrichment disabled during tests. Never submit real messages, addresses, API keys or live URLs.
- Exercise both Markdown and JSON for reporting changes. Preserve existing field names and exit behavior. Write test reports to fresh paths in a temporary directory.
- Include the Python version, the test result and any scoring change in your pull request. Follow the [security policy](SECURITY.md) for sensitive reports.
