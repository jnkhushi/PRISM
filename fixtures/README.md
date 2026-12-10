# Review fixtures

`sample-pr/` is a controlled, fictional pull request used to demonstrate and test PRISM's
review pipeline. It is **not** a GitHub repository and is never presented as one.

- `base/` and `head/` are the file trees before and after the pull request.
- `pr.json` holds the pull request's metadata.
- `recorded/` holds raw scanner output from a real run of the `prism-scanners` image on this
  exact fixture, used to replay the scanner step where Docker is unavailable (the public demo).

The Python files are **intentionally insecure** and are never imported, installed or run. The
credential in `head/refunds/settings.py` is a fake value created for this fixture.
