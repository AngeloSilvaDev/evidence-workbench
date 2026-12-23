# Contributing

Use the local setup in README.md. Add a synthetic regression case for each parser or storage fix. Run the unittest suite and the SSH benchmark. For interface changes, run the Playwright check on a host with loopback support and verify keyboard navigation. Document schema changes and confirm that reports created by the previous version still open.

Use only synthetic inputs and omit database files, browser profiles, credentials and real identifiers. Describe detection trade-offs, including missed and incorrectly flagged cases.
