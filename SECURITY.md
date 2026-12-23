# Security and data handling

Use a private Linux account and loopback access. Keep raw inputs, reports, database files, credentials and screenshots with identifiers outside version control. The service assumes a single operator and one process. Report excerpts can contain sensitive content. Treat downloaded Markdown as untrusted text and disable active HTML and remote content when rendering.

To report an issue, use private vulnerability reporting if enabled or contact the maintainer privately. Include the affected revision, a minimal synthetic input and observed behavior. Omit live logs, credentials and session cookies.

Before upgrading, stop the application and copy the database and any SQLite sidecar files together to a directory restricted to the operator. Test restoration on a separate copy. Never overwrite the only copy of a case.
