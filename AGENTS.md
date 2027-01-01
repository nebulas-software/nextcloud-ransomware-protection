# Repository instructions

Read [README.md](README.md) for the product and its development checks, and [SECURITY.md](SECURITY.md) for vulnerability reports.

## Generic and configurable features

- Build every feature so that any Nextcloud server can use it. Never hardcode a server, organization, user, path, message recipient or organization-specific rule in code.
- Make every organization-specific value configurable from the Nextcloud administration settings, with a safe generic default. A value that can only be changed in the database, with `occ` or in code does not meet this rule.
- When you generalize an existing behavior, keep the current settings of installed servers through an upgrade step in the app.
- Keep organization names and vocabulary out of code, translations and default texts.
- Never expose secrets in the interface or in logs, and never weaken a protection to make it configurable.
- If a requirement cannot be made generic or configurable, stop and ask the maintainers before implementing it.
