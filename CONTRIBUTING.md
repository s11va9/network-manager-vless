# Contributing

Thank you for helping! Bug reports, fixes and new features are welcome.

## Reporting bugs

Include the distribution, desktop, plugin, NetworkManager and Xray-core versions.
On 0.9.0 or later, use `nm-vless check --redact`. For a failing connection,
`nm-vless test --redact "<connection>"` hides the destinations and skips the exit
IP lookup. This test sends real requests through the configured server.

Review the output before posting it. Omit the command line and remove profile names,
IDs, addresses, domains, file paths, passwords, server links and subscription URLs.
Older logs can include provider details. Share only necessary, redacted excerpts.
Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Changes

1. Read [docs/development.md](docs/development.md) and run `make check`.
2. Keep changes focused and add tests for new behaviour.
3. Update `CHANGELOG.md` (*Unreleased*) and the documentation for user-visible changes.
4. Include new build inputs in `build-aux/package-files` and run `make secrets`
   after staging. Use synthetic data in tests, screenshots and documentation.
5. Start commit messages with a short summary, then explain what changed and why.

By contributing you agree that your work is licensed under GPL-2.0-or-later.
