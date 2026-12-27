# Security policy

NetworkManager-vless runs code as root and handles VPN credentials, so security reports
are taken seriously.

## Reporting a vulnerability

Use the repository's private security advisory feature ("Report a vulnerability").
Include the affected version, impact and steps to reproduce with synthetic data.
Omit real links, access tokens, connection files, raw logs and subscription exports.
If you shared a credential publicly, revoke or rotate it with the provider.
You should receive a reply within a week.

## Scope

The project covers the service (`nm-vless-service`), CLI, GTK manager, editor,
secret agent helper, generated Xray configuration, installed policies and units,
packaging, subscription sync, routes and optional kill switch. See the
[architecture](docs/architecture.md) for the security design.

Please report issues in Xray-core, NetworkManager or the underlying protocols to
their maintainers. Let us know privately if the bundled version is affected.

## Supported versions

Only the latest release receives security fixes.
