# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Scope

- Submitted for signing: `TcpWire.exe` only, built from this repository by GitHub Actions.
- Never submitted: `wintun.dll` (third-party [Wintun](https://www.wintun.net) under its own Prebuilt Binaries License, redistributed unmodified) and the release `.zip`.

## Roles

Single maintainer holding all roles (author, reviewer, approver): [@MarisKori](https://github.com/MarisKori). The approver manually approves every signing request. Multi-factor authentication is enabled on GitHub and SignPath.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. TcpWire exchanges traffic only with peers its users have configured.
