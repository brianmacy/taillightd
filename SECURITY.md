# Security

taillightd runs as root and forwards other machines' traffic, so a security bug in it matters.

## Reporting a vulnerability

Please report it privately through GitHub: on this repository's **Security** tab, choose
**Report a vulnerability** ([direct link](https://github.com/brianmacy/taillightd/security/advisories/new)).
Do not open a public issue for it.

Say what you found, the version or commit, and how to reproduce it. You will get an answer there,
and the fix and advisory are published together once a release has it.

## Supported versions

Only the newest release, and `main`, get fixes.

## What CI checks

Every change runs `cargo deny`, `cargo audit` and `cargo vet` on the dependencies, and
[zizmor](https://docs.zizmor.sh/) on the workflows. Every action is pinned by commit, and
releases carry build provenance attestations (see the README).
