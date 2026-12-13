# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public
issue for a vulnerability.

Include what you found, how to reproduce it, and which version or commit you
tested. You will get a reply when the report has been read, and credit in the
fix's release notes unless you ask not to be named.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

## Scope

What seal-shadow is meant to protect, and what it is not, is described in the
README's [Security model](README.md#security-model). Reports are especially
welcome for:

- a way to get an upstream secret out of the relay without the private key;
- a token the relay accepts that it did not sign;
- a token being unsealed outside its credential position, or beyond its
  method, path or lifetime limits;
- reaching a blocked (internal) address through the relay;
- reaching the admin API without the admin token.

Out of scope: use of a valid token within its limits, and attacks that need
the relay's private key, its memory, or `store.db` together with its
passphrase.
