# Security policy

dagster-authkit is the authentication and RBAC layer in front of your Dagster webserver,
so a bug here is a bug in your deployment's access control. Please report suspected
vulnerabilities privately — a public issue tells everyone what to exploit.

## Supported versions

Security fixes go to the latest minor release only, shipped as a new patch on that line
and listed in the [changelog](CHANGELOG.md).

| Version | Supported |
|---------|-----------|
| 1.3.x   | ✅        |
| < 1.3   | ❌        |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting, which opens a draft advisory only you and
the maintainer can see:

**https://github.com/maltzsama/dagster-authkit/security/advisories/new**

If you cannot use GitHub, email **demetrius.albuquerque@yahoo.com.br** with
`dagster-authkit security` in the subject line.

Do not open a public issue, and do not test against a deployment you do not own.

### What to include

- The AuthKit version (`pip show dagster-authkit` or the image tag) and the Dagster
  version.
- The auth backend in play (`dagster_auth.backends`: `sql`/`sqlite`, `ldap`, `proxy`,
  `oauth`) and the session backend (cookie or Redis).
- The deployment shape, when it matters: single process or several workers, behind a
  reverse proxy, and any non-default `DAGSTER_AUTH_*` setting.
- Reproduction steps or a proof of concept, and the impact you believe it has.

## What happens next

- We aim to acknowledge a report within **5 business days**, and to agree on severity
  with you before any fix is written.
- The fix is prepared privately and ships as a patch release; the advisory is published
  at the same time, with a CVE requested from GitHub. Nothing is published while a
  vulnerable version is still the latest release.
- You are credited in the advisory unless you ask otherwise.

## Scope

In scope:

- Authentication bypass, session fixation, session revocation bypass, privilege
  escalation, RBAC bypass, and audit-logging bypass.
- CSRF, identity or header spoofing (for example in `proxy` mode), and credential or
  session token leakage — including through logs.
- Anything that lets an unauthenticated request reach Dagster, or lets an authenticated
  user act outside their role.

Out of scope:

- Vulnerabilities in Dagster, the database driver, the LDAP/AD server, or your reverse
  proxy — report those upstream.
- Dependency CVEs. Dependabot watches them here; a report helps only when we have missed
  a reachable path.
- Misconfiguration of your own deployment (a secret left at its default, a proxy that
  strips headers, LDAP over plaintext) unless the default itself is unsafe in a way the
  documentation does not say.
- Findings that require an already-compromised host or admin credentials.

## Hardening your deployment

Some of the sharpest edges in a self-hosted auth layer are configuration, not code: set a
real `DAGSTER_AUTH_SECRET_KEY`, terminate TLS in front of the webserver, pin
`DAGSTER_AUTH_TRUSTED_PROXIES` to your proxy or load balancer, and keep both AuthKit and
Dagster patched. The settings are documented in the
[README](https://github.com/maltzsama/dagster-authkit#readme).
