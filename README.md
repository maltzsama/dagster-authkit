# 🛡️ Dagster AuthKit

[![Python Version](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12%20|%203.13%20|%203.14-blue.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Build Status](https://github.com/maltzsama/dagster-authkit/workflows/CI/badge.svg)](https://github.com/maltzsama/dagster-authkit/actions)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg?logo=open-source-initiative&logoColor=white)](https://opensource.org/licenses/Apache-2.0)
[![Coverage](https://codecov.io/gh/maltzsama/dagster-authkit/branch/main/graph/badge.svg)](https://codecov.io/gh/maltzsama/dagster-authkit)
[![PyPI Version](https://img.shields.io/pypi/v/dagster-authkit?color=blue&logo=pypi&logoColor=white)](https://pypi.org/project/dagster-authkit/)
[![GitHub Repo stars](https://img.shields.io/github/stars/maltzsama/dagster-authkit?style=social)](https://github.com/maltzsama/dagster-authkit)
[![Downloads](https://img.shields.io/pypi/dm/dagster-authkit?logo=pypi&logoColor=white)](https://pypi.org/project/dagster-authkit/)
[![Downloads](https://static.pepy.tech/badge/dagster-authkit)](https://pepy.tech/project/dagster-authkit)

**Community authentication wrapper for self-hosted Dagster OSS.**

*Authentication, RBAC, and Audit logs for Dagster without touching internal code.*

---

## 🎯 What is this?

Dagster OSS has no auth. If you run it in a VPC or locally, anyone with the URL has full admin access.

**AuthKit solves this by wrapping the `dagster-webserver` command to add:**

* ✅ **Login Interface:** Simple username/password flow.
* ✅ **RBAC (4 Levels):** Granular control over who can do what.
* ✅ **Audit Logs:** JSON logs for monitoring who is doing what.
* ✅ **Multi-Backend:** Works with SQLite, Postgres, MySQL (via Peewee ORM) and Redis.

**No code changes required.** You don't touch your `repository.py` or `dagster.yaml`.

---

## ✨ What's New

See the [CHANGELOG](CHANGELOG.md), generated on each release.

---

## ⚠️ Upgrading from v0.3.x

1. **Set `DAGSTER_AUTH_SECRET_KEY`** in your environment. Generate one with:
   ```bash
   python -c 'import secrets; print(secrets.token_urlsafe(32))'
   ```
2. **If using proxy mode**, set `DAGSTER_AUTH_PROXY_TRUSTED_IPS` to your proxy's IP address.
3. **Database migration** happens automatically on first boot — no manual steps needed for SQLite/Postgres/MySQL. A `session_version` column is added to the `users` table.
4. **Role serialization** changed from string (`"ADMIN"`) to int (`40`) in session cookies. Existing sessions continue to work (backward-compatible `from_dict`).

---

## 📂 Ready-to-Run Examples

We provide ready-to-use stacks for different scenarios in the `examples/` directory:

```bash
examples
├── authelia              # NEW! Authelia + Caddy + LDAP SSO (Docker)
│   ├── Makefile
│   ├── docker-compose.yml
│   ├── Caddyfile
│   └── authelia/
├── kubernetes            # NEW! Minikube deployment
│   ├── Makefile
│   └── k8s/
├── ldap                  # Active Directory integration (**Experimental**)
│   ├── Makefile
│   ├── docker-compose.yml
│   └── ldap-bootstrap.ldif
├── postgresql_redis      # Recommended production setup
│   ├── Makefile
│   └── docker-compose.yml
└── quickstart-sqlite     # Simple local testing
    ├── Makefile
    └── docker-compose.yml
```

### How to run

Pick a scenario, go into the folder, and check the `Makefile`.

**1. Authelia SSO (Docker)**
Complete SSO with Authelia, Caddy, and OpenLDAP:
```bash
cd examples/authelia
make up
# Access: https://auth.company.com (admin/password123)
# Then:   https://dagster.company.com
```

**2. Kubernetes (Minikube)**
Same stack running on Kubernetes:
```bash
cd examples/kubernetes
make build  # Build the Docker image inside Minikube
make up     # Deploy everything
# In another terminal: make connect (runs minikube tunnel)
# Add to /etc/hosts: $(minikube ip) auth.company.com dagster.company.com
```

**3. Standard Setup (Postgres + Redis)**
```bash
cd examples/postgresql_redis
make up
```

**4. Local Quickstart (SQLite)**
```bash
cd examples/quickstart-sqlite
make up
```

**5. LDAP/AD Testing** ⚠️ **EXPERIMENTAL**
```bash
cd examples/ldap
make up
```

---

## 🚀 Manual Installation (Python)

If you aren't using Docker, you can install via pip.

```bash
# For local testing (SQLite)
pip install dagster-authkit[sqlite]

# For server usage (Postgres + Redis recommended)
pip install dagster-authkit[postgresql,redis]

# For LDAP/Active Directory integration (**Experimental**)
pip install dagster-authkit[ldap]

```

**Usage:**

Every `dagster-authkit` command, including the user management ones, needs `DAGSTER_AUTH_SECRET_KEY` and refuses to start without it (unless `DAGSTER_AUTH_ENV` is set to something other than `production`, which generates a throwaway key). Keep the value stable: changing it signs everybody out.

```bash
export DAGSTER_AUTH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

# SQLite is the default, in ./dagster_auth.db (relative to the current directory).
# For PostgreSQL, and optionally Redis sessions:
# export DAGSTER_AUTH_DATABASE_URL=postgresql://user:password@localhost:5432/dagster_auth
# export DAGSTER_AUTH_REDIS_URL=redis://localhost:6379/0

# Initialize the database and create the first admin (prompts for username and password)
dagster-authkit init-db --with-admin

# Run Dagster (replaces the standard 'dagster-webserver' command)
dagster-authkit -f your_pipeline.py -h 0.0.0.0 -p 3000
```

Session cookies are marked `Secure` by default, so serve the UI over HTTPS. To test over plain HTTP, set `DAGSTER_AUTH_COOKIE_SECURE=false`.

**Proxy mode** (Authelia, OAuth2 Proxy) trusts the user headers sent by the proxy, so it does not start until you list the proxy's IP addresses (or set `DAGSTER_AUTH_PROXY_TRUST_ALL=true`, listed under Other settings below). Keep the same `DAGSTER_AUTH_SECRET_KEY` exported above:

```bash
export DAGSTER_AUTH_BACKEND=proxy
export DAGSTER_AUTH_PROXY_TRUSTED_IPS=10.0.0.5  # exact IPs, comma-separated (no CIDR ranges)
export DAGSTER_AUTH_PROXY_LOGOUT_URL=https://auth.yourcompany.com/logout
dagster-authkit -f your_pipeline.py -h 0.0.0.0 -p 3000
```

The login redirect is the proxy's job (in Authelia, `authelia_url`): AuthKit answers `401` to requests without the user header, so it has no login URL setting. `DAGSTER_AUTH_PROXY_LOGOUT_URL` is where the **Sign Out** link sends the browser.

### ☸️ Helm (Kubernetes)

The chart is published as an OCI artifact on GHCR, together with the container image:

```bash
helm upgrade --install dagster-authkit oci://ghcr.io/maltzsama/charts/dagster-authkit \
  --set authkit.secretKey="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  --set authkit.adminPassword="your-admin-password"
```

See the [chart README](https://github.com/maltzsama/dagster-authkit/blob/main/helm/dagster-authkit/README.md) for configuration and examples.

---

## 🔐 Roles (RBAC)

We provide **4 levels** of access. Permissions are enforced via GraphQL query analysis.

| Role | Description |
|------|-------------|
| **Admin** | Full access. Can manage users, settings, and all pipelines. |
| **Editor** | Can modify assets and codebase (if allowed) and manage runs. |
| **Launcher** | Can launch runs and re-execute jobs, but cannot modify code/assets. |
| **Viewer** | Read-only. Can view runs and assets. GraphQL mutations are blocked. |

**How it works:** AuthKit analyzes GraphQL queries using the official GraphQL parser to accurately identify mutations and block unauthorized actions. Mutations AuthKit does not know require `ADMIN` by default (`DAGSTER_AUTH_UNKNOWN_MUTATION_ROLE`).

---

## 🔒 LDAP TLS options

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_LDAP_USE_TLS` | `false` | Use LDAPS. |
| `DAGSTER_AUTH_LDAP_CA_CERT` | – | CA bundle used to verify the server certificate. Without it the certificate is **not** verified (a warning is logged). |
| `DAGSTER_AUTH_LDAP_TLS_VALID_NAMES` | – | Comma-separated *exact* certificate identities (hostnames) to accept in the server certificate, in addition to the host in `LDAP_SERVER`. Use this when connecting through a TCP proxy or a Kubernetes service name that the directory's certificate does not contain. These are expected hostnames, not a way to disable hostname verification — `*` is rejected, since ldap3 treats it as a wildcard that bypasses verification entirely. Only applies when `CA_CERT` is set. |
| `DAGSTER_AUTH_LDAP_NO_TLS_V1_3` | `false` | Opt-in compatibility workaround for confirmed TLS 1.3 handshake failures: set to `true` to disable TLS 1.3 specifically. Only enable it if you've confirmed the handshake fails with TLS 1.3 and succeeds once it's disabled — `SSL: UNEXPECTED_EOF_WHILE_READING` is one possible symptom but is not specific to TLS 1.3. The remaining allowed protocol policy still comes from the underlying SSL context/runtime, not from this flag. |

---

## 🏷️ Run attribution

Opt-in. When enabled, runs and backfills launched through the UI or the GraphQL API via one of
the mutations below are tagged with the logged-in user, e.g. `authkit/user=jdoe`, so you can see
who launched a run in its tags and filter runs by tag.

This is attribution for launches covered by AuthKit, not a complete or immutable audit trail:
coverage is limited to the mutations listed below, a tag is a mutable run attribute that anyone
with run-edit access could change afterwards, and runs started by schedules or sensors have no
AuthKit user to attribute (see Limitations).

| Variable | Default | |
|----------|---------|--|
| `DAGSTER_AUTH_RUN_TAGS_ENABLED` | `false` | Set to `true` to turn attribution on |
| `DAGSTER_AUTH_RUN_TAG_USER_KEY` | `authkit/user` | Tag key. Kept outside the `dagster/` namespace Dagster reserves for its own tags |

This works with every backend, not only LDAP.

**How it works.** The middleware already parses every `POST /graphql` body for RBAC. For the mutations that create runs, it adds the tag to the request before Dagster sees it. It uses only the public GraphQL schema, so nothing inside Dagster is patched. These mutations are covered:

| Mutation | Where the tag goes |
|----------|-------------------|
| `launchRun`, `launchPipelineExecution` | `executionParams.executionMetadata.tags` |
| `launchMultipleRuns` | each entry of `executionParamsList` |
| `launchRunReexecution`, `launchPipelineReexecution` | `executionParams…tags` or `reexecutionParams.extraTags` |
| `launchPartitionBackfill` | `backfillParams.tags` |

Arguments given inline in the query, through `variables`, or mixed, are all handled, as are fragments, aliases and variable defaults.

**Security properties**
- A tag with the same key sent by the client is removed first, so users cannot attribute a run to somebody else.
- If a launch request cannot be tagged safely (unexpected shape), it is rejected with `400` instead of letting an unattributed run through.
- RBAC is checked before tagging, so a user without launch permission is refused as before.
- Dagster does not accept mutations over its WebSocket endpoint, so the HTTP path is the only one to cover.

**Limitations.** This is attribution for the launches AuthKit covers, not a complete or
immutable audit trail — treat it as a convenience for "who launched this", not as evidence
that would hold up under tampering.
- This only covers runs launched through AuthKit's middleware, i.e. `POST /graphql` requests
  it authenticates and rewrites. Runs created directly via the Dagster Python API
  (e.g. `instance.submit_run`, `job.execute_in_process`), by `dagster-daemon` schedules and
  sensors, or through any other path that reaches Dagster without going through that
  middleware have no AuthKit session to attribute, so they are not tagged.
- Re-executing a backfill (`reexecutePartitionBackfill`) keeps the tags of the original backfill.
- On re-execution the new user replaces the parent run's `authkit/user` tag because Dagster applies `extraTags` last. This was verified on Dagster 1.13; it relies on that ordering.
- The tag is a mutable run attribute: anyone with run-edit access in Dagster can change or remove it after the fact, so don't rely on it where tamper-evidence matters.
- The default tag key, `authkit/user`, is deliberately outside the `dagster/` namespace Dagster reserves for its own tags. If you override `DAGSTER_AUTH_RUN_TAG_USER_KEY` back into that namespace, you take on the risk of colliding with a current or future Dagster-owned tag.
- Only tested against the Dagster versions in CI; if you run a Dagster version near the edges of the supported range (`dagster>=1.10.8,<2.0.0`), verify attribution still works after upgrading, since it depends on the shape of Dagster's GraphQL schema.

---

## 🏢 LDAP / Active Directory roles

With `DAGSTER_AUTH_BACKEND=ldap`, users authenticate with a bind as themselves and get a role from their group membership. There are two ways to map groups to roles.

**Pattern** (existing): `DAGSTER_AUTH_LDAP_GROUP_PATTERN='cn=dagster-{role},ou=groups,dc=example,dc=com'` expects one group per role named `admins`, `editors`, `launchers`, `viewers`.

**Explicit group DNs** (for directories where the group names and OUs don't follow a pattern, e.g. Active Directory):

```bash
DAGSTER_AUTH_LDAP_USER_FILTER='(&(objectClass=person)(sAMAccountName={username}))'
DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE=sAMAccountName   # canonical username in sessions, audit log, run tags
DAGSTER_AUTH_LDAP_GROUP_ADMIN='CN=dagster-admins,OU=Groups,DC=corp,DC=example'
DAGSTER_AUTH_LDAP_GROUP_VIEWER='CN=dagster-users,OU=Groups,DC=corp,DC=example'
# DAGSTER_AUTH_LDAP_GROUP_EDITOR / DAGSTER_AUTH_LDAP_GROUP_LAUNCHER work the same way
DAGSTER_AUTH_LDAP_NESTED_GROUPS=true   # members of nested groups count too (Active Directory)
DAGSTER_AUTH_LDAP_REQUIRE_GROUP=true   # users in none of the groups are refused instead of becoming VIEWER
```

You only need to set the roles you use. The example above gives `dagster-admins` full access and `dagster-users` read-only access.

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_LDAP_GROUP_ADMIN` / `_EDITOR` / `_LAUNCHER` / `_VIEWER` | – | Group DN(s) that grant the role. Several DNs are separated by `;` (DNs contain commas). Wins over `GROUP_PATTERN` for that role. |
| `DAGSTER_AUTH_LDAP_NESTED_GROUPS` | `false` | Also match members of nested groups, using the `LDAP_MATCHING_RULE_IN_CHAIN` filter (`1.2.840.113556.1.4.1941`). **Active Directory only.** One search per mapped group per login. The bind account must be able to read the mapped groups. |
| `DAGSTER_AUTH_LDAP_REQUIRE_GROUP` | `false` | When `true` a user with no matching role cannot log in (default: they get `VIEWER`). Needs at least one role source: a group (`GROUP_<ROLE>`/`GROUP_PATTERN`) or `ROLE_ATTRIBUTE`; the constructor raises if none is configured. A role from `ROLE_ATTRIBUTE` also counts as a match. |
| `DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE` | – | Attribute to use as the username instead of what was typed on the login form, e.g. `sAMAccountName`. Must be single-valued and unique within the `USER_FILTER` search scope, and should be the same attribute `USER_FILTER` searches on (see note below) so that a user resolved at login can be found again later. |

Group DNs are compared case-insensitively, ignoring whitespace around `,` and `=`, and unescaping backslash-escaped characters (including `\XX` hex escapes), so equivalent DN representations always match. The highest matching role wins (`ADMIN` > `EDITOR` > `LAUNCHER` > `VIEWER`). A mapped group that does not exist in the directory is logged and skipped, so a typo in a DN never grants a role. The user is refused only when `REQUIRE_GROUP=true` and no other group or role-attribute match exists; otherwise they get the default `VIEWER` role.

**`USERNAME_ATTRIBUTE` identity note:** when the attribute is missing on a user's entry, AuthKit falls back to whatever the user typed on the login form — it does not fail the login. For that fallback to never produce an inconsistent identity, point `USER_FILTER` at the *same* attribute, e.g. `DAGSTER_AUTH_LDAP_USER_FILTER='(sAMAccountName={username})'` with `DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE=sAMAccountName`. With that pairing, the canonical username `authenticate()` returns can always be looked back up by `get_user()` through the same filter; mixing a `USERNAME_ATTRIBUTE` with a `USER_FILTER` keyed on a different attribute can let login and a later lookup disagree about who the user is.

**Nested groups validation note:** `NESTED_GROUPS` is covered by unit tests that mock the `LDAP_MATCHING_RULE_IN_CHAIN` contract (direct membership, multi-level/transitive membership, non-members, a missing mapped group, and a directory/permission failure), but mocks can't confirm the real matching-rule behavior or the service account's actual visibility into your directory. It's *also* covered by `tests/integration/test_ldap_ad_live.py`, which runs this backend against a real Active Directory domain controller (direct membership, two-level nested membership, and primary-group resolution) — see [`tests/integration/ad/README.md`](https://github.com/maltzsama/dagster-authkit/blob/main/tests/integration/ad/README.md) to run it locally or against your own staging AD, and `.github/workflows/ldap-ad-integration.yml` for how CI runs it on a schedule. Validate against a staging Active Directory before relying on this in production regardless; explicit group mappings and `REQUIRE_GROUP` do not depend on this feature and can be adopted independently.

---

## 📦 Backends

| Backend | Implementation | Status | Use Case |
|---------|---------------|--------|----------|
| **SQLite** | Peewee ORM | **Stable** | Local / Simple. Single instance only. |
| **PostgreSQL** | Peewee + `psycopg2` | **Stable** | Production. Recommended for Docker/K8s. |
| **MySQL/MariaDB** | Peewee + `mysql-connector` | **Stable** | Production. |
| **Redis** | Native `redis` | **Stable** | Session Storage + Distributed Rate Limiting. |
| **LDAP** | `ldap3` library | **Experimental** | Active Directory / OpenLDAP. Community maintained. |
| **Proxy** | Header-based | **Stable** | Authelia, OAuth2 Proxy, Traefik, Caddy. |
| **OpenID Connect**| Header-based | **Experimental** | OIDC providers (Google, GitHub, Okta, Keycloak) only through a proxy such as **Authelia**, in proxy mode. There is no native OAuth/OIDC backend: `DAGSTER_AUTH_BACKEND=oauth` is a placeholder: the server starts with a warning, and every login fails. |

**Redis sessions with the SQL backend:** each Redis session stores the user's `session_version`, and every request compares it with the database (the value is cached per process for 10 s). A password, role or deactivation change bumps the version and deletes the user's Redis sessions right away (if the process making the change, the CLI included, has `DAGSTER_AUTH_REDIS_URL` set), so a session the delete missed (a Redis error, a login racing the change) is still rejected within those 10 s. The check fails closed: while the database is unreachable, a Redis session is rejected once its cached version (at most 10 s old) has expired, instead of being trusted. Logout deletes the session from Redis even during a database outage. Sessions created before this check existed carry no version: they are not checked, so only the delete ends them.

---

## 🤖 Service Token (API clients)

Non-interactive clients that poll `/graphql` (Prometheus exporters, CI scripts) cannot go through the login form. Set a static service token to let them authenticate with a header instead:

```bash
export DAGSTER_AUTH_SERVICE_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
```

| Env var | Default | Purpose |
|---------|---------|---------|
| `DAGSTER_AUTH_SERVICE_TOKEN` | unset | Shared secret (min 32 chars). Feature is off when unset. |
| `DAGSTER_AUTH_SERVICE_TOKEN_HEADER` | `Dagster-Cloud-Api-Token` | Header carrying the token. |
| `DAGSTER_AUTH_SERVICE_TOKEN_ROLE` | `VIEWER` | Role granted to the token. |
| `DAGSTER_AUTH_SERVICE_TOKEN_USER` | `service-token` | Username shown in audit logs. |

```bash
curl -H "Dagster-Cloud-Api-Token: $DAGSTER_AUTH_SERVICE_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"query": "{ version }"}' https://dagster.yourcompany.com/graphql
```

The token goes through the same RBAC as any user, so a `VIEWER` token can run queries but every mutation is denied and audit-logged. It is a static, non-expiring credential: keep it at `VIEWER` unless the client really needs more. Session backends only (ignored in proxy mode); WebSocket subscriptions remain cookie-only.

---

## ⚙️ Other settings

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_BACKEND` | `sql` | `sql` (alias `sqlite`), `ldap`, `proxy` or `dummy` (testing only). |
| `DAGSTER_AUTH_DB` | `./dagster_auth.db` | SQLite file. Ignored when `DAGSTER_AUTH_DATABASE_URL` is set. |
| `DAGSTER_AUTH_ADMIN_USER` | `admin` | Name of the admin created from the next variable. |
| `DAGSTER_AUTH_ADMIN_PASSWORD` | – | SQL backend: creates that admin at server start if it does not exist. |
| `DAGSTER_AUTH_SESSION_MAX_AGE` | `86400` | Session lifetime in seconds (minimum 60). |
| `DAGSTER_AUTH_COOKIE_NAME` | `dagster_session` | Session cookie name. |
| `DAGSTER_AUTH_COOKIE_SAMESITE` | `lax` | `SameSite` attribute of the session cookie. |
| `DAGSTER_AUTH_RATE_LIMIT` | `true` | Login rate limiting. |
| `DAGSTER_AUTH_RATE_LIMIT_ATTEMPTS` | `5` | Attempts allowed within the window. |
| `DAGSTER_AUTH_RATE_LIMIT_WINDOW` | `300` | Window in seconds. |
| `DAGSTER_AUTH_REST_WRITE_ROLE` | `EDITOR` | Minimum role for `POST`, `PUT`, `PATCH` and `DELETE` requests outside GraphQL. |
| `DAGSTER_AUTH_METRICS_TOKEN` | – | When set, `/auth/metrics` requires it in the `X-Metrics-Token` header or the `token` query parameter. Without it the endpoint is open. |
| `DAGSTER_AUTH_UI_SAFE_MODE` | `true` | Show a corner menu if the user menu cannot be injected into the Dagster UI. |
| `DAGSTER_AUTH_DEBUG` | `false` | Verbose logging in the browser console. |

**Proxy backend:**

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_PROXY_USER_HEADER` | `Remote-User` | Header with the username. |
| `DAGSTER_AUTH_PROXY_GROUPS_HEADER` | `Remote-Groups` | Header with the groups. |
| `DAGSTER_AUTH_PROXY_EMAIL_HEADER` | `Remote-Email` | Header with the email. |
| `DAGSTER_AUTH_PROXY_NAME_HEADER` | `Remote-Name` | Header with the full name. |
| `DAGSTER_AUTH_PROXY_GROUP_PATTERN` | – | DN pattern such as `cn={role},ou=groups,dc=example,dc=com`. Without it, the groups `admins`, `editors`, `launchers` and `viewers` are matched by name. |
| `DAGSTER_AUTH_PROXY_TRUST_ALL` | `false` | Accept the headers from any address. Anyone who can reach the server can then impersonate any user. |

**LDAP backend** (role mapping options are under LDAP / Active Directory roles above):

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_LDAP_SERVER` | – | Required, e.g. `ldap://ldap.example.com:389`. |
| `DAGSTER_AUTH_LDAP_BASE_DN` | – | Required. Base of the user search. |
| `DAGSTER_AUTH_LDAP_BIND_DN` / `DAGSTER_AUTH_LDAP_BIND_PASSWORD` | – | Service account used to search the directory. |
| `DAGSTER_AUTH_LDAP_USER_FILTER` | `(uid={username})` | Filter that finds the user. |
| `DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE` | – | User attribute holding a role name, used when no group matches. |
| `DAGSTER_AUTH_LDAP_TIMEOUT` | `10` | Seconds to wait for the LDAP server, both to connect and for each response. |

---

## 📜 Logs

Audit events are printed to stdout as one JSON object per line, whatever the log level. `DAGSTER_AUTH_AUDIT_LOG=false` turns them off; no other value does.

| Variable | Default | Description |
|----------|---------|-------------|
| `DAGSTER_AUTH_LOG_LEVEL` | `INFO` | Level of AuthKit's own logs. Details about who is signing in (proxy groups, email and full name; LDAP DNs and group lists) are logged only at `DEBUG`, so treat `DEBUG` output as personal data. |
| `DAGSTER_AUTH_SHOW_SECRETS` | `false` | The startup summary redacts secrets and URL credentials. `true` prints them in plain text. |

---

## 🛠️ CLI Management

Manage users directly from the shell. Useful for CI/CD or admin tasks.

```bash
# Create a new launcher (--viewer is the default; also --editor and --admin)
dagster-authkit add-user bob --launcher

# Change a role: VIEWER, LAUNCHER, EDITOR or ADMIN
dagster-authkit change-role bob EDITOR

# Deactivate a user (asks for confirmation; --yes skips it)
dagster-authkit delete-user bob

# Reset password
dagster-authkit change-password bob

# List everyone
dagster-authkit list-users

# View RBAC permissions matrix
dagster-authkit list-permissions
```

---

## 🔮 Roadmap

### Current

* ✅ Username/password auth (bcrypt)
* ✅ 4-level RBAC (ADMIN/EDITOR/LAUNCHER/VIEWER)
* ✅ SQLite, PostgreSQL, MySQL, Redis support
* ✅ GraphQL mutation blocking with official AST parser
* ✅ LDAP backend (experimental)
* ✅ Proxy authentication (Authelia, Caddy, Traefik)
* ✅ Kubernetes example with full SSO stack
* ✅ Helm chart for Kubernetes deployments
* ✅ Redis session revocation and rate limiting
* ✅ Centralized UI templates
* ✅ CSRF protection
* ✅ Cross-pod session revocation (DB-backed `session_version`)
* ✅ WebSocket authentication (GraphQL subscriptions)
* ✅ Dual rate-limiting (username + IP)
* ✅ Proxy trusted IP allowlist
* ✅ Token-protected `/auth/metrics`
* ✅ Service token for non-interactive API clients
* ✅ Automated `CHANGELOG.md` generation

### Next

* 🔄 OIDC backend (beyond proxy mode)

**What we will NOT do:**

* ❌ Inject React code into Dagster UI (too brittle)
* ❌ Complex enterprise features (that's what Dagster+ is for)

---

## 🛡️ Security

This is the component that decides who gets into Dagster, so please report suspected
vulnerabilities privately rather than in a public issue: see [SECURITY.md](SECURITY.md)
for the supported versions, the private reporting link, and what is in scope.

## 🤝 Contributing

Found a bug? Want to add a feature?
Open a PR. If it works and keeps things simple, we'll merge it.

### Development setup

You need [uv](https://docs.astral.sh/uv/) and `make`.

```bash
make venv    # create .venv/
uv pip install -e ".[dev,sqlite,postgresql,mysql,redis,ldap]"
make test    # tests that need a live Redis or Active Directory are skipped
make lint    # ruff and black; reports problems but always exits 0
uv run ruff check .    # the lint check CI enforces
make helm-check        # only for chart changes; needs helm
```

`make dev` installs every extra, including `mariadb`, which fails to build unless [MariaDB Connector/C](https://mariadb.com/docs/connectors/mariadb-connector-c) is installed.

**Especially needed:**

- People with Active Directory experience to validate the LDAP backend
- Testing on different Dagster versions
- Helm chart contributions

---

## 📄 License

Apache 2.0 - see [LICENSE](https://github.com/maltzsama/dagster-authkit/blob/main/LICENSE)

---

## 🙏 Credits

Built by [Demetrius Albuquerque](https://github.com/demetrius-mp) because self-hosting Dagster shouldn't mean no auth.

Inspired by the community's need for a middle ground between "no auth" and "pay for Dagster+".
