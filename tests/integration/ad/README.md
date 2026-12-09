# LDAP backend vs. a real Active Directory

`tests/integration/test_ldap_ad_live.py` runs the real `LDAPAuthBackend`
(`authenticate`/`get_user`/`list_users`) against a real Active Directory domain
controller. It's skipped unless `AUTHKIT_TEST_AD_*` env vars are set — the unit
tests in `tests/test_auth_ldap.py` mock `ldap3` entirely, so they can verify
AuthKit's own control flow but not the `LDAP_MATCHING_RULE_IN_CHAIN` nested-group
matching rule, Active Directory's `objectSid`/`primaryGroupID` encoding, or the
exact response shape a real, multi-partition directory server returns. All three
have caused real bugs that the mocked suite could not catch (see the module
docstring).

## Run it locally with Docker

This spins up a disposable [Samba Active Directory domain
controller](https://hub.docker.com/r/diegogslomp/samba-ad-dc) — a real AD-compatible
LDAP server, not a stand-in like OpenLDAP (which doesn't implement AD's matching
rules, `objectSid`, or `primaryGroupID`). Domain provisioning takes about a minute.

```bash
# 1. Start the domain controller (needs --privileged; Samba runs its own DNS/KDC/etc).
docker run -d --privileged --name ad-dc \
  -e REALM='AUTHKIT.TEST' -e DOMAIN='AUTHKIT' -e ADMIN_PASS='Passw0rd123!' \
  -e DNS_FORWARDER='8.8.8.8' -e BIND_NETWORK_INTERFACES=false \
  -p 389:389 -p 636:636 \
  diegogslomp/samba-ad-dc:latest

# 2. Wait for it to report healthy.
docker inspect -f '{{.State.Health.Status}}' ad-dc   # repeat until "healthy"

# 3. Create the users/groups the tests expect.
docker exec -i ad-dc bash -s < tests/integration/ad/provision.sh

# 4. Run the tests.
export AUTHKIT_TEST_AD_SERVER='ldap://localhost:389'
export AUTHKIT_TEST_AD_BASE_DN='DC=authkit,DC=test'
export AUTHKIT_TEST_AD_BIND_DN='AUTHKIT\Administrator'
export AUTHKIT_TEST_AD_BIND_PASSWORD='Passw0rd123!'
pytest tests/integration/test_ldap_ad_live.py -v

# 5. Tear it down.
docker rm -f ad-dc
```

CI runs the same steps on a schedule and via manual dispatch — see
`.github/workflows/ldap-ad-integration.yml` — rather than on every PR, since
`--privileged` and a full domain provisioning make it noticeably heavier and
slower than the rest of the suite.

## Validating against your own staging Active Directory

The tests only need an account that can bind and read the directory
(`AUTHKIT_TEST_AD_BIND_DN`/`_BIND_PASSWORD`) and the object layout below created
somewhere under `AUTHKIT_TEST_AD_BASE_DN`. `provision.sh` creates this layout via
`samba-tool`; against a real Windows AD, create the equivalent with `dsadd`/ADUC/
PowerShell's `New-ADUser`/`New-ADGroup` instead:

| Object | Membership |
|---|---|
| `ad-direct-user` | member of `dagster-admins` (direct) |
| `ad-nested-user` | member of `dagster-admins`, which is a member of `dagster-admins-parent` (two-level nested) |
| `ad-plain-user` | no explicit group; only the AD *primary* group ("Domain Users") applies |

All three test users' passwords default to `TestPass123!` (override with
`AUTHKIT_TEST_AD_USER_PASSWORD` if your policy requires something else).
