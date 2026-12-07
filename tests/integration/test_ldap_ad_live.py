"""
Integration tests: dagster_authkit/auth/backends/ldap.py against a real Active
Directory domain controller.

The unit tests in tests/test_auth_ldap.py mock ldap3 entirely: they verify AuthKit's
own control flow (which search is issued, which connection is reused, how a response
is interpreted), but they cannot verify the LDAP_MATCHING_RULE_IN_CHAIN nested-group
matching-rule contract, Active Directory's actual objectSid/primaryGroupID encoding,
or the exact shape of a response from a real, multi-partition directory server. Three
bugs were only found by actually running this backend against a real AD/Samba AD DC:

* _resolve_primary_group_dn corrupted the SID parse because ldap3 returns objectSid as
  an already-formatted "S-1-5-..." string once the AD schema is loaded, not raw bytes.
* The primary-group lookup used the end user's bind during login instead of a
  service-bound connection, so it could fail where get_user() succeeded.
* list_users() raised KeyError('dn') on searchResRef cross-partition referral entries,
  which a real multi-partition AD domain controller includes in a SUBTREE search's
  response but a single-partition mock never would.

These tests exercise the real LDAPAuthBackend (authenticate/get_user/list_users)
against a real domain to catch this class of bug going forward, and as the "validate
NESTED_GROUPS against a real Active Directory before merging" check requested in
review. See tests/integration/ad/README.md for how to stand up a DC and run these.

Requires a live AD; skipped unless AUTHKIT_TEST_AD_* env vars are set.
"""

import os

import pytest

from dagster_authkit.auth.backends.base import Role

pytest.importorskip("ldap3")

AD_SERVER = os.getenv("AUTHKIT_TEST_AD_SERVER")
AD_BASE_DN = os.getenv("AUTHKIT_TEST_AD_BASE_DN")
AD_BIND_DN = os.getenv("AUTHKIT_TEST_AD_BIND_DN")
AD_BIND_PASSWORD = os.getenv("AUTHKIT_TEST_AD_BIND_PASSWORD")
AD_USER_PASSWORD = os.getenv("AUTHKIT_TEST_AD_USER_PASSWORD", "TestPass123!")

pytestmark = pytest.mark.skipif(
    not (AD_SERVER and AD_BASE_DN and AD_BIND_DN and AD_BIND_PASSWORD),
    reason=(
        "AUTHKIT_TEST_AD_SERVER/_BASE_DN/_BIND_DN/_BIND_PASSWORD not set "
        "(see tests/integration/ad/README.md to stand up a test AD)"
    ),
)

from dagster_authkit.auth.backends.ldap import LDAPAuthBackend  # noqa: E402

# Object layout provisioned by tests/integration/ad/provision.sh:
#   ad-direct-user  -- member of dagster-admins (direct)
#   ad-nested-user  -- member of dagster-admins, which is a member of
#                      dagster-admins-parent (two-level nested membership)
#   ad-plain-user   -- no explicit group membership; only the AD *primary*
#                      group ("Domain Users") applies
ADMINS_GROUP = f"CN=dagster-admins,CN=Users,{AD_BASE_DN}"
ADMINS_PARENT_GROUP = f"CN=dagster-admins-parent,CN=Users,{AD_BASE_DN}"
DOMAIN_USERS_GROUP = f"CN=Domain Users,CN=Users,{AD_BASE_DN}"
MISSING_GROUP = f"CN=does-not-exist,CN=Users,{AD_BASE_DN}"


def _backend(**extra) -> LDAPAuthBackend:
    config = {
        "DAGSTER_AUTH_LDAP_SERVER": AD_SERVER,
        "DAGSTER_AUTH_LDAP_BASE_DN": AD_BASE_DN,
        "DAGSTER_AUTH_LDAP_BIND_DN": AD_BIND_DN,
        "DAGSTER_AUTH_LDAP_BIND_PASSWORD": AD_BIND_PASSWORD,
        # sAMAccountName, not uid: this is a real AD, not OpenLDAP. objectCategory=person
        # excludes groups/computers, which also carry sAMAccountName in AD.
        "DAGSTER_AUTH_LDAP_USER_FILTER": (
            "(&(objectClass=user)(objectCategory=person)(sAMAccountName={username}))"
        ),
    }
    config.update(extra)
    return LDAPAuthBackend(config)


class TestDirectAndNestedMembership:
    def test_direct_group_membership_grants_role(self):
        backend = _backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_GROUP)
        user = backend.authenticate("ad-direct-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.ADMIN

    def test_wrong_password_is_rejected(self):
        backend = _backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_GROUP)
        assert backend.authenticate("ad-direct-user", "not-the-password") is None

    def test_direct_only_matching_misses_nested_membership(self):
        """Without NESTED_GROUPS, direct comparison against memberOf can't see that
        ad-nested-user's group (dagster-admins) is itself a member of
        dagster-admins-parent."""
        backend = _backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_PARENT_GROUP)
        user = backend.authenticate("ad-nested-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.VIEWER  # no match -> default

    def test_nested_group_membership_resolved_via_matching_rule(self):
        """With NESTED_GROUPS, the real LDAP_MATCHING_RULE_IN_CHAIN query resolves the
        two-level membership (ad-nested-user -> dagster-admins -> dagster-admins-parent)."""
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_PARENT_GROUP,
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
        )
        user = backend.authenticate("ad-nested-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.ADMIN

    def test_non_member_refused_under_require_group(self):
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_GROUP,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        assert backend.authenticate("ad-plain-user", AD_USER_PASSWORD) is None

    def test_missing_mapped_group_is_skipped_not_fatal(self):
        """A mapped group DN that doesn't exist in the directory must not break
        resolution of the groups that do (nested mode hits the group's DN directly,
        so this is the path real AD returns noSuchObject on)."""
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=MISSING_GROUP,
            DAGSTER_AUTH_LDAP_GROUP_VIEWER=ADMINS_GROUP,
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
        )
        user = backend.authenticate("ad-direct-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.VIEWER


class TestPrimaryGroupMembership:
    """Regression coverage for the two primary-group bugs fixed in this PR: the
    objectSid-as-formatted-string parse, and the login path's use of a user-bound
    rather than service-bound connection. Both only surfaced against a real AD."""

    def test_primary_group_only_membership_is_resolved(self):
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_VIEWER=DOMAIN_USERS_GROUP,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        user = backend.authenticate("ad-plain-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.VIEWER

    def test_authenticate_and_get_user_agree(self):
        """authenticate() resolves the primary group through the end user's login
        connection; get_user() through the service account. Both must agree."""
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_VIEWER=DOMAIN_USERS_GROUP,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        authed = backend.authenticate("ad-plain-user", AD_USER_PASSWORD)
        looked_up = backend.get_user("ad-plain-user")
        assert authed is not None and looked_up is not None
        assert authed.role == looked_up.role == Role.VIEWER

    def test_nested_mode_also_resolves_primary_group(self):
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_VIEWER=DOMAIN_USERS_GROUP,
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        user = backend.authenticate("ad-plain-user", AD_USER_PASSWORD)
        assert user is not None
        assert user.role == Role.VIEWER


class TestListUsers:
    def test_matches_authenticate_and_tolerates_referrals(self):
        """A domain-wide SUBTREE search against a real, multi-partition AD returns
        searchResRef referral entries alongside the real results; list_users must
        not crash on them (regression test for the KeyError('dn') bug) and must
        agree with authenticate()/get_user() on every listed user's role."""
        backend = _backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=ADMINS_GROUP,
            DAGSTER_AUTH_LDAP_GROUP_VIEWER=DOMAIN_USERS_GROUP,
        )
        users = {u.username: u.role for u in backend.list_users()}
        assert users.get("ad-direct-user") == Role.ADMIN
        assert users.get("ad-nested-user") == Role.ADMIN
        assert users.get("ad-plain-user") == Role.VIEWER
