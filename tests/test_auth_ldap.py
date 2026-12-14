"""
Unit tests for dagster_authkit/auth/backends/ldap.py

Covers:
- Initialisation (config validation, TLS, server init, group patterns)
- authenticate (empty password, user not found, bind failure, success, exception)
- get_user (not found, success, exception)
- _find_user_dn (found, not found, exception, connection cleanup)
- _get_user_attributes (success, empty, exception, connection ownership)
- _determine_role (group match, priority, case insensitive, attribute fallback, manual search)
- _get_user_groups_manually (found, not found, exception)
- list_users (success, empty, exception)
- Write operations (add/delete/change_password/change_role all return False)
- Static/helper methods
"""

import logging
import struct
import sys
from unittest.mock import MagicMock

import pytest

from dagster_authkit.auth.backends.base import Role
from dagster_authkit.auth.backends.ldap import LDAPAuthBackend

# ---------------------------------------------------------------------------
# Fake ldap3 module fixture
# ---------------------------------------------------------------------------

MINIMAL_CONFIG = {
    "DAGSTER_AUTH_LDAP_SERVER": "ldap://localhost:389",
    "DAGSTER_AUTH_LDAP_BASE_DN": "dc=example,dc=com",
}


@pytest.fixture(autouse=True)
def fake_ldap3():
    """Inject a fake ldap3 module into sys.modules so tests don't need ldap3 installed."""
    fake = MagicMock()
    fake.SAFE_SYNC = "SAFE_SYNC"
    fake.SUBTREE = "SUBTREE"
    fake.BASE = "BASE"

    mock_conn = MagicMock()
    fake.Connection = MagicMock(return_value=mock_conn)
    fake.Server = MagicMock(return_value=MagicMock())
    fake.Tls = MagicMock(return_value=MagicMock())

    fake_conv = MagicMock()
    fake_conv.escape_filter_chars = lambda s: s

    saved = {}
    for mod_name in ["ldap3", "ldap3.utils", "ldap3.utils.conv"]:
        saved[mod_name] = sys.modules.get(mod_name)

    sys.modules["ldap3"] = fake
    sys.modules["ldap3.utils"] = MagicMock()
    sys.modules["ldap3.utils"].conv = fake_conv
    sys.modules["ldap3.utils.conv"] = fake_conv

    yield {"ldap3": fake, "connection": mock_conn, "server_cls": fake.Server, "tls_cls": fake.Tls}

    for mod_name, mod_val in saved.items():
        if mod_val is not None:
            sys.modules[mod_name] = mod_val
        else:
            sys.modules.pop(mod_name, None)


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def make_backend(config=None, **overrides):
    """Create an LDAPAuthBackend with optional config overrides."""
    cfg = dict(MINIMAL_CONFIG)
    if config:
        cfg.update(config)
    cfg.update(overrides)
    return LDAPAuthBackend(cfg)


# ---------------------------------------------------------------------------
# Initialisation
# ---------------------------------------------------------------------------


class TestInit:
    def test_minimal_config_creates_server(self):
        backend = make_backend()
        assert backend.server_uri == "ldap://localhost:389"
        assert backend.base_dn == "dc=example,dc=com"
        assert backend.bind_dn is None
        assert backend.bind_password is None
        assert backend.user_filter == "(uid={username})"
        assert backend.use_tls is False
        assert backend.ca_cert is None
        assert backend.role_attribute is None
        assert backend.group_mappings == {}

    def test_missing_server_raises(self):
        with pytest.raises(ValueError, match="Missing LDAP config"):
            make_backend({"DAGSTER_AUTH_LDAP_SERVER": ""})

    def test_missing_base_dn_raises(self):
        with pytest.raises(ValueError, match="Missing LDAP config"):
            make_backend({"DAGSTER_AUTH_LDAP_BASE_DN": ""})

    def test_tls_with_ca_cert(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_USE_TLS="true",
            DAGSTER_AUTH_LDAP_CA_CERT="/etc/ldap/ca.pem",
        )
        assert backend.use_tls is True
        assert backend.ca_cert == "/etc/ldap/ca.pem"

    def test_tls_valid_names_passed_to_tls(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_USE_TLS="true",
            DAGSTER_AUTH_LDAP_CA_CERT="/etc/ldap/ca.pem",
            DAGSTER_AUTH_LDAP_TLS_VALID_NAMES=" dc04.example.com, dc05.example.com ,",
        )
        assert backend.tls_valid_names == ["dc04.example.com", "dc05.example.com"]
        kwargs = fake_ldap3["tls_cls"].call_args.kwargs
        assert kwargs["valid_names"] == ["dc04.example.com", "dc05.example.com"]

    def test_tls_valid_names_rejects_wildcard(self, fake_ldap3):
        """ldap3 treats "*" in valid_names as disabling hostname verification entirely,
        not as an additional expected hostname, so it must be rejected here."""
        with pytest.raises(ValueError, match="TLS_VALID_NAMES.*must not contain"):
            make_backend(
                DAGSTER_AUTH_LDAP_USE_TLS="true",
                DAGSTER_AUTH_LDAP_CA_CERT="/etc/ldap/ca.pem",
                DAGSTER_AUTH_LDAP_TLS_VALID_NAMES="dc04.example.com, *",
            )

    def test_no_tls_v1_3_disables_tls13(self, fake_ldap3):
        import ssl

        make_backend(
            DAGSTER_AUTH_LDAP_USE_TLS="true",
            DAGSTER_AUTH_LDAP_CA_CERT="/etc/ldap/ca.pem",
            DAGSTER_AUTH_LDAP_NO_TLS_V1_3="true",
        )
        assert fake_ldap3["tls_cls"].call_args.kwargs["ssl_options"] == [ssl.OP_NO_TLSv1_3]

    def test_tls_v1_3_allowed_by_default(self, fake_ldap3):
        make_backend(DAGSTER_AUTH_LDAP_USE_TLS="true", DAGSTER_AUTH_LDAP_CA_CERT="/x.pem")
        assert fake_ldap3["tls_cls"].call_args.kwargs["ssl_options"] == []

    def test_tls_without_ca_cert(self, caplog):
        import logging

        caplog.set_level(logging.WARNING)
        backend = make_backend(DAGSTER_AUTH_LDAP_USE_TLS="true")
        assert backend.use_tls is True
        assert backend.ca_cert is None
        assert any("MITM" in msg for msg in caplog.messages)

    def test_group_pattern_creates_mappings(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        assert backend.group_mappings == {
            Role.ADMIN: "cn=admins,ou=groups,dc=example,dc=com",
            Role.EDITOR: "cn=editors,ou=groups,dc=example,dc=com",
            Role.LAUNCHER: "cn=launchers,ou=groups,dc=example,dc=com",
            Role.VIEWER: "cn=viewers,ou=groups,dc=example,dc=com",
        }

    def test_bind_credentials_stored(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_BIND_DN="cn=admin,dc=example,dc=com",
            DAGSTER_AUTH_LDAP_BIND_PASSWORD="secret",
        )
        assert backend.bind_dn == "cn=admin,dc=example,dc=com"
        assert backend.bind_password == "secret"

    def test_role_attribute_stored(self):
        backend = make_backend(DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title")
        assert backend.role_attribute == "title"

    def test_custom_user_filter(self):
        backend = make_backend(DAGSTER_AUTH_LDAP_USER_FILTER="(sAMAccountName={username})")
        assert backend.user_filter == "(sAMAccountName={username})"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_get_name(self):
        assert make_backend().get_name() == "ldap"

    def test_get_timeout_default(self):
        assert make_backend()._get_timeout() == 10

    def test_get_timeout_from_config(self):
        assert make_backend(DAGSTER_AUTH_LDAP_TIMEOUT="30")._get_timeout() == 30

    def test_get_timeout_invalid_returns_default(self):
        assert make_backend(DAGSTER_AUTH_LDAP_TIMEOUT="abc")._get_timeout() == 10

    def test_build_auth_user(self):
        backend = make_backend()
        attrs = {
            "displayName": ["John Doe"],
            "mail": ["john@example.com"],
            "cn": ["jdoe"],
        }
        user = backend._build_auth_user("jdoe", Role.EDITOR, attrs)
        assert user.username == "jdoe"
        assert user.role == Role.EDITOR
        assert user.email == "john@example.com"
        assert user.full_name == "John Doe"

    def test_build_auth_user_fallback_cn(self):
        backend = make_backend()
        attrs = {"cn": ["jdoe"]}
        user = backend._build_auth_user("jdoe", Role.VIEWER, attrs)
        assert user.full_name == "jdoe"

    def test_build_auth_user_fallback_username(self):
        backend = make_backend()
        user = backend._build_auth_user("jdoe", Role.VIEWER, {})
        assert user.full_name == "jdoe"

    def test_first_value_present(self):
        attrs = {"cn": ["jdoe", "other"]}
        assert LDAPAuthBackend._first_value(attrs, "cn") == "jdoe"

    def test_first_value_scalar(self):
        attrs = {"cn": "jdoe"}
        assert LDAPAuthBackend._first_value(attrs, "cn") == "jdoe"

    def test_first_value_scalar_empty_default(self):
        attrs = {"cn": "jdoe"}
        assert LDAPAuthBackend._first_value(attrs, "mail", "fallback") == "fallback"

    def test_first_value_empty_list_returns_default(self):
        attrs = {"cn": []}
        assert LDAPAuthBackend._first_value(attrs, "cn", "fallback") == "fallback"

    def test_build_auth_user_scalar_attributes(self):
        backend = make_backend()
        attrs = {
            "displayName": "John Doe",
            "mail": "john@example.com",
            "cn": "jdoe",
        }
        user = backend._build_auth_user("jdoe", Role.EDITOR, attrs)
        assert user.username == "jdoe"
        assert user.role == Role.EDITOR
        assert user.email == "john@example.com"
        assert user.full_name == "John Doe"

    def test_first_value_missing(self):
        assert LDAPAuthBackend._first_value({}, "cn") == ""

    def test_first_value_custom_default(self):
        assert LDAPAuthBackend._first_value({}, "cn", "fallback") == "fallback"

    def test_get_domain_base_dn(self):
        backend = make_backend()
        backend.base_dn = "ou=users,dc=example,dc=com"
        assert backend._get_domain_base_dn() == "dc=example,dc=com"

    def test_get_domain_base_dn_only_dc(self):
        backend = make_backend()
        backend.base_dn = "dc=example,dc=com"
        assert backend._get_domain_base_dn() == "dc=example,dc=com"

    def test_get_domain_base_dn_no_dc(self):
        backend = make_backend()
        backend.base_dn = "ou=users,o=company"
        assert backend._get_domain_base_dn() == ""


# ---------------------------------------------------------------------------
# authenticate
# ---------------------------------------------------------------------------


class TestAuthenticate:
    def test_empty_password_returns_none(self):
        backend = make_backend()
        assert backend.authenticate("jdoe", "") is None

    def test_user_not_found_returns_none(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        # _find_user_dn returns None
        conn.search.return_value = (False, [], [], [])
        assert backend.authenticate("jdoe", "pass") is None

    def test_bind_failure_returns_none(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])
        conn.bind.return_value = (False, {"description": "invalidCredentials"}, None, None)
        assert backend.authenticate("jdoe", "wrongpass") is None

    def test_success_returns_auth_user(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]

        # _find_user_dn succeeds
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])

        # bind succeeds
        conn.bind.return_value = (True, {"description": "success"}, None, None)

        # _get_user_attributes returns attrs
        # Need to mock the second search call for _get_user_attributes
        conn.search.side_effect = [
            (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], []),  # _find_user_dn
            (
                True,
                [],
                [
                    {
                        "dn": "cn=jdoe,dc=example,dc=com",
                        "attributes": {
                            "displayName": ["John Doe"],
                            "mail": ["john@example.com"],
                            "cn": ["jdoe"],
                            "memberOf": ["cn=admins,ou=groups,dc=example,dc=com"],
                        },
                    }
                ],
                [],
            ),  # _get_user_attributes
        ]

        user = backend.authenticate("jdoe", "correctpass")
        assert user is not None
        assert user.username == "jdoe"
        assert user.role == Role.ADMIN
        assert user.email == "john@example.com"

    def test_exception_caught(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("LDAP down")
        assert backend.authenticate("jdoe", "pass") is None

    def test_connection_unbind_called(self, fake_ldap3):
        """conn.unbind() must be called in authenticate's finally block."""
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])
        conn.bind.return_value = (False, {"description": "fail"}, None, None)
        backend.authenticate("jdoe", "pass")
        assert conn.unbind.call_count >= 1


# ---------------------------------------------------------------------------
# get_user
# ---------------------------------------------------------------------------


class TestGetUser:
    def test_user_not_found_returns_none(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        assert backend.get_user("jdoe") is None

    def test_success_returns_auth_user(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]
        conn.search.side_effect = [
            # _find_user_dn
            (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], []),
            # _get_user_attributes
            (
                True,
                [],
                [
                    {
                        "dn": "cn=jdoe,dc=example,dc=com",
                        "attributes": {
                            "displayName": ["John Doe"],
                            "mail": ["john@example.com"],
                            "cn": ["jdoe"],
                            "memberOf": ["cn=editors,ou=groups,dc=example,dc=com"],
                        },
                    }
                ],
                [],
            ),
        ]
        user = backend.get_user("jdoe")
        assert user is not None
        assert user.username == "jdoe"
        assert user.role == Role.EDITOR

    def test_exception_caught(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("LDAP down")
        assert backend.get_user("jdoe") is None

    def test_connection_unbind_called(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])
        backend.get_user("jdoe")
        assert conn.unbind.call_count >= 1


# ---------------------------------------------------------------------------
# _find_user_dn
# ---------------------------------------------------------------------------


class TestFindUserDN:
    def test_found(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])
        result = backend._find_user_dn("jdoe")
        assert result == "cn=jdoe,dc=example,dc=com"

    def test_not_found(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        assert backend._find_user_dn("jdoe") is None

    def test_empty_response(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [], [])
        assert backend._find_user_dn("jdoe") is None

    def test_exception_returns_none(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("timeout")
        assert backend._find_user_dn("jdoe") is None

    def test_connection_unbind_called(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "cn=jdoe,dc=example,dc=com"}], [])
        backend._find_user_dn("jdoe")
        conn.unbind.assert_called_once()

    def test_unbind_on_exception(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("boom")
        backend._find_user_dn("jdoe")
        conn.unbind.assert_called_once()


# ---------------------------------------------------------------------------
# _get_user_attributes
# ---------------------------------------------------------------------------


class TestGetUserAttributes:
    def test_success(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [
                {
                    "dn": "cn=jdoe,dc=com",
                    "attributes": {
                        "displayName": ["John"],
                        "mail": ["john@c.com"],
                    },
                }
            ],
            [],
        )
        result = backend._get_user_attributes("cn=jdoe,dc=com")
        assert result["displayName"] == ["John"]
        assert result["mail"] == ["john@c.com"]

    def test_no_response(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        assert backend._get_user_attributes("cn=jdoe,dc=com") == {}

    def test_exception_returns_empty(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("timeout")
        assert backend._get_user_attributes("cn=jdoe,dc=com") == {}

    def test_creates_new_connection_and_unbinds(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "x", "attributes": {"cn": ["x"]}}], [])
        backend._get_user_attributes("cn=jdoe,dc=com")
        conn.unbind.assert_called_once()

    def test_uses_existing_connection_no_unbind(self, fake_ldap3):
        backend = make_backend()
        existing_conn = MagicMock()
        existing_conn.search.return_value = (
            True,
            [],
            [{"dn": "x", "attributes": {"cn": ["x"]}}],
            [],
        )
        backend._get_user_attributes("cn=jdoe,dc=com", existing_conn=existing_conn)
        # Connection was passed in, so we should NOT have created a new one
        assert fake_ldap3["connection"].search.call_count == 0
        # And should NOT unbind the existing connection
        existing_conn.unbind.assert_not_called()

    def test_includes_role_attribute(self, fake_ldap3):
        backend = make_backend(DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [{"dn": "x", "attributes": {"title": ["Manager"]}}],
            [],
        )
        result = backend._get_user_attributes("cn=jdoe,dc=com")
        assert result.get("title") == ["Manager"]


# ---------------------------------------------------------------------------
# _determine_role
# ---------------------------------------------------------------------------


class TestDetermineRole:
    def test_match_from_member_of(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        attrs = {"memberOf": ["cn=admins,ou=groups,dc=example,dc=com"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.ADMIN

    def test_priority_admin_over_editor(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        attrs = {
            "memberOf": [
                "cn=editors,ou=groups,dc=example,dc=com",
                "cn=admins,ou=groups,dc=example,dc=com",
            ]
        }
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.ADMIN

    def test_case_insensitive_match(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        attrs = {"memberOf": ["CN=ADMINS,OU=GROUPS,DC=EXAMPLE,DC=COM"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.ADMIN

    def test_no_match_fallback_viewer(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        attrs = {"memberOf": ["cn=unknown,ou=groups,dc=example,dc=com"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.VIEWER

    def test_no_group_mappings_fallback_viewer(self):
        backend = make_backend()
        attrs = {"memberOf": ["cn=admins,ou=groups,dc=example,dc=com"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.VIEWER

    def test_empty_member_of_triggers_manual_search(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        attrs = {"memberOf": []}
        conn = fake_ldap3["connection"]
        # manual search returns a matching group
        conn.search.return_value = (True, [], [{"dn": "cn=admins,ou=groups,dc=example,dc=com"}], [])
        role = backend._determine_role("cn=jdoe,dc=com", attrs, conn=conn)
        assert role == Role.ADMIN

    def test_role_attribute_fallback(self):
        backend = make_backend(DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title")
        attrs = {"title": ["EDITOR"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.EDITOR

    def test_role_attribute_invalid_fallback_viewer(self):
        backend = make_backend(DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title")
        attrs = {"title": ["SUPERUSER"]}
        role = backend._determine_role("cn=jdoe,dc=com", attrs)
        assert role == Role.VIEWER


# ---------------------------------------------------------------------------
# Active Directory primary-group (primaryGroupID) membership
# ---------------------------------------------------------------------------


def _encode_sid(revision, identifier_authority, sub_authorities):
    """Build a binary Windows SID, independent of the backend's own encoder."""
    data = bytes([revision, len(sub_authorities)]) + identifier_authority.to_bytes(6, "big")
    for sub in sub_authorities:
        data += struct.pack("<I", sub)
    return data


# A real-world example SID (from Microsoft's documentation), used as the user's objectSid.
USER_SID_STR = "S-1-5-21-3623811015-3361044348-30300820-1013"
USER_SID_BYTES = _encode_sid(1, 5, [21, 3623811015, 3361044348, 30300820, 1013])
DOMAIN_USERS_RID = "513"


class TestSidHelpers:
    def test_sid_bytes_to_str(self):
        assert LDAPAuthBackend._sid_bytes_to_str(USER_SID_BYTES) == USER_SID_STR

    def test_sid_str_to_bytes(self):
        assert LDAPAuthBackend._sid_str_to_bytes(USER_SID_STR) == USER_SID_BYTES


class TestPrimaryGroupMembership:
    def test_primary_group_grants_role(self, fake_ldap3):
        """REQUIRE_GROUP-style matching must recognise AD's primary group, which
        memberOf never reports."""
        backend = make_backend(AD_CONFIG)
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": AD_VIEWERS}], [])
        attrs = {
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        role = backend._determine_role(USER_DN, attrs, conn=conn)
        assert role == Role.VIEWER
        assert conn.search.call_args.kwargs["search_base"] == "dc=example,dc=com"

    def test_require_group_recognises_primary_group(self, fake_ldap3):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": AD_VIEWERS}], [])
        attrs = {
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        role = backend._determine_role(USER_DN, attrs, conn=conn)
        assert role == Role.VIEWER

    def test_missing_sid_attrs_skips_lookup(self, fake_ldap3):
        """Non-AD directories (no objectSid/primaryGroupID) must not trigger a lookup."""
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        attrs = {"memberOf": ["CN=Unmapped,DC=example,DC=com"]}
        role = backend._determine_role(USER_DN, attrs, conn=conn)
        assert role is None
        conn.search.assert_not_called()

    def test_skipped_when_member_of_already_yields_admin(self, fake_ldap3):
        """No primary-group directory round trip when memberOf already yields ADMIN."""
        backend = make_backend(AD_CONFIG)
        conn = fake_ldap3["connection"]
        attrs = {
            "memberOf": [AD_ADMINS],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        role = backend._determine_role(USER_DN, attrs, conn=conn)
        assert role == Role.ADMIN
        conn.search.assert_not_called()

    def test_primary_group_can_outrank_member_of(self, fake_ldap3):
        """Highest matching role must consider AD primary group as well as memberOf."""
        backend = make_backend(AD_CONFIG)
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": AD_ADMINS}], [])
        attrs = {
            "memberOf": [AD_VIEWERS],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        role = backend._determine_role(USER_DN, attrs, conn=conn, service_conn=conn)
        assert role == Role.ADMIN

    def test_primary_group_cache_reused_across_users(self, fake_ldap3):
        """list_users should resolve each distinct (domain_sid, primaryGroupID) once."""
        backend = make_backend(
            AD_CONFIG,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        conn = fake_ldap3["connection"]
        user_attrs = {
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
        }
        entries = [
            {"dn": "cn=u1,dc=example,dc=com", "attributes": {"cn": ["u1"], **user_attrs}},
            {"dn": "cn=u2,dc=example,dc=com", "attributes": {"cn": ["u2"], **user_attrs}},
        ]
        list_search = (True, [], entries, [])
        primary_lookup = (True, [], [{"dn": AD_VIEWERS}], [])
        conn.search.side_effect = [list_search, primary_lookup]

        users = backend.list_users()
        assert len(users) == 2
        primary_searches = [
            c
            for c in conn.search.call_args_list
            if c.kwargs.get("search_filter", "").startswith("(objectSid=")
        ]
        assert len(primary_searches) == 1

    def test_primary_group_cache_skips_transient_lookup_failures(self, fake_ldap3):
        """A busy/transient primary-group lookup must not cache None; a later user with
        the same (domain_sid, primaryGroupID) should retry the directory lookup."""
        backend = make_backend(
            AD_CONFIG,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        conn = fake_ldap3["connection"]
        user_attrs = {
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
        }
        entries = [
            {"dn": "cn=u1,dc=example,dc=com", "attributes": {"cn": ["u1"], **user_attrs}},
            {"dn": "cn=u2,dc=example,dc=com", "attributes": {"cn": ["u2"], **user_attrs}},
        ]
        list_search = (True, [], entries, [])
        busy_lookup = (False, {"result": 51, "description": "busy"}, [], [])
        primary_lookup = (True, [], [{"dn": AD_VIEWERS}], [])
        conn.search.side_effect = [list_search, busy_lookup, primary_lookup]

        users = backend.list_users()
        assert len(users) == 1
        primary_searches = [
            c
            for c in conn.search.call_args_list
            if c.kwargs.get("search_filter", "").startswith("(objectSid=")
        ]
        assert len(primary_searches) == 2

    def test_primary_group_confirmed_empty_is_cached(self, fake_ldap3):
        """When the directory succeeds but reports no primary group, cache None so peers
        with the same key do not repeat the lookup."""
        backend = make_backend(
            AD_CONFIG,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )
        conn = fake_ldap3["connection"]
        user_attrs = {
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
        }
        entries = [
            {"dn": "cn=u1,dc=example,dc=com", "attributes": {"cn": ["u1"], **user_attrs}},
            {"dn": "cn=u2,dc=example,dc=com", "attributes": {"cn": ["u2"], **user_attrs}},
        ]
        list_search = (True, [], entries, [])
        empty_lookup = (True, [], [], [])
        conn.search.side_effect = [list_search, empty_lookup]

        users = backend.list_users()
        assert len(users) == 0
        primary_searches = [
            c
            for c in conn.search.call_args_list
            if c.kwargs.get("search_filter", "").startswith("(objectSid=")
        ]
        assert len(primary_searches) == 1

    def test_object_sid_as_formatted_string_is_resolved(self, fake_ldap3):
        """ldap3 returns objectSid as an already-formatted "S-1-5-..." string when the AD
        schema is loaded, not as raw bytes. Encoding that text as latin-1 (treating it as
        if it were the raw SID) corrupts the parse and the primary group is never
        resolved, so a user whose only mapped group is their primary group would be
        refused under REQUIRE_GROUP. The string form must be used as-is."""
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": AD_VIEWERS}], [])
        attrs = {
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
            "objectSid": USER_SID_STR,  # formatted string, not USER_SID_BYTES
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        role = backend._determine_role(USER_DN, attrs, conn=conn)
        assert role == Role.VIEWER

    def test_primary_group_lookup_uses_service_connection(self, fake_ldap3):
        """During login (authenticate -> _match_role), the only connection on hand is
        bound as the end user; the primary-group lookup must not reuse it, since the
        directory may deny ordinary users that read. It must bind with the service
        account instead, matching get_user/list_users/the nested path."""
        backend = make_backend(
            AD_CONFIG,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
            DAGSTER_AUTH_LDAP_BIND_DN="cn=service,dc=example,dc=com",
            DAGSTER_AUTH_LDAP_BIND_PASSWORD="service-secret",
        )
        user_conn = fake_ldap3["connection"]
        user_conn.search.return_value = (True, [], [{"dn": AD_VIEWERS}], [])
        attrs = {
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }

        # No service_conn is passed, mirroring the authenticate() call site where only a
        # user-bound connection is available.
        role = backend._determine_role(USER_DN, attrs, conn=user_conn)
        assert role == Role.VIEWER

        # A dedicated connection must have been opened with the service account's
        # credentials for the primary-group lookup, not the end user's.
        service_bind_calls = [
            call
            for call in fake_ldap3["ldap3"].Connection.call_args_list
            if call.kwargs.get("user") == "cn=service,dc=example,dc=com"
            and call.kwargs.get("password") == "service-secret"
        ]
        assert service_bind_calls, (
            "expected a service-bound connection for the primary group lookup"
        )

    def test_service_connection_bind_failure_is_treated_as_a_failed_lookup(self, fake_ldap3):
        """When no service_conn is supplied (the authenticate() case), opening the
        dedicated service connection can itself fail (bad service creds, directory
        unreachable). That must follow _resolve_primary_group_dn's own documented
        "failed lookup -> None" contract instead of raising out of it and failing
        the whole login differently than an ordinary search failure would."""
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        fake_ldap3["ldap3"].Connection.side_effect = Exception("bind failed: invalid credentials")
        attrs = {
            "memberOf": ["CN=Unmapped,DC=example,DC=com"],
            "objectSid": USER_SID_BYTES,
            "primaryGroupID": DOMAIN_USERS_RID,
        }
        # No conn/service_conn at all: must not raise, and must fall through to the
        # same "no group match" handling as any other failed primary-group lookup.
        assert backend._resolve_primary_group_dn(attrs) is None
        assert backend._determine_role(USER_DN, attrs) is None

    def test_nested_mode_primary_group_direct_match(self, fake_ldap3):
        """In nested mode, the matching rule never reports the primary group either;
        it must be resolved and checked separately."""
        backend = make_backend(
            {"DAGSTER_AUTH_LDAP_GROUP_VIEWER": AD_VIEWERS},
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
        )
        conn = fake_ldap3["connection"]
        not_a_nested_member = (True, {}, [], [])
        primary_group_lookup_hit = (True, {}, [{"dn": AD_VIEWERS}], [])
        conn.search.side_effect = [not_a_nested_member, primary_group_lookup_hit]
        attrs = {"objectSid": USER_SID_BYTES, "primaryGroupID": DOMAIN_USERS_RID}
        role = backend._determine_role(USER_DN, attrs)
        assert role == Role.VIEWER


# ---------------------------------------------------------------------------
# _get_user_groups_manually
# ---------------------------------------------------------------------------


class TestManualGroupSearch:
    def test_groups_found(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [
                {"dn": "cn=admins,ou=groups,dc=example,dc=com"},
                {"dn": "cn=editors,ou=groups,dc=example,dc=com"},
            ],
            [],
        )
        groups = backend._get_user_groups_manually("cn=jdoe,dc=example,dc=com")
        assert "cn=admins,ou=groups,dc=example,dc=com" in groups
        assert "cn=editors,ou=groups,dc=example,dc=com" in groups

    def test_no_groups_returns_empty(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        assert backend._get_user_groups_manually("cn=jdoe,dc=com") == []

    def test_exception_returns_empty(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("timeout")
        assert backend._get_user_groups_manually("cn=jdoe,dc=com") == []

    def test_connection_unbind_called(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        backend._get_user_groups_manually("cn=jdoe,dc=com")
        conn.unbind.assert_called_once()

    def test_user_dn_is_escaped_in_filter(self, fake_ldap3):
        """A user DN containing filter-special characters must be escaped before
        being interpolated into the reverse-search filter."""
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [], [])
        sys.modules["ldap3.utils.conv"].escape_filter_chars = lambda s: s.replace("(", "\\28")
        backend._get_user_groups_manually("cn=Jane (Admin),dc=example,dc=com")
        search_filter = conn.search.call_args.kwargs["search_filter"]
        assert "\\28" in search_filter
        assert "cn=Jane (Admin)" not in search_filter


# ---------------------------------------------------------------------------
# list_users
# ---------------------------------------------------------------------------


class TestListUsers:
    def test_success(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [
                {
                    "dn": "cn=jdoe,dc=com",
                    "attributes": {
                        "cn": ["jdoe"],
                        "displayName": ["John Doe"],
                        "mail": ["john@c.com"],
                        "memberOf": ["cn=admins,ou=groups,dc=example,dc=com"],
                    },
                },
                {
                    "dn": "cn=jsmith,dc=com",
                    "attributes": {
                        "cn": ["jsmith"],
                        "displayName": ["Jane Smith"],
                        "mail": ["jane@c.com"],
                        "memberOf": ["cn=editors,ou=groups,dc=example,dc=com"],
                    },
                },
            ],
            [],
        )
        users = backend.list_users()
        assert len(users) == 2
        assert users[0].username == "jdoe"
        assert users[0].role == Role.ADMIN
        assert users[1].username == "jsmith"
        assert users[1].role == Role.EDITOR

    def test_no_users(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        assert backend.list_users() == []

    def test_exception_returns_empty(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.side_effect = Exception("timeout")
        assert backend.list_users() == []

    def test_connection_unbind_called(self, fake_ldap3):
        backend = make_backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, [], [], [])
        backend.list_users()
        conn.unbind.assert_called_once()

    def test_empty_member_of_uses_single_batched_search(self, fake_ldap3):
        """When memberOf is empty (OpenLDAP), list_users must build one membership
        index instead of firing a fresh service bind + domain search per entry."""
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]
        conn.search.side_effect = [
            (
                True,
                [],
                [
                    {
                        "dn": "cn=jdoe,dc=example,dc=com",
                        "attributes": {"cn": ["jdoe"], "memberOf": []},
                    },
                    {
                        "dn": "cn=jsmith,dc=example,dc=com",
                        "attributes": {"cn": ["jsmith"], "memberOf": []},
                    },
                ],
                [],
            ),  # listing search
            (
                True,
                [],
                [
                    {
                        "dn": "cn=admins,ou=groups,dc=example,dc=com",
                        "attributes": {"member": ["cn=jdoe,dc=example,dc=com"]},
                    },
                    {
                        "dn": "cn=editors,ou=groups,dc=example,dc=com",
                        "attributes": {"member": ["cn=jsmith,dc=example,dc=com"]},
                    },
                ],
                [],
            ),  # one batched membership-index search
        ]
        users = backend.list_users()
        # Exactly two directory round trips total, regardless of entry count.
        assert conn.search.call_count == 2
        assert {u.username: u.role for u in users} == {"jdoe": Role.ADMIN, "jsmith": Role.EDITOR}

    def test_populated_member_of_skips_index_build(self, fake_ldap3):
        """When every entry already has memberOf, no extra membership search is needed."""
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [
                {
                    "dn": "cn=jdoe,dc=example,dc=com",
                    "attributes": {
                        "cn": ["jdoe"],
                        "memberOf": ["cn=admins,ou=groups,dc=example,dc=com"],
                    },
                },
            ],
            [],
        )
        backend.list_users()
        assert conn.search.call_count == 1

    def test_ignores_searchresref_referral_entries(self, fake_ldap3):
        """Regression test (found via integration testing against a real Samba Active
        Directory DC): a SUBTREE search's response can include searchResRef
        cross-partition referral entries alongside searchResEntry results. Referrals
        have no "dn" key; list_users must skip them instead of raising a KeyError
        when it (and the membership-index builder) index entries by "dn"."""
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com"
        )
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [
                {
                    "dn": "cn=jdoe,dc=example,dc=com",
                    "type": "searchResEntry",
                    "attributes": {
                        "cn": ["jdoe"],
                        "memberOf": ["cn=admins,ou=groups,dc=example,dc=com"],
                    },
                },
                {"type": "searchResRef", "uri": ["ldap://other-partition/"]},
            ],
            [],
        )
        users = backend.list_users()
        assert [u.username for u in users] == ["jdoe"]


# ---------------------------------------------------------------------------
# Write Operations
# ---------------------------------------------------------------------------


class TestWriteOperations:
    def test_add_user_returns_false(self):
        assert make_backend().add_user("x", "y") is False

    def test_delete_user_returns_false(self):
        assert make_backend().delete_user("x") is False

    def test_change_password_returns_false(self):
        assert make_backend().change_password("x", "y") is False

    def test_change_role_returns_false(self):
        assert make_backend().change_role("x", Role.ADMIN) is False


# ---------------------------------------------------------------------------
# Explicit group DNs, nested groups, require-group, canonical username
# ---------------------------------------------------------------------------

AD_ADMINS = "CN=dagster-admins,OU=Groups,DC=example,DC=com"
AD_EDITORS = "CN=dagster-Editors,OU=Groups,DC=example,DC=com"
AD_LAUNCHERS = "CN=dagster-Launchers,OU=Groups,DC=example,DC=com"
AD_VIEWERS = "CN=dagster-Users,OU=Groups,DC=example,DC=com"
USER_DN = "CN=Jane Doe,OU=Users,DC=example,DC=com"

AD_CONFIG = {
    "DAGSTER_AUTH_LDAP_GROUP_ADMIN": AD_ADMINS,
    "DAGSTER_AUTH_LDAP_GROUP_EDITOR": AD_EDITORS,
    "DAGSTER_AUTH_LDAP_GROUP_LAUNCHER": AD_LAUNCHERS,
    "DAGSTER_AUTH_LDAP_GROUP_VIEWER": AD_VIEWERS,
}


class TestExplicitGroups:
    def test_parsed_per_role(self):
        backend = make_backend(AD_CONFIG)
        assert backend.explicit_groups[Role.ADMIN] == [AD_ADMINS]
        assert backend.explicit_groups[Role.VIEWER] == [AD_VIEWERS]

    def test_multiple_dns_separated_by_semicolon(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=f"{AD_ADMINS}; CN=Other,DC=example,DC=com"
        )
        assert backend.explicit_groups[Role.ADMIN] == [AD_ADMINS, "CN=Other,DC=example,DC=com"]

    def test_escaped_semicolon_preserved_within_a_dn(self):
        """A DN containing an escaped ``;`` (e.g. in a CN) must not be split there."""
        dn_with_escaped_semicolon = r"CN=Sales\;EMEA,OU=Groups,DC=example,DC=com"
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=f"{dn_with_escaped_semicolon}; {AD_VIEWERS}"
        )
        assert backend.explicit_groups[Role.ADMIN] == [dn_with_escaped_semicolon, AD_VIEWERS]

    def test_member_of_match(self):
        backend = make_backend(AD_CONFIG)
        assert backend._determine_role(USER_DN, {"memberOf": [AD_LAUNCHERS]}) == Role.LAUNCHER

    def test_highest_role_wins(self):
        backend = make_backend(AD_CONFIG)
        attrs = {"memberOf": [AD_VIEWERS, AD_EDITORS]}
        assert backend._determine_role(USER_DN, attrs) == Role.EDITOR

    def test_match_is_case_insensitive(self):
        backend = make_backend(AD_CONFIG)
        assert backend._determine_role(USER_DN, {"memberOf": [AD_ADMINS.upper()]}) == Role.ADMIN

    def test_match_ignores_whitespace_around_dn_separators(self):
        backend = make_backend(AD_CONFIG)
        spaced = AD_ADMINS.replace(",", " , ").replace("=", " = ")
        assert backend._determine_role(USER_DN, {"memberOf": [spaced]}) == Role.ADMIN

    def test_literal_and_hex_escapes_of_the_same_character_are_equivalent(self):
        """``\\,`` and ``\\2c`` both mean a literal comma; a group DN written with one
        escape form must still match a ``memberOf`` value serialised with the other."""
        comma_group = r"CN=Ops\, East,OU=Groups,DC=example,DC=com"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=comma_group)
        hex_escaped_member_of = r"CN=Ops\2C East,OU=Groups,DC=example,DC=com"
        assert backend._determine_role(USER_DN, {"memberOf": [hex_escaped_member_of]}) == Role.ADMIN

    def test_hex_escape_in_config_matches_literal_escape_from_directory(self):
        comma_group = r"CN=Ops\2C East,OU=Groups,DC=example,DC=com"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=comma_group)
        literal_escaped_member_of = r"CN=Ops\, East,OU=Groups,DC=example,DC=com"
        assert (
            backend._determine_role(USER_DN, {"memberOf": [literal_escaped_member_of]})
            == Role.ADMIN
        )

    def test_escaped_comma_inside_a_value_is_not_treated_as_a_dn_separator(self):
        """An escaped comma must stay part of the RDN value, not split it into two."""
        comma_group = r"CN=Ops\, East,OU=Groups,DC=example,DC=com"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=comma_group)
        # A real (unescaped) comma there would be a different, 5-component DN and must
        # not match.
        different_dn = "CN=Ops,East,OU=Groups,DC=example,DC=com"
        assert backend._determine_role(USER_DN, {"memberOf": [different_dn]}) == Role.VIEWER

    def test_utf8_hex_escapes_decode_to_unicode_literal(self):
        """Multi-byte UTF-8 hex escapes (e.g. ``\\c3\\bc`` for ü) must match the plain Unicode form."""
        plain = "CN=Müller,OU=Groups,DC=example,DC=com"
        hex_escaped = r"CN=M\C3\BCller,OU=Groups,DC=example,DC=com"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=plain)
        assert backend._determine_role(USER_DN, {"memberOf": [hex_escaped]}) == Role.ADMIN
        assert backend._norm_dn(hex_escaped) == backend._norm_dn(plain)

    def test_interior_escaped_space_matches_a_literal_interior_space(self):
        """RFC 4514 never requires escaping an *interior* space, so an escaped one
        there (hex or literal backslash form) must normalise the same as a plain
        literal space in the same position -- unlike a leading/trailing escaped
        space, which must stay distinguishable from separator padding."""
        hex_escaped = r"CN=Ops\20East,OU=Groups,DC=example,DC=com"
        literal_escaped = r"CN=Ops\ East,OU=Groups,DC=example,DC=com"
        plain = "CN=Ops East,OU=Groups,DC=example,DC=com"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=plain)
        assert backend._determine_role(USER_DN, {"memberOf": [hex_escaped]}) == Role.ADMIN
        assert backend._determine_role(USER_DN, {"memberOf": [literal_escaped]}) == Role.ADMIN

    def test_escaped_comma_without_a_space_is_distinct_from_a_real_separator(self):
        """Regression test: an escaped comma with no following space (e.g. serialised by
        some directories/clients as ``CN=a\\,OU=b,DC=x``) must not normalise to the same
        comparison key as the real, unescaped separator in ``CN=a,OU=b,DC=x``. The two
        are different DNs (one RDN vs. two), and collapsing them would let a user who
        controls a sibling object's CN acquire an unrelated, mapped group's role."""
        mapped_group = "CN=a,OU=b,DC=x"
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=mapped_group)
        escaped_comma_dn = r"CN=a\,OU=b,DC=x"
        assert backend._determine_role(USER_DN, {"memberOf": [escaped_comma_dn]}) == Role.VIEWER

    def test_explicit_wins_over_pattern_for_that_role(self):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_PATTERN="cn={role},ou=groups,dc=example,dc=com",
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=AD_ADMINS,
        )
        # the pattern group for ADMIN no longer applies...
        attrs = {"memberOf": ["cn=admins,ou=groups,dc=example,dc=com"]}
        assert backend._determine_role(USER_DN, attrs) == Role.VIEWER
        # ...but other roles still use the pattern
        attrs = {"memberOf": ["cn=editors,ou=groups,dc=example,dc=com"]}
        assert backend._determine_role(USER_DN, attrs) == Role.EDITOR


class TestRequireGroup:
    def test_requires_a_group_mapping(self):
        with pytest.raises(ValueError, match="REQUIRE_GROUP"):
            make_backend(DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")

    def test_no_match_returns_none(self):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        assert (
            backend._determine_role(USER_DN, {"memberOf": ["CN=Other,DC=example,DC=com"]}) is None
        )

    def test_match_still_works(self):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        assert backend._determine_role(USER_DN, {"memberOf": [AD_VIEWERS]}) == Role.VIEWER

    def test_default_still_viewer_when_not_required(self):
        backend = make_backend(AD_CONFIG)
        assert backend._determine_role(USER_DN, {"memberOf": []}) == Role.VIEWER

    def test_role_attribute_counts_as_a_match(self):
        backend = make_backend(
            AD_CONFIG,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
            DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title",
        )
        assert backend._determine_role(USER_DN, {"title": ["EDITOR"]}) == Role.EDITOR

    def test_role_attribute_only_satisfies_the_constructor_check(self):
        """REQUIRE_GROUP must accept a role-attribute-only config: ``_match_role``
        already treats a role-attribute match as satisfying it, so the constructor
        should not reject that same configuration up front."""
        backend = make_backend(
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true", DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title"
        )
        assert backend._determine_role(USER_DN, {"title": ["ADMIN"]}) == Role.ADMIN
        assert backend._determine_role(USER_DN, {}) is None

    def test_role_attribute_only_authenticate_round_trip(self, fake_ldap3):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true", DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE="title"
        )
        conn = fake_ldap3["connection"]
        conn.bind.return_value = (True, {}, None, None)
        conn.search.return_value = (
            True,
            [],
            [{"dn": USER_DN, "attributes": {"title": ["LAUNCHER"]}}],
            [],
        )
        user = backend.authenticate("jdoe", "pw")
        assert user is not None and user.role == Role.LAUNCHER

    def test_authenticate_refuses_user_outside_groups(self, fake_ldap3):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": USER_DN, "attributes": {"memberOf": []}}], [])
        conn.bind.return_value = (True, {}, None, None)
        assert backend.authenticate("jdoe", "pw") is None

    def test_authenticate_accepts_user_in_group(self, fake_ldap3):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            True,
            [],
            [{"dn": USER_DN, "attributes": {"memberOf": [AD_EDITORS]}}],
            [],
        )
        conn.bind.return_value = (True, {}, None, None)
        user = backend.authenticate("jdoe", "pw")
        assert user is not None and user.role == Role.EDITOR

    def test_get_user_none_outside_groups(self, fake_ldap3):
        backend = make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": USER_DN, "attributes": {"memberOf": []}}], [])
        assert backend.get_user("jdoe") is None


class TestNestedGroups:
    def _backend(self, **extra):
        return make_backend(AD_CONFIG, DAGSTER_AUTH_LDAP_NESTED_GROUPS="true", **extra)

    def test_uses_matching_rule_in_chain_per_group(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])  # member of nothing
        assert backend._determine_role(USER_DN, {}) == Role.VIEWER
        searched = [c.kwargs for c in conn.search.call_args_list]
        assert [s["search_base"] for s in searched] == [
            AD_ADMINS,
            AD_EDITORS,
            AD_LAUNCHERS,
            AD_VIEWERS,
        ]
        assert all("1.2.840.113556.1.4.1941" in s["search_filter"] for s in searched)
        assert all(USER_DN in s["search_filter"] for s in searched)
        assert all(s["search_scope"] == "BASE" for s in searched)

    def test_non_member_defaults_to_viewer(self, fake_ldap3):
        """Direct, non-nested non-membership: no mapped group matches -> VIEWER."""
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        assert backend._determine_role(USER_DN, {}) == Role.VIEWER

    def test_non_member_refused_when_require_group(self, fake_ldap3):
        backend = self._backend(DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        assert backend._determine_role(USER_DN, {}) is None

    def test_highest_matching_role_wins_and_stops(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        hit = (True, {}, [{"dn": AD_EDITORS, "type": "searchResEntry"}], [])
        miss = (True, {}, [], [])
        conn.search.side_effect = [miss, hit]
        assert backend._determine_role(USER_DN, {}) == Role.EDITOR
        assert conn.search.call_count == 2  # LAUNCHER/VIEWER not queried

    def test_nested_member_of_viewer_group(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        miss = (True, {}, [], [])
        hit = (True, {}, [{"dn": AD_VIEWERS, "type": "searchResEntry"}], [])
        conn.search.side_effect = [miss, miss, miss, hit]
        assert backend._determine_role(USER_DN, {}) == Role.VIEWER

    def test_ignores_member_of_attribute(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        # direct memberOf says ADMIN, but nested mode asks the directory instead
        role = backend._determine_role(USER_DN, {"memberOf": [AD_ADMINS]})
        assert role == Role.VIEWER

    def test_filter_value_is_escaped(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        sys.modules["ldap3.utils.conv"].escape_filter_chars = lambda s: s.replace("(", "\\28")
        backend._determine_role("CN=Jane (Admin),DC=example,DC=com", {})
        assert "\\28" in conn.search.call_args_list[0].kwargs["search_filter"]

    def test_missing_group_is_skipped(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        missing = (False, {"description": "noSuchObject"}, [], [])
        hit = (True, {}, [{"dn": AD_VIEWERS, "type": "searchResEntry"}], [])
        conn.search.side_effect = [missing, missing, missing, hit]
        assert backend._determine_role(USER_DN, {}) == Role.VIEWER

    def test_ldap3_empty_success_search_is_not_a_member(self, fake_ldap3):
        """ldap3 SAFE_SYNC: status=False with result success when zero entries are returned."""
        backend = self._backend()
        conn = fake_ldap3["connection"]
        empty_success = (
            False,
            {
                "result": 0,
                "description": "success",
                "dn": "",
                "message": "",
                "referrals": None,
                "type": "searchResDone",
            },
            [],
            [],
        )
        conn.search.return_value = empty_success
        assert backend._is_nested_member(conn, AD_ADMINS, USER_DN) is False

    def test_empty_success_nested_lookup_defaults_to_viewer(self, fake_ldap3):
        backend = make_backend(
            {"DAGSTER_AUTH_LDAP_GROUP_ADMIN": AD_ADMINS},
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="false",
        )
        conn = fake_ldap3["connection"]
        conn.search.return_value = (
            False,
            {"result": 0, "description": "success", "type": "searchResDone"},
            [],
            [],
        )
        assert backend._determine_role(USER_DN, {}) == Role.VIEWER

    def test_directory_error_propagates_instead_of_changing_role(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (False, {"description": "busy"}, [], [])
        with pytest.raises(RuntimeError):
            backend._determine_role(USER_DN, {})

    def test_authenticate_fails_closed_on_directory_error(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.bind.return_value = (True, {}, None, None)
        conn.search.side_effect = [
            (True, [], [{"dn": USER_DN}], []),  # find user
            (True, [], [{"dn": USER_DN, "attributes": {}}], []),  # attributes
            (False, {"description": "busy"}, [], []),  # nested group check
        ]
        assert backend.authenticate("jdoe", "pw") is None

    def test_connection_is_closed(self, fake_ldap3):
        backend = self._backend()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        backend._determine_role(USER_DN, {})
        conn.unbind.assert_called()

    def test_opens_its_own_connection_without_service_conn(self, fake_ldap3):
        """``authenticate`` has no reusable service connection on hand (its own ``conn``
        is bound as the end user), so the nested check must open and close its own."""
        backend = self._backend()
        ldap3 = fake_ldap3["ldap3"]
        ldap3.Connection.reset_mock()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        backend._match_role_nested(USER_DN, {})
        assert ldap3.Connection.call_count == 1
        conn.unbind.assert_called()

    def test_reuses_a_provided_service_connection(self, fake_ldap3):
        """When a service connection is supplied (``get_user``/``list_users``), no new
        connection is opened and the caller keeps ownership (no unbind here)."""
        backend = self._backend()
        ldap3 = fake_ldap3["ldap3"]
        ldap3.Connection.reset_mock()
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, {}, [], [])
        conn.unbind.reset_mock()
        backend._match_role_nested(USER_DN, {}, service_conn=conn)
        assert ldap3.Connection.call_count == 0
        conn.unbind.assert_not_called()

    def test_get_user_reuses_single_connection(self, fake_ldap3):
        """``get_user`` must not open a second (service) connection per nested check."""
        backend = self._backend()
        ldap3 = fake_ldap3["ldap3"]
        conn = fake_ldap3["connection"]
        conn.search.side_effect = [
            (True, [], [{"dn": USER_DN}], []),  # find user
            (True, [], [{"dn": USER_DN, "attributes": {}}], []),  # attributes
            (True, {}, [], []),  # ADMIN
            (True, {}, [], []),  # EDITOR
            (True, {}, [], []),  # LAUNCHER
            (True, {}, [{"dn": AD_VIEWERS, "type": "searchResEntry"}], []),  # VIEWER
        ]
        user = backend.get_user("jdoe")
        assert user is not None and user.role == Role.VIEWER
        # _find_user_dn's own connection + get_user's service connection; the nested
        # group check must not open a third one.
        assert ldap3.Connection.call_count == 2

    def test_list_users_reuses_single_connection_across_many_users(self, fake_ldap3):
        """``list_users`` must reuse one service connection for nested checks across
        every entry instead of opening one per user (U users x G groups previously)."""
        backend = self._backend()
        ldap3 = fake_ldap3["ldap3"]
        conn = fake_ldap3["connection"]
        entries = [
            {"dn": f"CN=user{i},OU=Users,DC=example,DC=com", "attributes": {"cn": [f"user{i}"]}}
            for i in range(5)
        ]
        conn.search.side_effect = [
            (True, [], entries, []),  # list_users' own search
        ] + [(True, {}, [], [])] * (4 * len(entries))  # ADMIN/EDITOR/LAUNCHER/VIEWER miss, per user
        users = backend.list_users()
        assert len(users) == 5
        assert all(u.role == Role.VIEWER for u in users)
        assert ldap3.Connection.call_count == 1


class TestCanonicalUsername:
    def test_default_uses_typed_username(self, fake_ldap3):
        backend = make_backend()
        user = backend._build_auth_user("JDoe", Role.VIEWER, {"sAMAccountName": ["jdoe"]})
        assert user.username == "JDoe"

    def test_attribute_overrides_typed_username(self, fake_ldap3):
        backend = make_backend(DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE="sAMAccountName")
        user = backend._build_auth_user("JDoe", Role.VIEWER, {"sAMAccountName": ["jdoe"]})
        assert user.username == "jdoe"

    def test_attribute_missing_falls_back(self, fake_ldap3):
        backend = make_backend(DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE="sAMAccountName")
        user = backend._build_auth_user("JDoe", Role.VIEWER, {})
        assert user.username == "JDoe"

    def test_attribute_is_requested(self, fake_ldap3):
        backend = make_backend(DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE="sAMAccountName")
        conn = fake_ldap3["connection"]
        conn.search.return_value = (True, [], [{"dn": "x", "attributes": {}}], [])
        backend._get_user_attributes(USER_DN)
        assert "sAMAccountName" in conn.search.call_args.kwargs["attributes"]

    def test_authenticate_then_get_user_round_trip_via_user_filter(self, fake_ldap3):
        """The username ``authenticate()`` hands back must itself be resolvable by
        ``get_user()`` through the configured ``USER_FILTER``, otherwise login and a
        later lookup disagree about who the user is."""
        backend = make_backend(
            DAGSTER_AUTH_LDAP_USER_FILTER="(sAMAccountName={username})",
            DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE="sAMAccountName",
        )
        conn = fake_ldap3["connection"]
        conn.bind.return_value = (True, {}, None, None)
        conn.search.return_value = (
            True,
            [],
            [{"dn": USER_DN, "attributes": {"sAMAccountName": ["jdoe"]}}],
            [],
        )

        user = backend.authenticate("JDoe", "pw")
        assert user is not None
        assert user.username == "jdoe"  # canonical, not the typed "JDoe"

        # get_user() must be able to re-find the same person using the username
        # authenticate() just returned, via the *same* USER_FILTER.
        backend.get_user(user.username)
        find_dn_call = conn.search.call_args_list[-2]  # [-1] is the attributes fetch
        assert find_dn_call.kwargs["search_filter"] == "(sAMAccountName=jdoe)"


# ---------------------------------------------------------------------------
# Log levels: no user DN or group names at INFO and above
# ---------------------------------------------------------------------------


class TestLogsDoNotExposeDirectoryData:
    USER_DN = "cn=john.secret,ou=people,dc=example,dc=com"
    GROUP_DN = "cn=payroll-team,ou=groups,dc=example,dc=com"
    SECRETS = ("john.secret", "payroll-team")

    @pytest.fixture
    def logs(self, caplog):
        caplog.set_level(logging.DEBUG, logger="dagster_authkit.auth.backends.ldap")
        return caplog

    def _visible(self, logs):
        return " ".join(r.getMessage() for r in logs.records if r.levelno >= logging.INFO).lower()

    def _debug(self, logs):
        return " ".join(r.getMessage() for r in logs.records if r.levelno == logging.DEBUG).lower()

    def _assert_hidden(self, logs):
        visible = self._visible(logs)
        for secret in self.SECRETS:
            assert secret not in visible, visible

    def test_manual_group_search(self, fake_ldap3, logs):
        fake_ldap3["connection"].search.return_value = (
            True,
            {},
            [{"dn": self.GROUP_DN}],
            None,
        )
        groups = make_backend()._get_user_groups_manually(self.USER_DN)

        assert groups == [self.GROUP_DN]
        self._assert_hidden(logs)
        for secret in self.SECRETS:
            assert secret in self._debug(logs)

    def test_manual_group_search_without_groups(self, fake_ldap3, logs):
        fake_ldap3["connection"].search.return_value = (True, {}, [], None)

        assert make_backend()._get_user_groups_manually(self.USER_DN) == []
        self._assert_hidden(logs)

    @pytest.mark.parametrize("group", ["cn=payroll-team,ou=groups,dc=example,dc=com", None])
    def test_role_resolution(self, logs, group):
        backend = make_backend(DAGSTER_AUTH_LDAP_GROUP_ADMIN=self.GROUP_DN)
        member_of = [group or "cn=other,dc=example,dc=com"]

        role = backend._determine_role(self.USER_DN, {"memberOf": member_of})

        assert role == (Role.ADMIN if group else Role.VIEWER)
        self._assert_hidden(logs)
        assert "john.secret" in self._debug(logs)

    def test_refused_without_group(self, logs):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=self.GROUP_DN,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP="true",
        )

        assert backend._determine_role(self.USER_DN, {}) is None
        self._assert_hidden(logs)

    def test_nested_role_resolution(self, logs, monkeypatch):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=self.GROUP_DN,
            DAGSTER_AUTH_LDAP_NESTED_GROUPS="true",
        )
        monkeypatch.setattr(backend, "_match_role_nested", lambda *a, **kw: Role.ADMIN)

        assert backend._determine_role(self.USER_DN, {}) == Role.ADMIN
        self._assert_hidden(logs)

    @pytest.mark.parametrize("require_group", ["false", "true"])
    def test_no_group_warning_names_the_user(self, logs, require_group):
        backend = make_backend(
            DAGSTER_AUTH_LDAP_GROUP_ADMIN=self.GROUP_DN,
            DAGSTER_AUTH_LDAP_REQUIRE_GROUP=require_group,
        )

        backend._determine_role(self.USER_DN, {}, username="jdoe")

        warnings = [r.getMessage() for r in logs.records if r.levelno == logging.WARNING]
        assert any("'jdoe'" in message for message in warnings)
        self._assert_hidden(logs)

    def test_successful_authentication(self, fake_ldap3, logs, monkeypatch):
        backend = make_backend()
        monkeypatch.setattr(backend, "_find_user_dn", lambda username: self.USER_DN)
        monkeypatch.setattr(backend, "_get_user_attributes", lambda *a, **kw: {})
        fake_ldap3["connection"].bind.return_value = (True, {}, None, None)

        assert backend.authenticate("jdoe", "password") is not None
        self._assert_hidden(logs)

    def test_attribute_fetch_error(self, fake_ldap3, logs):
        fake_ldap3["connection"].search.side_effect = RuntimeError("boom")

        assert make_backend()._get_user_attributes(self.USER_DN) == {}
        self._assert_hidden(logs)


# ---------------------------------------------------------------------------
# searchResRef referrals (no "dn" key) in SUBTREE search responses
# ---------------------------------------------------------------------------


class TestSearchReferrals:
    USER_DN = "cn=jdoe,dc=example,dc=com"
    GROUP_DN = "cn=admins,ou=groups,dc=example,dc=com"
    REFERRAL = {"type": "searchResRef", "uri": ["ldap://other.example.com/dc=other"]}

    def _respond(self, fake_ldap3, *entries):
        fake_ldap3["connection"].search.return_value = (True, {}, list(entries), None)

    def _entry(self, dn):
        return {"type": "searchResEntry", "dn": dn}

    def test_manual_group_search_keeps_groups(self, fake_ldap3):
        self._respond(fake_ldap3, self.REFERRAL, self._entry(self.GROUP_DN), self.REFERRAL)

        assert make_backend()._get_user_groups_manually(self.USER_DN) == [self.GROUP_DN]

    def test_manual_group_search_with_only_referrals(self, fake_ldap3, caplog):
        self._respond(fake_ldap3, self.REFERRAL)

        assert make_backend()._get_user_groups_manually(self.USER_DN) == []
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]

    def test_find_user_dn_skips_referral(self, fake_ldap3):
        self._respond(fake_ldap3, self.REFERRAL, self._entry(self.USER_DN))

        assert make_backend()._find_user_dn("jdoe") == self.USER_DN

    def test_find_user_dn_with_only_referrals(self, fake_ldap3, caplog):
        self._respond(fake_ldap3, self.REFERRAL)

        assert make_backend()._find_user_dn("jdoe") is None
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


# ---------------------------------------------------------------------------
# DAGSTER_AUTH_LDAP_TIMEOUT
# ---------------------------------------------------------------------------


class TestTimeoutSetting:
    def test_loaded_from_the_environment(self, monkeypatch):
        from dagster_authkit.utils.config import AuthConfig

        monkeypatch.setenv("DAGSTER_AUTH_SECRET_KEY", "x" * 32)
        monkeypatch.setenv("DAGSTER_AUTH_LDAP_TIMEOUT", "3")
        cfg = AuthConfig().__dict__
        cfg.update(MINIMAL_CONFIG)

        assert LDAPAuthBackend(cfg)._get_timeout() == 3

    def test_default_when_unset(self, monkeypatch):
        from dagster_authkit.utils.config import AuthConfig

        monkeypatch.setenv("DAGSTER_AUTH_SECRET_KEY", "x" * 32)
        monkeypatch.delenv("DAGSTER_AUTH_LDAP_TIMEOUT", raising=False)
        cfg = AuthConfig().__dict__
        cfg.update(MINIMAL_CONFIG)

        assert LDAPAuthBackend(cfg)._get_timeout() == 10

    def test_applies_to_the_server_connect(self, fake_ldap3):
        make_backend(DAGSTER_AUTH_LDAP_TIMEOUT="3")

        assert fake_ldap3["server_cls"].call_args.kwargs["connect_timeout"] == 3

    def test_applies_to_every_connection(self, fake_ldap3):
        fake_ldap3["connection"].search.return_value = (True, {}, [], None)
        backend = make_backend(DAGSTER_AUTH_LDAP_TIMEOUT="3")

        backend._get_user_groups_manually("cn=jdoe,dc=example,dc=com")
        backend.list_users()

        calls = fake_ldap3["ldap3"].Connection.call_args_list
        assert len(calls) >= 2
        assert all(c.kwargs.get("receive_timeout") == 3 for c in calls)
