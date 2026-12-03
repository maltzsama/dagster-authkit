"""
LDAP Authentication Backend

Supports:
- Microsoft Active Directory
- OpenLDAP
- Any RFC 4511 compliant LDAP server

Uses ldap3 (pure Python, thread-safe, cross-platform).
"""

import logging
import re
from typing import Any, Dict, List, Optional

from dagster_authkit.auth.backends.base import AuthBackend, AuthUser, Role

logger = logging.getLogger(__name__)


class LDAPAuthBackend(AuthBackend):
    """
    LDAP/Active Directory authentication backend.

    Features:
    - Thread-safe (uses ldap3 SAFE_SYNC strategy)
    - Pure Python (no C dependencies)
    - TLS support
    - Smart group pattern matching
    - Flexible role mapping (groups or attributes)
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initialise LDAP connection and validation.

        Args:
            config: Dict with LDAP settings (see ``AuthConfig`` documentation
                    for the full list of ``DAGSTER_AUTH_LDAP_*`` variables).

        Raises:
            ValueError: If required LDAP settings (SERVER, BASE_DN) are missing.
        """
        super().__init__(config)

        # Validate required config
        required = ["DAGSTER_AUTH_LDAP_SERVER", "DAGSTER_AUTH_LDAP_BASE_DN"]
        missing = [k for k in required if not config.get(k)]
        if missing:
            raise ValueError(f"Missing LDAP config: {missing}")

        self.server_uri = config["DAGSTER_AUTH_LDAP_SERVER"]
        self.bind_dn = config.get("DAGSTER_AUTH_LDAP_BIND_DN")
        self.bind_password = config.get("DAGSTER_AUTH_LDAP_BIND_PASSWORD")
        self.base_dn = config["DAGSTER_AUTH_LDAP_BASE_DN"]

        # User search filter (default: uid for OpenLDAP)
        self.user_filter = config.get("DAGSTER_AUTH_LDAP_USER_FILTER", "(uid={username})")

        # TLS settings - string cast to prevent bool-proxy issues
        self.use_tls = str(config.get("DAGSTER_AUTH_LDAP_USE_TLS", "false")).lower() == "true"
        self.ca_cert = config.get("DAGSTER_AUTH_LDAP_CA_CERT")

        # Role mapping strategy
        self.role_attribute = config.get("DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE")

        # Smart group pattern mapping
        group_pattern = config.get("DAGSTER_AUTH_LDAP_GROUP_PATTERN")
        if group_pattern:
            self.group_mappings = {
                Role.ADMIN: group_pattern.replace("{role}", "admins"),
                Role.EDITOR: group_pattern.replace("{role}", "editors"),
                Role.LAUNCHER: group_pattern.replace("{role}", "launchers"),
                Role.VIEWER: group_pattern.replace("{role}", "viewers"),
            }
        else:
            self.group_mappings = {}

        # Explicit group DN(s) per role (``;`` separated). These win over GROUP_PATTERN.
        self.explicit_groups: Dict[Role, List[str]] = {}
        for role in (Role.ADMIN, Role.EDITOR, Role.LAUNCHER, Role.VIEWER):
            raw = config.get(f"DAGSTER_AUTH_LDAP_GROUP_{role.name}")
            dns = [dn.strip() for dn in str(raw).split(";") if dn.strip()] if raw else []
            if dns:
                self.explicit_groups[role] = dns

        # Resolve nested group membership server-side (Active Directory matching rule).
        self.nested_groups = (
            str(config.get("DAGSTER_AUTH_LDAP_NESTED_GROUPS", "false")).lower() == "true"
        )
        # Refuse login for users that are in none of the configured groups (instead of VIEWER).
        self.require_group = (
            str(config.get("DAGSTER_AUTH_LDAP_REQUIRE_GROUP", "false")).lower() == "true"
        )
        # Attribute holding the canonical username (e.g. sAMAccountName). Default: as typed.
        self.username_attribute = config.get("DAGSTER_AUTH_LDAP_USERNAME_ATTRIBUTE")

        if self.require_group and not (self.explicit_groups or self.group_mappings):
            raise ValueError(
                "DAGSTER_AUTH_LDAP_REQUIRE_GROUP=true needs at least one role group "
                "(DAGSTER_AUTH_LDAP_GROUP_<ROLE> or DAGSTER_AUTH_LDAP_GROUP_PATTERN)"
            )

        self.server = None
        self._init_server()

    def _init_server(self):
        """Initialize LDAP server object."""
        try:
            import ssl

            from ldap3 import Server, Tls

            tls_config = None
            if self.use_tls:
                if self.ca_cert:
                    tls_config = Tls(
                        validate=ssl.CERT_REQUIRED,
                        ca_certs_file=self.ca_cert,
                    )
                else:
                    tls_config = Tls(validate=ssl.CERT_NONE)
                    logger.warning(
                        "LDAP TLS enabled without CA cert — connection is vulnerable to MITM. "
                        "Set DAGSTER_AUTH_LDAP_CA_CERT in production."
                    )

            self.server = Server(
                self.server_uri,
                use_ssl=self.use_tls,
                tls=tls_config,
            )
            logger.info(f"LDAP: Server initialized for {self.server_uri}")
        except Exception as e:
            logger.exception(f"LDAP: Failed to initialize server object: {e}")
            raise

    def get_name(self) -> str:
        return "ldap"

    def _get_timeout(self) -> int:
        """Get the LDAP connection timeout from config, defaulting to 10 seconds."""
        try:
            return int(self.config.get("DAGSTER_AUTH_LDAP_TIMEOUT", 10))
        except (ValueError, TypeError):
            return 10

    def _build_auth_user(self, username: str, role: Role, attrs: Dict[str, Any]) -> AuthUser:
        """Build an AuthUser from LDAP attributes (shared between authenticate and get_user)."""
        display_name = self._first_value(attrs, "displayName")
        cn_value = self._first_value(attrs, "cn")
        full_name = display_name or cn_value or username
        if self.username_attribute:
            canonical = self._first_value(attrs, self.username_attribute)
            if canonical:
                username = canonical

        return AuthUser(
            username=username,
            role=role,
            email=self._first_value(attrs, "mail"),
            full_name=full_name,
        )

    # ========================================
    # Core Authentication
    # ========================================

    def authenticate(self, username: str, password: str) -> Optional[AuthUser]:
        """
        Authenticates user against LDAP.
        """
        if not password:
            logger.warning(f"LDAP: Empty password rejected for '{username}'")
            return None

        try:
            from ldap3 import SAFE_SYNC, Connection

            # Step 1: Find user DN
            user_dn = self._find_user_dn(username)
            if not user_dn:
                return None

            # Step 2: Bind with user credentials
            conn = Connection(
                self.server,
                user=user_dn,
                password=password,
                client_strategy=SAFE_SYNC,
                auto_bind=False,
                raise_exceptions=False,
                receive_timeout=self._get_timeout(),
            )

            try:
                status, result, _, _ = conn.bind()

                if not status:
                    logger.warning(
                        f"LDAP: Authentication failed for '{username}': {result.get('description')}"
                    )
                    return None

                logger.info(f"LDAP: User '{username}' bound successfully")

                # Step 3 & 4: Attributes and Role
                attrs = self._get_user_attributes(user_dn, conn)
                role = self._determine_role(user_dn, attrs, conn=conn)
                if role is None:
                    logger.warning(
                        f"LDAP: Login refused for '{username}': not a member of any mapped group"
                    )
                    return None

                return self._build_auth_user(username, role, attrs)
            finally:
                conn.unbind()

        except Exception as e:
            logger.exception(f"LDAP: Auth error for '{username}': {e}")
            return None

    def get_user(self, username: str) -> Optional[AuthUser]:
        """Fetch user info from LDAP without password check."""
        try:
            from ldap3 import SAFE_SYNC, Connection

            user_dn = self._find_user_dn(username)
            if not user_dn:
                return None

            conn = Connection(
                self.server,
                user=self.bind_dn,
                password=self.bind_password,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
                receive_timeout=self._get_timeout(),
            )

            try:
                attrs = self._get_user_attributes(user_dn, conn)
                role = self._determine_role(user_dn, attrs, conn=conn)
                if role is None:
                    return None

                return self._build_auth_user(username, role, attrs)
            finally:
                conn.unbind()

        except Exception as e:
            logger.exception(f"LDAP: get_user error for '{username}': {e}")
            return None

    # ========================================
    # LDAP Helpers (SAFE_SYNC Architecture)
    # ========================================

    def _find_user_dn(self, username: str) -> Optional[str]:
        """Search for user DN using service account and tuple unpacking."""
        from ldap3 import SAFE_SYNC, SUBTREE, Connection
        from ldap3.utils.conv import escape_filter_chars

        conn = None
        try:
            conn = Connection(
                self.server,
                user=self.bind_dn,
                password=self.bind_password,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
                receive_timeout=self._get_timeout(),
            )

            status, _, response, _ = conn.search(
                search_base=self.base_dn,
                search_filter=self.user_filter.format(username=escape_filter_chars(username)),
                search_scope=SUBTREE,
                attributes=[],
                size_limit=1,
            )

            if status and response:
                return response[0]["dn"]

            logger.warning(f"LDAP: User '{username}' not found under base DN.")
            return None
        except Exception as e:
            logger.exception(f"LDAP: Error searching DN for '{username}': {e}")
            return None
        finally:
            if conn is not None:
                conn.unbind()

    def _get_user_attributes(self, user_dn: str, existing_conn=None) -> Dict[str, List[str]]:
        """Fetch attributes using raw response from SAFE_SYNC tuple.
        If existing_conn is provided, the caller is responsible for cleanup.
        Otherwise, a new connection is created and properly cleaned up."""
        from ldap3 import SAFE_SYNC, Connection

        owns_connection = existing_conn is None
        conn = existing_conn
        try:
            if conn is None:
                conn = Connection(
                    self.server,
                    user=self.bind_dn,
                    password=self.bind_password,
                    client_strategy=SAFE_SYNC,
                    auto_bind=True,
                    receive_timeout=self._get_timeout(),
                )

            attrs_to_fetch = ["cn", "displayName", "mail", "memberOf"]
            if self.role_attribute:
                attrs_to_fetch.append(self.role_attribute)
            if self.username_attribute and self.username_attribute not in attrs_to_fetch:
                attrs_to_fetch.append(self.username_attribute)

            status, _, response, _ = conn.search(
                search_base=user_dn,
                search_filter="(objectClass=*)",
                search_scope="BASE",
                attributes=attrs_to_fetch,
            )

            if status and response:
                attrs = response[0].get("attributes", {})

                # DEBUG: Show LDAP attributes
                logger.debug(
                    f"LDAP attributes fetched for {user_dn}: "
                    f"displayName={attrs.get('displayName')}, "
                    f"cn={attrs.get('cn')}, "
                    f"mail={attrs.get('mail')}"
                )

                return attrs

            return {}
        except Exception as e:
            logger.exception(f"LDAP: Error fetching attributes for {user_dn}: {e}")
            return {}
        finally:
            if owns_connection and conn is not None:
                conn.unbind()

    _ROLE_PRIORITY = (Role.ADMIN, Role.EDITOR, Role.LAUNCHER, Role.VIEWER)

    @staticmethod
    def _norm_dn(dn: str) -> str:
        """Comparable form of a DN: case-insensitive, no space around ``,`` and ``=``."""
        s = str(dn).strip().lower()
        out: List[str] = []
        protected = 0  # out[:protected] must not be trimmed (escaped chars)
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                out.append(s[i : i + 2])
                protected = len(out)
                i += 2
            elif ch in ",=":
                while len(out) > protected and out[-1].isspace():
                    out.pop()
                out.append(ch)
                i += 1
                while i < len(s) and s[i].isspace():
                    i += 1
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    def _groups_for(self, role: Role) -> List[str]:
        """Group DNs that grant ``role``: explicit config first, else the pattern."""
        explicit = self.explicit_groups.get(role)
        if explicit:
            return explicit
        pattern_group = self.group_mappings.get(role)
        return [pattern_group] if pattern_group else []

    def _determine_role(
        self, user_dn: str, attrs: Dict[str, List[str]], conn=None
    ) -> Optional[Role]:
        """
        Determine the user's role.

        Returns ``None`` only when ``require_group`` is set and the user is in none of the
        mapped groups; otherwise falls back to VIEWER.
        """
        role = self._match_role(user_dn, attrs, conn)
        if role is not None:
            return role

        if self.require_group:
            logger.warning(f"LDAP: No group match found for {user_dn}. Access refused.")
            return None

        logger.warning(f"LDAP: No group match found for {user_dn}. Defaulting to VIEWER.")
        return Role.VIEWER

    def _match_role(self, user_dn: str, attrs: Dict[str, List[str]], conn=None) -> Optional[Role]:
        """Highest role the user qualifies for, or ``None`` if no group/attribute matches."""
        has_group_config = bool(self.explicit_groups or self.group_mappings)

        if has_group_config and self.nested_groups:
            # Ask the directory per mapped group; transitive membership is resolved server-side.
            # Errors propagate on purpose: a failed lookup must not silently change a role.
            role = self._match_role_nested(user_dn)
            if role is not None:
                logger.info(f"LDAP: Role {role.name} assigned to {user_dn} (nested)")
                return role
        elif has_group_config:
            # 1. Groups from the user's own attributes (standard memberOf)
            member_of = [self._norm_dn(m) for m in attrs.get("memberOf", [])]

            # 2. If memberOf is empty, reverse group search (OpenLDAP doesn't populate it)
            if not member_of and conn:
                logger.debug(f"LDAP: memberOf empty for {user_dn}. Performing manual group search.")
                member_of = [self._norm_dn(m) for m in self._get_user_groups_manually(user_dn)]

            # 3. Check group mappings (case/whitespace-insensitive), highest role first
            if member_of:
                for role in self._ROLE_PRIORITY:
                    if any(self._norm_dn(g) in member_of for g in self._groups_for(role)):
                        logger.info(f"LDAP: Role {role.name} assigned to {user_dn}")
                        return role

        # 4. Fallback to Role Attribute if configured
        if self.role_attribute:
            role_values = attrs.get(self.role_attribute, [])
            if role_values:
                try:
                    return Role[str(role_values[0]).upper()]
                except KeyError:
                    pass

        return None

    def _match_role_nested(self, user_dn: str) -> Optional[Role]:
        """Check each mapped group with the AD LDAP_MATCHING_RULE_IN_CHAIN, highest role first."""
        from ldap3 import SAFE_SYNC, Connection

        conn = Connection(
            self.server,
            user=self.bind_dn,
            password=self.bind_password,
            client_strategy=SAFE_SYNC,
            auto_bind=True,
            receive_timeout=self._get_timeout(),
        )
        try:
            for role in self._ROLE_PRIORITY:
                for group_dn in self._groups_for(role):
                    if self._is_nested_member(conn, group_dn, user_dn):
                        return role
            return None
        finally:
            conn.unbind()

    @staticmethod
    def _is_nested_member(conn, group_dn: str, user_dn: str) -> bool:
        """True if ``user_dn`` is a direct or nested member of ``group_dn`` (Active Directory)."""
        from ldap3.utils.conv import escape_filter_chars

        status, result, response, _ = conn.search(
            search_base=group_dn,
            search_filter=f"(member:1.2.840.113556.1.4.1941:={escape_filter_chars(user_dn)})",
            search_scope="BASE",
            attributes=["cn"],
            size_limit=1,
        )

        def _found_member() -> bool:
            return any(
                e.get("dn")
                for e in (response or [])
                if e.get("type", "searchResEntry") == "searchResEntry"
            )

        if isinstance(result, dict):
            description = result.get("description")
            if description == "noSuchObject":
                logger.warning(f"LDAP: Mapped group not found: {group_dn}")
                return False
            # ldap3 SAFE_SYNC returns status=False when the search succeeds but has no entries.
            if description == "success" or result.get("result") == 0:
                return _found_member()

        if not status:
            raise RuntimeError(f"LDAP nested group search failed for {group_dn}: {result}")
        return _found_member()

    def _get_domain_base_dn(self) -> str:
        """Extract domain base DN from user base DN (remove OU)."""
        parts = self.base_dn.split(",")
        # Remove OUs, keep only DCs
        domain_parts = [p.strip() for p in parts if p.strip().lower().startswith("dc=")]
        return ",".join(domain_parts)

    def _get_user_groups_manually(self, user_dn: str) -> List[str]:
        """
        Reverse search: Find groups that have this user DN as a member.
        Works for OpenLDAP which doesn't auto-populate memberOf.

        Creates its own admin connection for search (users can't search groups).
        """
        try:
            from ldap3 import SAFE_SYNC, SUBTREE, Connection

            admin_conn = Connection(
                self.server,
                user=self.bind_dn,
                password=self.bind_password,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
            )

            try:
                domain_base = self._get_domain_base_dn()
                search_filter = f"(|(member={user_dn})(uniqueMember={user_dn}))"

                logger.info("LDAP: Manual group search:")
                logger.info(f"  base_dn: {domain_base}")
                logger.info(f"  filter: {search_filter}")
                logger.info(f"  user_dn: {user_dn}")

                status, _, response, _ = admin_conn.search(
                    search_base=domain_base,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=["cn"],
                )

                logger.info(f"LDAP: Search status: {status}")
                logger.info(f"LDAP: Search response: {response}")

                if status and response:
                    groups = [entry["dn"].lower() for entry in response]
                    logger.info(f"LDAP: Found {len(groups)} groups for {user_dn}: {groups}")
                    return groups

                logger.warning(f"LDAP: No groups found for {user_dn}")
                return []
            finally:
                admin_conn.unbind()
        except Exception as e:
            logger.error(f"LDAP: Manual group search failed: {e}", exc_info=True)
            return []

    @staticmethod
    def _first_value(attrs: Dict[str, Any], key: str, default: str = "") -> str:
        """Safely extract the first value from an LDAP attribute (scalar or list)."""
        value = attrs.get(key, default)
        if isinstance(value, list):
            return str(value[0]) if value else default
        return str(value) if value else default

    def list_users(self) -> List[AuthUser]:
        """Iterate through raw response to list users."""
        conn = None
        try:
            from ldap3 import SAFE_SYNC, Connection

            conn = Connection(
                self.server,
                user=self.bind_dn,
                password=self.bind_password,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
            )

            attributes = ["cn", "displayName", "mail", "memberOf"]
            for extra in (self.username_attribute, self.role_attribute):
                if extra and extra not in attributes:
                    attributes.append(extra)

            status, _, response, _ = conn.search(
                search_base=self.base_dn,
                search_filter=self.user_filter.replace("{username}", "*"),
                attributes=attributes,
            )

            users = []
            if status and response:
                for entry in response:
                    raw_attrs = entry.get("attributes", {})
                    username = self._first_value(raw_attrs, "cn", "unknown")
                    role = self._determine_role(entry["dn"], raw_attrs, conn)
                    if role is None:
                        continue

                    users.append(self._build_auth_user(username, role, raw_attrs))

            return users
        except Exception as e:
            logger.exception(f"LDAP: Error listing users: {e}")
            return []
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    pass

    # ========================================
    # Write Operations (Unsupported - Fail Loud)
    # ========================================

    def add_user(self, *args, **kwargs) -> bool:
        logger.error(
            "LDAP: Backend does not support add_user(). Manage users in your LDAP/AD server."
        )
        return False

    def delete_user(self, *args, **kwargs) -> bool:
        logger.error(
            "LDAP: Backend does not support delete_user(). Disable users in your LDAP/AD server."
        )
        return False

    def change_password(self, *args, **kwargs) -> bool:
        logger.error(
            "LDAP: Backend does not support change_password(). Use your domain's native password tools."
        )
        return False

    def change_role(self, *args, **kwargs) -> bool:
        logger.error(
            "LDAP: Backend does not support change_role() via API. Manage permissions via LDAP groups."
        )
        return False
