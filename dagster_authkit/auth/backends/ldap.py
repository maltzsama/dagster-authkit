"""
LDAP Authentication Backend

Supports:
- Microsoft Active Directory
- OpenLDAP
- Any RFC 4511 compliant LDAP server

Uses ldap3 (pure Python, thread-safe, cross-platform).
"""

import logging
import struct
from typing import Any, Dict, List, Optional, Tuple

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
        # Opt-in workaround for confirmed TLS 1.3 handshake failures. Some LDAP front ends
        # and domain-controller security agents drop the large TLS 1.3 ClientHello sent by
        # recent OpenSSL versions; disabling TLS 1.3 here avoids that specific failure. The
        # remaining allowed protocol policy still comes from the underlying SSL context /
        # runtime, not from this flag.
        self.no_tls_v1_3 = (
            str(config.get("DAGSTER_AUTH_LDAP_NO_TLS_V1_3", "false")).lower() == "true"
        )
        # Extra certificate identities accepted for the server certificate (comma separated).
        # Needed when connecting through a TCP proxy / k8s service whose name isn't in the DC
        # certificate. These must be exact hostnames: ldap3 treats "*" in valid_names as a
        # wildcard that bypasses hostname verification entirely rather than as an additional
        # expected hostname, so it is rejected here to avoid silently weakening verification.
        self.tls_valid_names = [
            n.strip()
            for n in str(config.get("DAGSTER_AUTH_LDAP_TLS_VALID_NAMES") or "").split(",")
            if n.strip()
        ]
        if "*" in self.tls_valid_names:
            raise ValueError(
                "DAGSTER_AUTH_LDAP_TLS_VALID_NAMES must not contain '*': ldap3 treats '*' as "
                "a wildcard that disables hostname verification entirely, not as an additional "
                "expected hostname. List the exact certificate hostnames instead."
            )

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
            dns = (
                [dn.strip() for dn in self._split_unescaped(str(raw), ";") if dn.strip()]
                if raw
                else []
            )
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

        # A role from ROLE_ATTRIBUTE counts as a match in ``_match_role`` (see
        # TestRequireGroup.test_role_attribute_counts_as_a_match), so it must also count
        # here: otherwise a role-attribute-only configuration could never enable
        # REQUIRE_GROUP even though it already produces a definite "no role" result.
        if self.require_group and not (
            self.explicit_groups or self.group_mappings or self.role_attribute
        ):
            raise ValueError(
                "DAGSTER_AUTH_LDAP_REQUIRE_GROUP=true needs at least one role source "
                "(DAGSTER_AUTH_LDAP_GROUP_<ROLE>, DAGSTER_AUTH_LDAP_GROUP_PATTERN or "
                "DAGSTER_AUTH_LDAP_ROLE_ATTRIBUTE)"
            )

        self.server = None
        self._init_server()

    def _init_server(self):
        """Initialize LDAP server object."""
        try:
            import ssl

            from ldap3 import Server, Tls

            tls_config = None
            ssl_options = [ssl.OP_NO_TLSv1_3] if self.no_tls_v1_3 else []
            if self.use_tls:
                if self.ca_cert:
                    tls_config = Tls(
                        validate=ssl.CERT_REQUIRED,
                        ca_certs_file=self.ca_cert,
                        valid_names=self.tls_valid_names or None,
                        ssl_options=ssl_options,
                    )
                else:
                    tls_config = Tls(validate=ssl.CERT_NONE, ssl_options=ssl_options)
                    logger.warning(
                        "LDAP TLS enabled without CA cert — connection is vulnerable to MITM. "
                        "Set DAGSTER_AUTH_LDAP_CA_CERT in production."
                    )

            self.server = Server(
                self.server_uri,
                use_ssl=self.use_tls,
                tls=tls_config,
                connect_timeout=self._get_timeout(),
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

                logger.debug("LDAP: User '%s' bound successfully", username)

                # Step 3 & 4: Attributes and Role
                attrs = self._get_user_attributes(user_dn, conn)
                role = self._determine_role(user_dn, attrs, conn=conn, username=username)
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
                # ``conn`` is already bound with the service account, so it can double as
                # the ``service_conn`` reused for nested-group checks instead of opening a
                # second one.
                role = self._determine_role(
                    user_dn, attrs, conn=conn, service_conn=conn, username=username
                )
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

            entries = [e for e in (response or []) if self._is_search_entry(e)]
            if status and entries:
                return entries[0]["dn"]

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

            attrs_to_fetch = [
                "cn",
                "displayName",
                "mail",
                "memberOf",
                "objectSid",
                "primaryGroupID",
            ]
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
            logger.exception(f"LDAP: Error fetching user attributes: {e}")
            logger.debug("LDAP: Attribute fetch failed for %s", user_dn)
            return {}
        finally:
            if owns_connection and conn is not None:
                conn.unbind()

    _ROLE_PRIORITY = (Role.ADMIN, Role.EDITOR, Role.LAUNCHER, Role.VIEWER)

    @staticmethod
    def _split_unescaped(s: str, sep: str) -> List[str]:
        """Split ``s`` on ``sep`` characters that aren't backslash-escaped, keeping
        escaped separators (e.g. ``\\;``) intact within each part."""
        parts: List[str] = []
        current: List[str] = []
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                current.append(s[i : i + 2])
                i += 2
            elif ch == sep:
                parts.append("".join(current))
                current = []
                i += 1
            else:
                current.append(ch)
                i += 1
        parts.append("".join(current))
        return parts

    # DN-special characters (RFC 4514): when escaped, these must normalise to a
    # canonical *escaped* token rather than their raw literal, so an escaped
    # occurrence is never mistaken for a real, unescaped DN separator/boundary.
    _DN_SPECIALS = ',=+<>#;"\\ '

    @staticmethod
    def _norm_dn(dn: str) -> str:
        """
        Comparable form of a DN: case-insensitive, no space around unescaped ``,``/``=``,
        with backslash-escaped characters normalised to a single canonical form.

        RFC 4514 lets the same character be written either as a literal backslash escape
        (``\\,``) or as a two-digit hex escape (``\\2c``); both normalise to the same
        canonical escaped token (``\\2c``) so that, e.g., a group DN configured with a
        literal escape still matches a ``memberOf`` value the directory serialises using
        the hex form (or vice-versa). Consecutive ``\\XX`` hex escapes that form valid
        UTF-8 (e.g. ``\\c3\\bc`` for ``ü``) decode to the same Unicode literal as an
        unescaped character in the DN.

        Escaped DN-special characters (``, = + < > # ; "`` ``\\`` and space) are kept in
        that canonical *escaped* form instead of being unescaped to their raw literal:
        unescaping them to the same character used for real separators would make an
        escaped comma/equals inside a value indistinguishable from an actual DN component
        boundary, letting a crafted DN in one container collide with an unrelated, mapped
        DN in the same container (a role-escalation risk). Non-special escaped characters
        are still unescaped to their literal value.

        Space is the one DN-special where this is position-sensitive: RFC 4514 only
        requires escaping a *leading or trailing* space in a value (an unescaped one
        there is insignificant separator padding, already stripped above); an escaped
        space in the *interior* of a value is semantically identical to a literal one
        and must normalise the same way, e.g. ``CN=Ops\\20East`` == ``CN=Ops East``. A
        leading/trailing escaped space, by contrast, must stay in the canonical escaped
        form so it isn't confused with (and stripped as) ordinary separator padding.
        """
        s = str(dn).strip()
        out: List[str] = []
        i = 0
        n = len(s)
        hexdigits = "0123456789abcdefABCDEF"
        specials = LDAPAuthBackend._DN_SPECIALS
        # False exactly at the start of a component (right after a separator, or at
        # the very start of the DN): used to tell a leading escaped space apart from
        # one in the interior of the value.
        component_has_content = False

        def _only_padding_ahead(j: int) -> bool:
            """True if, from index j, nothing but whitespace remains before the next
            unescaped separator (or the end of the DN) -- i.e. a space right before
            position j is trailing padding, not interior content. Conservatively
            treats a following backslash (another escape) as padding too, rather
            than trying to look past it."""
            while j < n:
                c = s[j]
                if c in ",=" or c == "\\":
                    return True
                if not c.isspace():
                    return False
                j += 1
            return True

        while i < n:
            ch = s[i]
            if ch == "\\" and i + 1 < n:
                if i + 2 < n and s[i + 1] in hexdigits and s[i + 2] in hexdigits:
                    code = int(s[i + 1 : i + 3], 16)
                    if code < 0x80:
                        literal = chr(code)
                        escape_len = 3
                    elif 0xC0 <= code < 0xF8:
                        if code < 0xE0:
                            need = 2
                        elif code < 0xF0:
                            need = 3
                        else:
                            need = 4
                        byte_vals = [code]
                        j = i + 3
                        while len(byte_vals) < need and j + 2 < n:
                            if (
                                s[j] != "\\"
                                or s[j + 1] not in hexdigits
                                or s[j + 2] not in hexdigits
                            ):
                                break
                            byte_vals.append(int(s[j + 1 : j + 3], 16))
                            j += 3
                        if len(byte_vals) == need:
                            try:
                                utf8_literal = bytes(byte_vals).decode("utf-8")
                            except UnicodeDecodeError:
                                utf8_literal = None
                        else:
                            utf8_literal = None
                        if utf8_literal is not None:
                            for utf8_ch in utf8_literal:
                                if (
                                    utf8_ch == " "
                                    and component_has_content
                                    and not _only_padding_ahead(j)
                                ):
                                    out.append(utf8_ch)
                                    component_has_content = True
                                elif utf8_ch in specials:
                                    out.append("\\%02x" % ord(utf8_ch))
                                    component_has_content = True
                                else:
                                    out.append(utf8_ch)
                                    component_has_content = True
                            i = j
                            continue
                        literal = None
                        escape_len = 3
                    else:
                        literal = None
                        escape_len = 3
                else:
                    # \<char> -> canonical escaped token for DN-specials, literal
                    # char (backslash dropped) otherwise.
                    literal = s[i + 1]
                    escape_len = 2
                if literal is None:
                    out.append(s[i : i + escape_len])
                elif (
                    literal == " "
                    and component_has_content
                    and not _only_padding_ahead(i + escape_len)
                ):
                    out.append(literal)  # genuinely interior: matches a literal space
                    component_has_content = True
                elif literal in specials:
                    out.append("\\%02x" % ord(literal))
                    component_has_content = True
                else:
                    out.append(literal)
                    component_has_content = True
                i += escape_len
            elif ch in ",=":
                while out and out[-1].isspace():
                    out.pop()
                out.append(ch)
                component_has_content = False
                i += 1
                while i < n and s[i].isspace():
                    i += 1
            else:
                if not ch.isspace():
                    component_has_content = True
                out.append(ch)
                i += 1
        return "".join(out).lower()

    def _groups_for(self, role: Role) -> List[str]:
        """Group DNs that grant ``role``: explicit config first, else the pattern."""
        explicit = self.explicit_groups.get(role)
        if explicit:
            return explicit
        pattern_group = self.group_mappings.get(role)
        return [pattern_group] if pattern_group else []

    def _determine_role(
        self,
        user_dn: str,
        attrs: Dict[str, List[str]],
        conn=None,
        group_members: Optional[Dict[str, List[str]]] = None,
        service_conn=None,
        primary_group_cache: Optional[Dict[Tuple[str, str], Optional[str]]] = None,
        username: Optional[str] = None,
    ) -> Optional[Role]:
        """
        Determine the user's role.

        ``username`` only identifies the user in the no-group-match warnings.

        ``group_members`` is an optional pre-built ``user_dn -> [group_dn, ...]`` index
        (see ``_build_membership_index``), used by ``list_users`` to avoid a fresh
        service bind and domain-wide search per entry whose ``memberOf`` is empty.

        ``service_conn`` is an optional connection already bound with the service
        account (``bind_dn``/``bind_password``), reused for nested-group checks (see
        ``_match_role_nested``) instead of opening a new one per call. Callers must not
        pass a user-bound connection here, since its directory permissions may not
        include reading the mapped groups.

        Returns ``None`` only when ``require_group`` is set and the user is in none of the
        mapped groups; otherwise falls back to VIEWER.
        """
        role = self._match_role(
            user_dn, attrs, conn, group_members, service_conn, primary_group_cache
        )
        if role is not None:
            return role

        if self.require_group:
            logger.warning(
                "LDAP: No group match found for user '%s'. Access refused.",
                username or "unknown",
            )
            logger.debug("LDAP: No group match found for %s", user_dn)
            return None

        logger.warning(
            "LDAP: No group match found for user '%s'. Defaulting to VIEWER.",
            username or "unknown",
        )
        logger.debug("LDAP: No group match found for %s", user_dn)
        return Role.VIEWER

    def _primary_group_cache_key(self, attrs: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """Cache key ``(domain_sid, primaryGroupID)`` for AD primary-group DN lookups."""
        object_sid = self._first_raw_value(attrs, "objectSid")
        primary_group_id = self._first_raw_value(attrs, "primaryGroupID")
        if not object_sid or primary_group_id is None:
            return None
        if isinstance(object_sid, str):
            sid_str = object_sid
        else:
            sid_str = self._sid_bytes_to_str(bytes(object_sid))
        domain_sid = sid_str.rsplit("-", 1)[0]
        return (domain_sid, str(primary_group_id))

    def _role_from_member_of(self, member_of: List[str]) -> Optional[Role]:
        """Highest role whose mapped group(s) appear in the (already-normalised) ``member_of``."""
        if not member_of:
            return None
        for role in self._ROLE_PRIORITY:
            if any(self._norm_dn(g) in member_of for g in self._groups_for(role)):
                return role
        return None

    def _match_role(
        self,
        user_dn: str,
        attrs: Dict[str, List[str]],
        conn=None,
        group_members: Optional[Dict[str, List[str]]] = None,
        service_conn=None,
        primary_group_cache: Optional[Dict[Tuple[str, str], Optional[str]]] = None,
    ) -> Optional[Role]:
        """Highest role the user qualifies for, or ``None`` if no group/attribute matches."""
        has_group_config = bool(self.explicit_groups or self.group_mappings)

        if has_group_config and self.nested_groups:
            # Ask the directory per mapped group; transitive membership is resolved server-side.
            # Errors propagate on purpose: a failed lookup must not silently change a role.
            role = self._match_role_nested(
                user_dn, attrs, service_conn=service_conn, primary_group_cache=primary_group_cache
            )
            if role is not None:
                logger.debug("LDAP: Role %s assigned to %s (nested)", role.name, user_dn)
                return role
        elif has_group_config:
            # 1. Groups from the user's own attributes (standard memberOf)
            member_of = [self._norm_dn(m) for m in attrs.get("memberOf", [])]

            # 2. If memberOf is empty, resolve it without a per-user directory round trip
            # when a pre-built membership index is available (e.g. from list_users);
            # otherwise fall back to a one-off reverse search (OpenLDAP doesn't
            # populate memberOf).
            if not member_of:
                if group_members is not None:
                    member_of = [
                        self._norm_dn(g) for g in group_members.get(self._norm_dn(user_dn), [])
                    ]
                elif conn:
                    logger.debug(
                        f"LDAP: memberOf empty for {user_dn}. Performing manual group search."
                    )
                    member_of = [self._norm_dn(m) for m in self._get_user_groups_manually(user_dn)]

            # 3. Active Directory's *primary* group (e.g. "Domain Users") is reported by
            # neither memberOf nor the reverse search above. Merge it into the candidate
            # set so the highest matching role wins across direct and primary membership.
            # Skip the directory lookup only when memberOf already yields ADMIN (nothing
            # higher is possible from groups). Always resolved with a service-bound
            # connection (``service_conn``, opening a dedicated one if necessary) rather
            # than ``conn``, which from ``authenticate`` is bound as the end user and may
            # not have permission to read the mapped groups — otherwise login could
            # disagree with ``get_user`` for the same user.
            role_from_member_of = self._role_from_member_of(member_of)
            if role_from_member_of != Role.ADMIN:
                primary_group_dn = self._resolve_primary_group_dn(
                    attrs, service_conn, primary_group_cache
                )
                if primary_group_dn:
                    primary_norm = self._norm_dn(primary_group_dn)
                    if primary_norm not in member_of:
                        member_of.append(primary_norm)

            role = self._role_from_member_of(member_of)

            if role is not None:
                logger.debug("LDAP: Role %s assigned to %s", role.name, user_dn)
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

    def _match_role_nested(
        self,
        user_dn: str,
        attrs: Dict[str, List[str]],
        service_conn=None,
        primary_group_cache: Optional[Dict[Tuple[str, str], Optional[str]]] = None,
    ) -> Optional[Role]:
        """
        Check each mapped group with the AD LDAP_MATCHING_RULE_IN_CHAIN, highest role first.

        ``service_conn``, if given, must already be bound with the service account and is
        reused as-is (not unbound here). This lets ``list_users``/``get_user`` share a
        single service connection across many users instead of opening one per user; when
        not given (e.g. from ``authenticate``, where the only available connection is
        bound as the end user and may not have permission to read the mapped groups),
        a dedicated service-bound connection is opened and unbound for this call only.
        """
        from ldap3 import SAFE_SYNC, Connection

        owns_connection = service_conn is None
        conn = service_conn
        if conn is None:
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

            # Active Directory's *primary* group is never reported by the
            # LDAP_MATCHING_RULE_IN_CHAIN matching rule, so resolve and check it separately.
            primary_group_dn = self._resolve_primary_group_dn(
                attrs, service_conn=conn, primary_group_cache=primary_group_cache
            )
            if primary_group_dn:
                for role in self._ROLE_PRIORITY:
                    for group_dn in self._groups_for(role):
                        if self._norm_dn(primary_group_dn) == self._norm_dn(
                            group_dn
                        ) or self._is_nested_member(conn, group_dn, primary_group_dn):
                            return role

            return None
        finally:
            if owns_connection:
                conn.unbind()

    @staticmethod
    def _first_raw_value(attrs: Dict[str, Any], key: str) -> Any:
        """Like ``_first_value`` but returns the raw value (bytes/int) without str() coercion."""
        value = attrs.get(key)
        if isinstance(value, list):
            return value[0] if value else None
        return value

    @staticmethod
    def _sid_bytes_to_str(sid_bytes: bytes) -> str:
        """Decode a binary Windows SID (``objectSid``) into its ``S-1-5-...`` string form."""
        revision = sid_bytes[0]
        sub_authority_count = sid_bytes[1]
        identifier_authority = int.from_bytes(sid_bytes[2:8], byteorder="big")
        sub_authorities = struct.unpack(
            f"<{sub_authority_count}I", sid_bytes[8 : 8 + 4 * sub_authority_count]
        )
        return "-".join(
            ["S", str(revision), str(identifier_authority)] + [str(s) for s in sub_authorities]
        )

    @staticmethod
    def _sid_str_to_bytes(sid_str: str) -> bytes:
        """Encode an ``S-1-5-...`` SID string back into its binary form."""
        parts = sid_str.split("-")
        revision = int(parts[1])
        identifier_authority = int(parts[2])
        sub_authorities = [int(p) for p in parts[3:]]
        data = bytes([revision, len(sub_authorities)]) + identifier_authority.to_bytes(6, "big")
        for sub in sub_authorities:
            data += struct.pack("<I", sub)
        return data

    def _resolve_primary_group_dn(
        self,
        attrs: Dict[str, Any],
        service_conn=None,
        primary_group_cache: Optional[Dict[Tuple[str, str], Optional[str]]] = None,
    ) -> Optional[str]:
        """
        Resolve Active Directory's *primary* group from ``objectSid`` + ``primaryGroupID``.

        Unlike other memberships, the primary group (e.g. "Domain Users") is reported by
        neither ``memberOf`` nor the ``LDAP_MATCHING_RULE_IN_CHAIN`` matching rule used for
        nested-group checks. Returns the group DN, or ``None`` when the attributes are
        absent (non-AD directories) or the lookup fails.

        ``objectSid`` arrives as raw bytes from some queries and as an already-formatted
        ``S-1-5-...`` string from others (ldap3 decodes it to text once the AD schema is
        loaded); both forms are accepted.

        ``service_conn``, if given, must already be bound with the service account and is
        reused as-is (not unbound here) — this is the common case (``get_user``,
        ``list_users``, the nested path). When not given (``authenticate``, where the only
        connection on hand is bound as the end user and may not have permission to read
        the mapped groups), a dedicated service-bound connection is opened and unbound for
        this call only, so every role lookup resolves the primary group with the same
        directory identity.
        """
        cache_key = self._primary_group_cache_key(attrs)
        if cache_key is not None and primary_group_cache is not None:
            if cache_key in primary_group_cache:
                return primary_group_cache[cache_key]

        object_sid = self._first_raw_value(attrs, "objectSid")
        primary_group_id = self._first_raw_value(attrs, "primaryGroupID")
        if not object_sid or primary_group_id is None:
            return None

        from ldap3 import SAFE_SYNC, SUBTREE, Connection
        from ldap3.utils.conv import escape_bytes

        owns_connection = service_conn is None
        conn = service_conn
        try:
            if conn is None:
                # Opening the dedicated service connection is inside the try too: a
                # bind failure here (bad service credentials, directory unreachable)
                # must follow this helper's own "failed lookup -> None" contract,
                # the same as a failed search below, instead of raising out of it.
                conn = Connection(
                    self.server,
                    user=self.bind_dn,
                    password=self.bind_password,
                    client_strategy=SAFE_SYNC,
                    auto_bind=True,
                    receive_timeout=self._get_timeout(),
                )

            if isinstance(object_sid, str):
                sid_str = object_sid
            else:
                sid_str = self._sid_bytes_to_str(bytes(object_sid))
            domain_sid = sid_str.rsplit("-", 1)[0]
            group_sid_bytes = self._sid_str_to_bytes(f"{domain_sid}-{primary_group_id}")

            status, result, response, _ = conn.search(
                search_base=self._get_domain_base_dn(),
                search_filter=f"(objectSid={escape_bytes(group_sid_bytes)})",
                search_scope=SUBTREE,
                attributes=[],
                size_limit=1,
            )
            entries = [e for e in (response or []) if self._is_search_entry(e)]
            if entries:
                dn = entries[0]["dn"]
                if cache_key is not None and primary_group_cache is not None:
                    primary_group_cache[cache_key] = dn
                return dn

            # Cache only when the directory positively reports no matching group.
            # Transient errors (e.g. busy) must not be cached so a later user with the
            # same key can retry during list_users.
            confirmed_empty = False
            if status:
                confirmed_empty = not entries
            elif isinstance(result, dict):
                description = result.get("description")
                if description == "success" or result.get("result") == 0:
                    confirmed_empty = True
            if confirmed_empty and cache_key is not None and primary_group_cache is not None:
                primary_group_cache[cache_key] = None
            return None
        except Exception as e:
            logger.warning(f"LDAP: Failed to resolve primary group: {e}")
            return None
        finally:
            # conn may still be None here if opening it (above) is what raised.
            if owns_connection and conn is not None:
                conn.unbind()

    @staticmethod
    def _is_search_entry(entry: Dict[str, Any]) -> bool:
        """
        True for an actual result entry (``searchResEntry``). Some directories —
        including real Active Directory / Samba AD DCs, confirmed via integration
        testing — include other item types in a SUBTREE search's response, notably
        ``searchResRef`` cross-partition referrals, which have no ``dn`` key.
        Callers that index/iterate a search response by ``entry["dn"]`` must filter
        these out first to avoid a ``KeyError``.
        """
        return entry.get("type", "searchResEntry") == "searchResEntry"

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
            return any(e.get("dn") for e in (response or []) if LDAPAuthBackend._is_search_entry(e))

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
            from ldap3.utils.conv import escape_filter_chars

            admin_conn = Connection(
                self.server,
                user=self.bind_dn,
                password=self.bind_password,
                client_strategy=SAFE_SYNC,
                auto_bind=True,
                receive_timeout=self._get_timeout(),
            )

            try:
                domain_base = self._get_domain_base_dn()
                escaped_user_dn = escape_filter_chars(user_dn)
                search_filter = f"(|(member={escaped_user_dn})(uniqueMember={escaped_user_dn}))"

                logger.debug(
                    "LDAP: Manual group search: base_dn=%s filter=%s user_dn=%s",
                    domain_base,
                    search_filter,
                    user_dn,
                )

                status, _, response, _ = admin_conn.search(
                    search_base=domain_base,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=["cn"],
                )

                logger.debug("LDAP: Search status: %s, response: %s", status, response)

                entries = [e for e in (response or []) if self._is_search_entry(e)]
                if status and entries:
                    groups = [entry["dn"].lower() for entry in entries]
                    logger.debug("LDAP: Found %d groups for %s: %s", len(groups), user_dn, groups)
                    return groups

                logger.debug("LDAP: No groups found for %s", user_dn)
                return []
            finally:
                admin_conn.unbind()
        except Exception as e:
            logger.error(f"LDAP: Manual group search failed: {e}", exc_info=True)
            return []

    def _build_membership_index(self, conn) -> Dict[str, List[str]]:
        """
        Build a ``user_dn -> [group_dn, ...]`` membership index with a single reverse
        search across the whole domain. Used by ``list_users`` so it doesn't open a
        fresh service bind and run a domain-wide search for every entry whose
        ``memberOf`` is empty (OpenLDAP).
        """
        from ldap3 import SUBTREE

        index: Dict[str, List[str]] = {}
        try:
            domain_base = self._get_domain_base_dn()
            status, _, response, _ = conn.search(
                search_base=domain_base,
                search_filter="(|(member=*)(uniqueMember=*))",
                search_scope=SUBTREE,
                attributes=["member", "uniqueMember"],
            )
            if status and response:
                for entry in response:
                    if not self._is_search_entry(entry):
                        continue
                    group_dn = entry.get("dn")
                    attrs = entry.get("attributes", {})
                    members = list(attrs.get("member", [])) + list(attrs.get("uniqueMember", []))
                    for member_dn in members:
                        index.setdefault(self._norm_dn(member_dn), []).append(group_dn)
        except Exception as e:
            logger.error(f"LDAP: Failed to build group membership index: {e}", exc_info=True)
        return index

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
                receive_timeout=self._get_timeout(),
            )

            attributes = [
                "cn",
                "displayName",
                "mail",
                "memberOf",
                "objectSid",
                "primaryGroupID",
            ]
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
                # Discard non-entry items (e.g. Active Directory's cross-partition
                # searchResRef referrals) before anything below indexes by entry["dn"];
                # they have no "dn" and would otherwise raise a KeyError.
                response = [e for e in response if self._is_search_entry(e)]

                # Build a membership index once, up front, instead of letting
                # _determine_role fall back to a fresh service bind + domain-wide
                # search for every entry whose memberOf is empty (OpenLDAP).
                has_group_config = bool(self.explicit_groups or self.group_mappings)
                needs_group_index = (
                    has_group_config
                    and not self.nested_groups
                    and any(not entry.get("attributes", {}).get("memberOf") for entry in response)
                )
                group_members = self._build_membership_index(conn) if needs_group_index else None
                primary_group_cache: Dict[Tuple[str, str], Optional[str]] = {}

                for entry in response:
                    raw_attrs = entry.get("attributes", {})
                    username = self._first_value(raw_attrs, "cn", "unknown")
                    # Reuse the single service-bound ``conn`` opened above for nested-group
                    # checks too, instead of opening a fresh connection per user (see
                    # ``_match_role_nested``).
                    role = self._determine_role(
                        entry["dn"],
                        raw_attrs,
                        conn,
                        group_members=group_members,
                        service_conn=conn,
                        primary_group_cache=primary_group_cache,
                        # Only a configured username attribute: the "cn" fallback
                        # above is often the person's full name.
                        username=self._first_value(raw_attrs, self.username_attribute, None)
                        if self.username_attribute
                        else None,
                    )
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
