"""
Session Management
Supports Stateless (Signed Cookies) and Stateful (Redis) backends.
"""

import itertools
import json
import logging
import os
import secrets
import threading
import time
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional

from itsdangerous import URLSafeTimedSerializer

logger = logging.getLogger(__name__)


class SessionVersionUnavailableError(RuntimeError):
    """A session cannot be created because its session version is unknown."""


class SessionBackend(ABC):
    """
    Abstract base class for session storage backends.

    Implementations:
    - ``RedisBackend``: Stateful, multi-pod safe, stores sessions in Redis.
    - ``CookieBackend``: Stateless signed cookies with optional
      DB-backed session versioning for cross-pod revocation.
    """

    @abstractmethod
    def create(self, user_data: Dict[str, Any]) -> str:
        """
        Persist a new session.

        Args:
            user_data: Dict with ``username``, ``role``, ``email``, ``full_name``.

        Returns:
            Opaque session token string to be set as a cookie.
        """
        ...

    @abstractmethod
    def validate(self, token: str) -> Optional[Dict[str, Any]]:
        """
        Validate a session token.

        Args:
            token: Opaque session token (from cookie).

        Returns:
            Original ``user_data`` dict if valid, ``None`` otherwise.
        """
        ...

    @abstractmethod
    def revoke(self, token: str) -> bool:
        """
        Revoke a single session token.

        Args:
            token: Session token to invalidate.

        Returns:
            ``True`` if the token existed and was revoked.
        """
        ...

    @abstractmethod
    def revoke_all(self, username: str) -> int:
        """
        Revoke ALL active sessions for a user.

        Args:
            username: User whose sessions should be terminated.

        Returns:
            Number of sessions revoked.
        """
        ...


class _SessionVersionLookup:
    """
    DB-backed ``session_version`` lookup shared by the session backends.

    Every account change that must end the user's sessions (password, role,
    deactivation) bumps ``users.session_version``. A session stores the
    version it was issued for under ``_v`` and is rejected once the DB holds
    a different one. Lookups are cached for ``_VERSION_CACHE_TTL`` seconds
    per process; a DB error rejects the session (fail-closed).

    Only the SQL auth backend has the column. With any other backend no
    getter is resolved and callers skip the check.
    """

    _VERSION_CACHE_TTL = 10.0  # seconds

    def _init_version_lookup(self) -> None:
        # username -> (version, read_started_at, written_seq). Reads take a
        # number from _version_seq when they start and entries when they are
        # written, so "this read started after that entry was written" is
        # known without relying on the wall clock.
        self._version_cache: Dict[str, tuple] = {}
        self._version_seq = itertools.count()
        self._version_lock = threading.Lock()
        self._version_getter: Optional[Callable] = None
        self._version_getter_resolved: bool = False
        self._resolve_lock = threading.Lock()

    def _log_no_db_versioning(self, auth_backend: str) -> None:
        """Called once when the auth backend has no session_version column."""

    def _resolve_version_getter(self) -> None:
        """Lazily build a DB-backed session version getter based on config.

        No DB probing is done here — the decision is purely config-based.
        Runtime DB errors are handled fail-closed by _db_version().

        The resolved flag is published only after the getter is set:
        concurrent first requests wait for the decision instead of seeing
        "resolved" with no getter yet and skipping the version check.
        """
        if self._version_getter_resolved:
            return
        with self._resolve_lock:
            if self._version_getter_resolved:
                return
            self._version_getter = self._build_version_getter()
            self._version_getter_resolved = True

    def _build_version_getter(self) -> Optional[Callable]:
        """Version getter for the configured auth backend, or None."""
        from dagster_authkit.utils.config import config

        if config.AUTH_BACKEND not in ("sql", "sqlite"):
            self._log_no_db_versioning(config.AUTH_BACKEND)
            return None

        name = type(self).__name__
        try:
            from dagster_authkit.auth.backends.sql import PeeweeAuthBackend, UserTable

            def get_version(username: str) -> int:
                # The users table is bound to the DB when the SQL backend is
                # first created (login, health check). A request carrying a
                # session can come first after a restart; set the backend up
                # here instead of rejecting every session until then.
                if UserTable._meta.database is None:
                    from dagster_authkit.core.registry import get_backend

                    get_backend(config.AUTH_BACKEND, config.__dict__)
                return PeeweeAuthBackend.get_session_version(username)

            logger.info(f"{name}: DB-backed session version enabled")
            return get_version
        except ImportError as e:
            logger.error(
                f"{name}: Failed to import SQL backend for version getter: {e}. "
                "Sessions are not checked against the DB session version.",
                exc_info=True,
            )
            return None

    def _db_version(self, username: str, token_version: Any = None) -> Optional[int]:
        """Current session_version of ``username`` from the DB (TTL-cached).

        A ``token_version`` newer than the cached value means the version was
        bumped after the cache entry was filled (e.g. the user logged in
        again with the new password on another pod): the cache is bypassed
        so a valid new session is not rejected until the entry expires.

        Returns None when the DB call fails — callers must reject the session.
        Requires a resolved getter.
        """
        now = time.time()
        with self._version_lock:
            cached = self._version_cache.get(username)
        if cached is not None and (now - cached[1]) < self._VERSION_CACHE_TTL:
            newer_token = isinstance(token_version, int) and token_version > cached[0]
            if not newer_token:
                return cached[0]

        started = time.time()
        with self._version_lock:
            read_seq = next(self._version_seq)
        try:
            db_version = self._version_getter(username)
        except Exception as e:
            logger.error(
                f"DB unavailable for session version of '{username}': {e}. "
                "Rejecting session (fail-closed).",
                exc_info=True,
            )
            return None
        with self._version_lock:
            cached = self._version_cache.get(username)
            if cached is not None and db_version < cached[0]:
                # Versions only grow, so a lower value may come from a read
                # that queried the DB before a bump: it neither replaces the
                # cached version nor renews its timestamp. It is taken only
                # from a read that started after the cached entry was written,
                # so after the query that entry came from, and only once the
                # entry expired: the user row was recreated and its version
                # started over.
                fresh = (time.time() - cached[1]) < self._VERSION_CACHE_TTL
                if fresh or read_seq < cached[2]:
                    return cached[0]
            # The entry ages from the start of the read: what the read saw
            # may be as old as that.
            self._version_cache[username] = (db_version, started, next(self._version_seq))
        return db_version


class RedisBackend(_SessionVersionLookup, SessionBackend):
    """
    Redis-based session storage (stateful, multi-pod safe).

    Uses ``SETEX`` for token storage and Redis ``SET`` for per-user
    token indexing, enabling efficient ``revoke_all``.

    Socket timeouts are finite so that an unresponsive Redis fails a call
    instead of blocking it forever. Query parameters in ``redis_url``
    (e.g. ``?socket_timeout=10``) take precedence over these defaults.

    With the SQL auth backend each session also stores the user's
    ``session_version`` and ``validate()`` compares it with the DB (see
    ``_SessionVersionLookup``). ``revoke_all`` deletes the sessions it can
    see in the index; the version check rejects the ones it cannot, such as
    a session created by a login that verified the old password just before
    the change.

    Args:
        redis_url: Redis connection URL (``redis://`` or ``rediss://``).
        max_age:   Session TTL in seconds.
    """

    SOCKET_CONNECT_TIMEOUT = 5.0  # seconds
    SOCKET_TIMEOUT = 5.0  # seconds

    def __init__(self, redis_url: str, max_age: int):
        """Initialise Redis connection."""
        import redis

        self.client = redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=self.SOCKET_CONNECT_TIMEOUT,
            socket_timeout=self.SOCKET_TIMEOUT,
        )
        self.max_age = max_age
        self._init_version_lookup()

    def create(self, user_data: Dict[str, Any]) -> str:
        token = secrets.token_urlsafe(32)
        username = user_data["username"]
        data = {k: v for k, v in user_data.items() if k != "session_version"}
        self._resolve_version_getter()
        if self._version_getter is not None:
            # Prefer the version read together with the credentials; it is
            # older than the DB value if the account changed meanwhile.
            version = user_data.get("session_version")
            if version is None:
                version = self._db_version(username)
            if version is None:
                # validate() skips sessions without a version, so a later
                # password or role change could never end this one.
                raise SessionVersionUnavailableError(
                    f"Cannot create a session for '{username}': "
                    "its session version could not be read from the DB."
                )
            data["_v"] = version
        self.client.setex(f"sess:{token}", self.max_age, json.dumps(data))
        self.client.sadd(f"user_sess:{username}", token)
        return token

    def validate(self, token: str) -> Optional[Dict[str, Any]]:
        raw = self.client.get(f"sess:{token}")
        if not raw:
            return None
        data = json.loads(raw)

        self._resolve_version_getter()
        token_version = data.get("_v")
        # Sessions without a version (created before the upgrade) skip the
        # check; revoke_all still reaches them through the index.
        if self._version_getter is not None and token_version is not None:
            current_version = self._db_version(data.get("username", ""), token_version)
            if current_version is None or token_version != current_version:
                return None
        return data

    def revoke(self, token: str) -> bool:
        key = f"sess:{token}"
        data_str = self.client.get(key)
        if data_str:
            try:
                data = json.loads(data_str)
                username = data.get("username")
                if username:
                    self.client.srem(f"user_sess:{username}", token)
            except Exception as e:
                logger.warning(f"Failed to parse session data during revoke: {e}")
        deleted = self.client.delete(key)
        return bool(deleted)

    def revoke_all(self, username: str) -> int:
        key = f"user_sess:{username}"
        tokens = self.client.smembers(key)
        if not tokens:
            return 0
        # Tokens of naturally expired sessions linger in the index, so count
        # what DEL actually removed rather than the indexed tokens.
        deleted = self.client.delete(*[f"sess:{t}" for t in tokens])
        # Remove only the tokens revoked above instead of deleting the whole
        # index: a session created concurrently (after SMEMBERS) must stay
        # tracked, otherwise no later revoke_all could ever reach it.
        self.client.srem(key, *tokens)
        return deleted


class CookieBackend(_SessionVersionLookup, SessionBackend):
    """
    Stateless signed-cookie sessions with optional DB-backed versioning.

    Version resolution is lazy: the first ``create()`` or ``validate()``
    call attempts to resolve a version getter from the SQL backend. If
    successful, ``revoke_all`` becomes multi-pod safe via the database.

    Individual ``revoke()`` is always process-local (best-effort without Redis).

    Args:
        secret_key: HMAC signing secret for cookie serialization.
        max_age:    Session TTL in seconds.
    """

    _MAX_REVOKED = 10_000  # hard cap to prevent OOM from adversarial revocations

    def __init__(self, secret_key: str, max_age: int):
        self.serializer = URLSafeTimedSerializer(secret_key)
        self.max_age = max_age
        self._versions: Dict[str, int] = {}
        self._revoked: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._init_version_lookup()

    def _log_no_db_versioning(self, auth_backend: str) -> None:
        logger.warning(
            f"CookieBackend: AUTH_BACKEND={auth_backend} does not "
            "support DB-backed session versioning. "
            "Session revocation is single-pod only."
        )

    def _current_version(self, username: str, token_version: Any = None) -> Optional[int]:
        """Get the current session version for a user.

        Uses DB (with TTL cache) when version_getter is available.
        Falls back to in-memory only when no getter was ever resolved.

        Returns None when DB-backed and the DB call fails — callers must
        reject the session (fail-closed).
        """
        self._resolve_version_getter()

        if self._version_getter is not None:
            return self._db_version(username, token_version)

        return self._versions.get(username, 1)

    def create(self, user_data: Dict[str, Any]) -> str:
        username = user_data["username"]
        data = {k: v for k, v in user_data.items() if k != "session_version"}
        v = user_data.get("session_version")
        self._resolve_version_getter()
        if v is None or self._version_getter is None:
            # The in-memory counter is the only source without the SQL backend.
            v = self._current_version(username)
        if v is None:
            # DB unavailable — issue a cookie with in-memory version.
            # It will be rejected on validate() until the DB recovers,
            # but at least the login succeeds and the user sees a clear error.
            # Unlike RedisBackend.create() this need not refuse: the cookie
            # still carries a _v, so later version bumps do reject it.
            v = self._versions.get(username, 1)
        return self.serializer.dumps({**data, "_v": v})

    def validate(self, token: str) -> Optional[Dict[str, Any]]:
        try:
            data = self.serializer.loads(token, max_age=self.max_age)
            username = data.get("username")
            if not username:
                return None

            current_version = self._current_version(username, data.get("_v"))
            if current_version is None:
                return None
            if data.get("_v") != current_version:
                return None

            with self._lock:
                if token in self._revoked:
                    if time.time() >= self._revoked[token]:
                        del self._revoked[token]
                    else:
                        return None

            return data
        except Exception:
            logger.warning("Session validation failed", exc_info=True)
            return None

    def revoke(self, token: str) -> bool:
        """Revoke a single token (process-local only).

        Without Redis, individual logout only affects the current pod.
        The token remains valid on other pods until it expires naturally.
        For cross-pod individual logout, use RedisBackend.

        A token with a bad signature or past its max age can never
        validate, so it is not stored: logout revokes whatever cookie it
        is sent, and arbitrary cookies must not fill the revoked-token store.
        """
        try:
            self.serializer.loads(token, max_age=self.max_age)
        except Exception:
            return False
        expiry = time.time() + self.max_age

        self._prune_expired_revocations()
        with self._lock:
            if len(self._revoked) >= self._MAX_REVOKED:
                logger.warning(
                    "Revoked-token store at capacity (%d); skipping token "
                    "to prevent OOM. Increase _MAX_REVOKED if needed.",
                    self._MAX_REVOKED,
                )
                return False
            self._revoked[token] = expiry
        return True

    def _prune_expired_revocations(self) -> None:
        now = time.time()
        with self._lock:
            expired = [t for t, exp in self._revoked.items() if now >= exp]
            for t in expired:
                del self._revoked[t]

    def revoke_all(self, username: str) -> int:
        """Invalidate all sessions for a user.

        When DB-backed: raises NotImplementedError. The caller must use
        PeeweeAuthBackend._bump_session_version() which bumps the DB column
        directly. Session propagation delay is up to VERSION_CACHE_TTL (10s).

        When in-memory (single-pod): bumps the local counter immediately.
        """
        self._resolve_version_getter()
        if self._version_getter is not None:
            raise NotImplementedError(
                "CookieBackend.revoke_all() is not supported in DB-backed mode. "
                "Use PeeweeAuthBackend._bump_session_version() to bump the "
                "session_version column in the database directly. Sessions are "
                "invalidated within 10s (cache TTL)."
            )
        self._versions[username] = self._versions.get(username, 1) + 1
        return 1


class SessionManager:
    """
    Facade that auto-selects the session backend based on configuration.

    - If ``DAGSTER_AUTH_REDIS_URL`` is set: uses ``RedisBackend``.
    - Otherwise: uses ``CookieBackend`` (stateless signed cookies with
      optional DB-backed session versioning for SQL backends).

    Usage::

        token = sessions.create(user.to_dict())
        user_data = sessions.validate(token)
        sessions.revoke(token)
    """

    def __init__(self):
        """Initialise and auto-select the session backend."""
        from dagster_authkit.utils.config import config

        redis_url = getattr(config, "REDIS_URL", os.getenv("DAGSTER_AUTH_REDIS_URL"))

        if redis_url:
            self.backend = RedisBackend(redis_url, config.SESSION_MAX_AGE)
            logger.info("SessionManager: Redis (Stateful, multi-pod safe)")
        else:
            self.backend = CookieBackend(config.SECRET_KEY, config.SESSION_MAX_AGE)
            logger.info("SessionManager: Signed Cookies (DB version resolved lazily)")

    def create(self, user_data: Dict[str, Any]) -> str:
        return self.backend.create(user_data)

    def validate(self, token: str) -> Optional[Dict[str, Any]]:
        return self.backend.validate(token)

    def revoke(self, token: str) -> bool:
        return self.backend.revoke(token)

    def revoke_all(self, username: str) -> int:
        return self.backend.revoke_all(username)


sessions = SessionManager()
