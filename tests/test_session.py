"""
Unit tests for auth/session.py

Covers:
- CookieBackend (stateless): create, validate, revoke, revoke_all, expiration
- SessionManager: create, validate, revoke via singleton
"""

import time
from unittest.mock import patch

import pytest

from dagster_authkit.auth.session import CookieBackend, SessionManager, sessions


class TestCookieBackend:
    """Verifies the stateless cookie-based session backend."""

    @pytest.fixture
    def backend(self):
        """Returns a fresh CookieBackend with a short max_age for testing."""
        return CookieBackend(secret_key="test-secret-key-for-tests", max_age=5)

    @pytest.fixture
    def user_data(self):
        """Returns typical session user data."""
        return {
            "username": "admin",
            "role": "ADMIN",
            "email": "admin@test.com",
            "full_name": "Admin",
        }

    def test_create_returns_token(self, backend, user_data):
        """create should return a non-empty token string."""
        token = backend.create(user_data)
        assert isinstance(token, str)
        assert len(token) > 0

    def test_validate_valid_token(self, backend, user_data):
        """validate should return user data for a valid token."""
        token = backend.create(user_data)
        result = backend.validate(token)
        assert result is not None
        assert result["username"] == "admin"
        assert result["role"] == "ADMIN"

    def test_validate_invalid_token(self, backend):
        """validate should return None for an invalid token."""
        result = backend.validate("invalid-token-here")
        assert result is None

    def test_validate_expired_token(self, backend, user_data):
        """validate should return None for an expired token."""
        backend.max_age = -1  # negative max_age rejects all tokens as expired
        token = backend.create(user_data)
        result = backend.validate(token)
        assert result is None

    def test_validate_logs_warning_on_failure(self, backend):
        """validate should log a warning with exc_info=True on failure."""
        import dagster_authkit.auth.session as sess_mod
        with patch.object(sess_mod.logger, "warning") as mock_warn:
            result = backend.validate("garbage-token")
            assert result is None
            mock_warn.assert_called_once()
            assert mock_warn.call_args[0][0] == "Session validation failed"
            assert mock_warn.call_args[1].get("exc_info") is True

    def test_tokens_are_unique(self, backend, user_data):
        """Tokens with different data or versions should be unique.
        (itsdangerous TimedSerializer uses second-granularity timestamps,
        so same data in same second produces identical tokens.)"""
        token1 = backend.create({**user_data, "username": "user1"})
        token2 = backend.create({**user_data, "username": "user2"})
        assert token1 != token2

    def test_revoke_returns_true(self, backend, user_data):
        """revoke should return True for a token this backend issued."""
        assert backend.revoke(backend.create(user_data)) is True

    def test_revoke_ignores_tokens_that_cannot_validate(self, backend):
        """Logout revokes whatever cookie it gets; forged or garbage tokens
        must not take space in the revoked-token store."""
        forged = CookieBackend(secret_key="other-key", max_age=5).create({"username": "admin"})
        assert backend.revoke("any-token") is False
        assert backend.revoke(forged) is False
        assert backend._revoked == {}

    def test_revoke_all_increments_version(self, backend, user_data):
        """revoke_all should invalidate all existing tokens for a user."""
        token = backend.create(user_data)
        backend.revoke_all("admin")
        result = backend.validate(token)
        assert result is None  # old token should be invalid

    def test_revoke_all_only_affects_specified_user(self, backend, user_data):
        """revoke_all should not affect tokens of other users."""
        token_admin = backend.create({"username": "admin", "role": "ADMIN"})
        token_editor = backend.create({"username": "editor", "role": "EDITOR"})
        backend.revoke_all("admin")
        assert backend.validate(token_admin) is None
        assert backend.validate(token_editor) is not None

    def test_revoke_all_returns_int(self, backend):
        """revoke_all should return an integer."""
        result = backend.revoke_all("admin")
        assert isinstance(result, int)


class TestSessionManager:
    """Verifies the SessionManager singleton."""

    def test_sessions_singleton_exists(self):
        """The global 'sessions' instance should be a SessionManager."""
        assert isinstance(sessions, SessionManager)

    def test_create_and_validate(self):
        """SessionManager should create and validate tokens."""
        user_data = {"username": "testuser", "role": "VIEWER"}
        token = sessions.create(user_data)
        assert token is not None
        result = sessions.validate(token)
        assert result["username"] == "testuser"

    def test_validate_bogus_token(self):
        """SessionManager should return None for an invalid token."""
        assert sessions.validate("not-a-real-token") is None

    def test_revoke_individual_token(self):
        """Revoking a single token should invalidate it via the blocklist."""
        token = sessions.create({"username": "revoketest", "role": "VIEWER"})
        assert sessions.revoke(token) is True
        assert sessions.validate(token) is None


class TestCookieBackendVersioning:
    """Verifies DB-backed session versioning behavior."""

    def test_resolve_version_getter_sql_backend(self, monkeypatch):
        """When AUTH_BACKEND is sql, version getter should be resolved."""
        monkeypatch.setattr(
            "dagster_authkit.utils.config.config.AUTH_BACKEND", "sql"
        )
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._resolve_version_getter()
        assert backend._version_getter is not None
        assert backend._version_getter_resolved is True

    def test_resolve_version_getter_sql_backend_import_fails(self, monkeypatch):
        """If the SQL backend cannot be imported, no getter is set, the
        decision is still marked resolved, and the failure is logged."""
        import sys

        import dagster_authkit.auth.session as sess_mod

        monkeypatch.setattr("dagster_authkit.utils.config.config.AUTH_BACKEND", "sql")
        monkeypatch.setitem(sys.modules, "dagster_authkit.auth.backends.sql", None)
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        with patch.object(sess_mod.logger, "error") as mock_error:
            backend._resolve_version_getter()
        assert backend._version_getter is None
        assert backend._version_getter_resolved is True
        mock_error.assert_called_once()

    def test_resolve_version_getter_non_sql_backend(self, monkeypatch):
        """When AUTH_BACKEND is not sql/sqlite, no version getter."""
        monkeypatch.setattr(
            "dagster_authkit.utils.config.config.AUTH_BACKEND", "dummy"
        )
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._resolve_version_getter()
        assert backend._version_getter is None

    def test_resolve_idempotent(self, monkeypatch):
        """Calling _resolve_version_getter twice should be idempotent."""
        monkeypatch.setattr(
            "dagster_authkit.utils.config.config.AUTH_BACKEND", "dummy"
        )
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._resolve_version_getter()
        backend._resolve_version_getter()  # should not raise

    def test_current_version_in_memory(self):
        """Without a version getter, should use in-memory versions."""
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._version_getter_resolved = True  # skip resolution
        v = backend._current_version("testuser")
        assert v == 1  # default in-memory version

    def test_current_version_cached(self, monkeypatch):
        """Version should be cached within TTL."""
        call_count = 0
        version_values = [3, 4]  # different values to verify caching

        def fake_getter(username):
            nonlocal call_count
            result = version_values[min(call_count, len(version_values) - 1)]
            call_count += 1
            return result

        monkeypatch.setattr(
            "dagster_authkit.utils.config.config.AUTH_BACKEND", "sql"
        )
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._version_getter = fake_getter
        backend._version_getter_resolved = True

        v1 = backend._current_version("user")
        v2 = backend._current_version("user")
        assert v1 == v2  # second call should use cache
        assert call_count == 1  # getter only called once

    def test_revoke_all_db_backed_raises(self, monkeypatch):
        """In DB-backed mode, revoke_all should raise NotImplementedError."""
        monkeypatch.setattr(
            "dagster_authkit.utils.config.config.AUTH_BACKEND", "sql"
        )
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._version_getter = lambda u: 1
        backend._version_getter_resolved = True
        with pytest.raises(NotImplementedError):
            backend.revoke_all("admin")

    def test_prune_expired_revocations(self, monkeypatch):
        """Expired revocations should be removed from memory."""
        backend = CookieBackend(secret_key="test-key", max_age=5)
        backend._revoked = {
            "old-token": time.time() - 100,  # long expired
            "new-token": time.time() + 100,  # still active
        }
        backend._prune_expired_revocations()
        assert "old-token" not in backend._revoked
        assert "new-token" in backend._revoked

    def test_validate_checks_revoked(self):
        """A revoked token should be rejected by validate."""
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        user_data = {"username": "test", "role": "VIEWER"}
        token = backend.create(user_data)
        backend.revoke(token)
        result = backend.validate(token)
        assert result is None

    def test_validate_token_without_username(self):
        """Token without username key should return None."""
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        token = backend.serializer.dumps({"_v": 1})
        result = backend.validate(token)
        assert result is None


    def test_create_keeps_version_read_at_login(self):
        """A login that verified the old password carries the old version:
        its cookie must not pick up the version bumped meanwhile."""
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._version_getter = lambda u: 2  # bumped after the login read 1
        backend._version_getter_resolved = True

        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})

        assert "session_version" not in backend.serializer.loads(token)
        assert backend.validate(token) is None

    def test_newer_token_bypasses_stale_cache(self):
        """A token issued after a version bump on another pod is accepted
        right away instead of after the cache entry expires."""
        db = {"alice": 1}
        backend = CookieBackend(secret_key="test-key", max_age=3600)
        backend._version_getter = lambda u: db[u]
        backend._version_getter_resolved = True
        assert backend._current_version("alice") == 1  # cache filled with 1

        db["alice"] = 2  # password changed on another pod
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 2})

        assert backend.validate(token)["username"] == "alice"
        assert backend._current_version("alice") == 2


class TestCookieBackendRevokeCap:
    """Verifies that _MAX_REVOKED prevents OOM from adversarial revocations."""

    @pytest.fixture
    def backend(self):
        return CookieBackend(secret_key="test-secret-key-for-tests", max_age=5)

    @staticmethod
    def token(backend, name):
        return backend.create({"username": name, "role": "VIEWER"})

    def test_revoke_ok_when_below_capacity(self, backend):
        backend._MAX_REVOKED = 3
        assert backend.revoke(self.token(backend, "user-1")) is True
        assert backend.revoke(self.token(backend, "user-2")) is True
        assert len(backend._revoked) == 2

    def test_revoke_false_when_at_capacity(self, backend):
        backend._MAX_REVOKED = 2
        backend.revoke(self.token(backend, "user-1"))
        backend.revoke(self.token(backend, "user-2"))
        assert backend.revoke(self.token(backend, "user-3")) is False
        assert len(backend._revoked) == 2

    def test_revoke_logs_warning_at_capacity(self, backend):
        import dagster_authkit.auth.session as sess_mod
        backend._MAX_REVOKED = 1
        backend.revoke(self.token(backend, "user-1"))
        with patch.object(sess_mod.logger, "warning") as mock_warn:
            backend.revoke(self.token(backend, "user-2"))
            mock_warn.assert_called_once()
            msg = mock_warn.call_args[0][0]
            assert "capacity" in msg.lower()
            assert "_MAX_REVOKED" in msg

    def test_revoke_rejects_when_capacity_but_prunes_expired(self, backend):
        backend._MAX_REVOKED = 2
        backend._revoked = {
            "stale": 0.0,           # already expired
            "fresh": 9999999999.0,  # still valid
        }
        result = backend.revoke(self.token(backend, "user-new"))
        assert result is True
        assert "stale" not in backend._revoked
        assert len(backend._revoked) == 2


class TestRedisBackend:
    """Verifies the Redis-based session backend with mocked Redis."""

    @pytest.fixture
    def mock_redis(self, monkeypatch):
        """Mock redis.Redis for test isolation."""
        import sys
        from unittest.mock import MagicMock

        mock_instance = MagicMock()
        mock_redis_module = MagicMock()
        mock_redis_module.from_url = MagicMock(return_value=mock_instance)
        monkeypatch.setitem(sys.modules, "redis", mock_redis_module)
        return mock_instance

    @pytest.fixture
    def backend(self, mock_redis):
        from dagster_authkit.auth.session import RedisBackend
        return RedisBackend(redis_url="redis://localhost:6379/0", max_age=3600)

    @pytest.fixture
    def user_data(self):
        return {"username": "admin", "role": "ADMIN"}

    def test_create_returns_token(self, backend, user_data, mock_redis):
        mock_redis.setex.return_value = True
        mock_redis.sadd.return_value = 1
        token = backend.create(user_data)
        assert isinstance(token, str)
        assert len(token) == 43  # token_urlsafe(32) base64 length
        assert mock_redis.setex.called
        assert mock_redis.sadd.called

    def test_validate_valid(self, backend, user_data, mock_redis):
        import json
        mock_redis.get.return_value = json.dumps(user_data)
        result = backend.validate("some-token")
        assert result == user_data

    def test_validate_not_found(self, backend, mock_redis):
        mock_redis.get.return_value = None
        result = backend.validate("bogus-token")
        assert result is None

    def test_revoke_existing(self, backend, user_data, mock_redis):
        import json
        mock_redis.get.return_value = json.dumps(user_data)
        mock_redis.delete.return_value = 1
        result = backend.revoke("some-token")
        assert result is True
        assert mock_redis.srem.called

    def test_revoke_non_existing(self, backend, mock_redis):
        mock_redis.get.return_value = None
        mock_redis.delete.return_value = 0
        result = backend.revoke("bogus-token")
        assert result is False

    def test_revoke_all(self, backend, mock_redis):
        mock_redis.smembers.return_value = {"t1", "t2", "t3"}
        mock_redis.delete.return_value = 3
        result = backend.revoke_all("admin")
        assert result == 3

    def test_revoke_all_deletes_listed_sessions_only(self, backend, mock_redis):
        """The index key itself is never deleted: a session created while
        revoke_all runs must stay tracked for the next revocation."""
        mock_redis.smembers.return_value = {"t1", "t2"}
        backend.revoke_all("admin")

        deleted = {key for call in mock_redis.delete.call_args_list for key in call.args}
        assert deleted == {"sess:t1", "sess:t2"}
        assert mock_redis.srem.call_args.args[0] == "user_sess:admin"
        assert set(mock_redis.srem.call_args.args[1:]) == {"t1", "t2"}

    def test_revoke_all_without_sessions(self, backend, mock_redis):
        mock_redis.smembers.return_value = set()
        assert backend.revoke_all("admin") == 0
        mock_redis.delete.assert_not_called()
        mock_redis.srem.assert_not_called()

    def test_revoke_all_counts_deleted_sessions_only(self, backend, mock_redis):
        """Tokens of naturally expired sessions linger in the index."""
        mock_redis.smembers.return_value = {"t1", "t2", "t3"}
        mock_redis.delete.return_value = 1
        assert backend.revoke_all("admin") == 1

    def test_client_has_finite_socket_timeouts(self, backend):
        """An unresponsive Redis must fail a call rather than block it forever."""
        import redis

        kwargs = redis.from_url.call_args.kwargs
        assert kwargs["socket_connect_timeout"] == backend.SOCKET_CONNECT_TIMEOUT
        assert kwargs["socket_timeout"] == backend.SOCKET_TIMEOUT
        assert 0 < backend.SOCKET_TIMEOUT <= 30


class FakeRedis:
    """Minimal in-memory stand-in for the redis client used by RedisBackend."""

    def __init__(self):
        self.store = {}

    def setex(self, key, ttl, value):
        self.store[key] = value

    def get(self, key):
        return self.store.get(key)

    def sadd(self, key, *members):
        self.store.setdefault(key, set()).update(members)

    def smembers(self, key):
        return set(self.store.get(key, set()))

    def srem(self, key, *members):
        self.store.get(key, set()).difference_update(members)

    def delete(self, *keys):
        return sum(self.store.pop(k, None) is not None for k in keys)


class TestRedisBackendSessionVersion:
    """Verifies that Redis sessions are checked against the DB session_version."""

    @pytest.fixture
    def db(self):
        return {"alice": 1}

    @pytest.fixture
    def backend(self, monkeypatch, db):
        import sys
        from unittest.mock import MagicMock

        from dagster_authkit.auth.session import RedisBackend

        fake = FakeRedis()
        redis_module = MagicMock()
        redis_module.from_url = MagicMock(return_value=fake)
        monkeypatch.setitem(sys.modules, "redis", redis_module)
        be = RedisBackend(redis_url="redis://localhost:6379/0", max_age=3600)
        be._version_getter = lambda u: db[u]
        be._version_getter_resolved = True
        return be

    def stored(self, backend, token):
        import json

        return json.loads(backend.client.get(f"sess:{token}"))

    def test_create_stores_version_read_at_login(self, backend, db):
        db["alice"] = 2
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})
        data = self.stored(backend, token)
        assert data["_v"] == 1
        assert "session_version" not in data

    def test_create_without_login_version_reads_db(self, backend, db):
        db["alice"] = 5
        token = backend.create({"username": "alice", "role": "VIEWER"})
        assert self.stored(backend, token)["_v"] == 5

    def test_create_refuses_session_without_version(self, backend):
        """A session without a version would skip every later version check."""

        def broken(username):
            raise RuntimeError("db down")

        backend._version_getter = broken
        from dagster_authkit.auth.session import SessionVersionUnavailableError

        with pytest.raises(SessionVersionUnavailableError, match="session version"):
            backend.create({"username": "alice", "role": "VIEWER"})
        assert not any(k.startswith("sess:") for k in backend.client.store)
        assert not backend.client.store.get("user_sess:alice")

    def test_validate_accepts_current_version(self, backend):
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})
        assert backend.validate(token)["username"] == "alice"

    def test_validate_rejects_bumped_version(self, backend, db):
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})
        db["alice"] = 2
        backend._version_cache.clear()  # cache TTL elapsed
        assert backend.validate(token) is None

    def test_validate_fails_closed_when_db_is_down(self, backend):
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})
        backend._version_cache.clear()

        def broken(username):
            raise RuntimeError("db down")

        backend._version_getter = broken
        assert backend.validate(token) is None

    def test_validate_accepts_session_without_version(self, backend):
        """Sessions created before the upgrade carry no version."""
        import json

        backend.client.setex("sess:legacy", 3600, json.dumps({"username": "alice"}))
        assert backend.validate("legacy") == {"username": "alice"}

    def test_newer_token_bypasses_stale_cache(self, backend, db):
        assert backend._db_version("alice") == 1  # cache filled with 1
        db["alice"] = 2
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 2})
        assert backend.validate(token)["username"] == "alice"

    def test_slow_read_does_not_restore_older_version(self, backend, db):
        """A DB read that started before a bump and finishes after a newer
        read must not put the older version back into the cache."""
        overtaken = []

        def slow_then_fast(username):
            if not overtaken:
                overtaken.append(True)
                db["alice"] = 2  # bump lands while this read is in flight
                backend._db_version("alice", token_version=2)  # newer read caches 2
                return 1  # value this slow read saw before the bump
            return db[username]

        backend._version_getter = slow_then_fast
        assert backend._db_version("alice") == 2
        assert backend._version_cache["alice"][0] == 2

    def test_slow_read_does_not_replace_newer_version_after_expiry(self, backend, db):
        """Even once the newer entry expired, a read that started before it
        must neither replace it nor renew its timestamp: an old (revoked)
        token would pass for another cache period."""
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})

        def slow_then_fast(username):
            backend._version_getter = lambda u: db[u]
            db["alice"] = 2  # bump lands while this read is in flight
            backend._db_version("alice", token_version=2)  # newer read caches 2
            version, filled_at, seq = backend._version_cache["alice"]
            backend._version_cache["alice"] = (version, filled_at - 3600, seq)  # expired
            return 1  # value this slow read saw before the bump

        backend._version_getter = slow_then_fast
        assert backend._db_version("alice") == 2
        version, filled_at, _ = backend._version_cache["alice"]
        assert version == 2
        assert time.time() - filled_at > backend._VERSION_CACHE_TTL  # not renewed
        assert backend.validate(token) is None

    def test_later_read_replaces_expired_entry_even_if_lower(self, backend, db):
        """Versions go down only when the user row is recreated; a read that
        started after the cached one reflects that and replaces it."""
        db["alice"] = 5
        assert backend._db_version("alice") == 5
        version, filled_at, seq = backend._version_cache["alice"]
        backend._version_cache["alice"] = (version, filled_at - 3600, seq)  # expired
        db["alice"] = 1
        assert backend._db_version("alice") == 1
        assert backend._version_cache["alice"][0] == 1

    def test_slower_read_of_a_higher_version_wins(self, backend, db):
        """A read that started first but reached the DB last (e.g. it waited
        for a connection) and saw a bump must not be overruled by the lower
        version of a read that started after it."""
        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})

        def delayed_then_fast(username):
            backend._version_getter = lambda u: db[u]
            backend._db_version("alice")  # later-started read caches 1
            db["alice"] = 2  # the bump lands before this read reaches the DB
            return db[username]

        backend._version_getter = delayed_then_fast
        assert backend._db_version("alice") == 2
        assert backend._version_cache["alice"][0] == 2
        assert backend.validate(token) is None

    def test_read_that_queried_before_a_bump_does_not_lower_expired_entry(
        self, backend, db, monkeypatch
    ):
        """Start order is not query order: a read that started second but
        queried the DB before a bump, and returned only after the newer
        entry expired, must not lower the cache."""
        import threading
        import types

        import dagster_authkit.auth.session as sess_mod

        clock = {"now": 1000.0}
        monkeypatch.setattr(sess_mod, "time", types.SimpleNamespace(time=lambda: clock["now"]))
        a_started, b_queried, b_return = threading.Event(), threading.Event(), threading.Event()

        def getter(username):
            if threading.current_thread().name == "A":
                a_started.set()
                b_queried.wait(5)  # A waits for a connection, queries after the bump
                return db[username]
            version = db[username]  # B queries before the bump
            db[username] = 2
            b_queried.set()
            b_return.wait(5)  # and returns very late
            return version

        backend._version_getter = getter
        results = {}
        a = threading.Thread(name="A", target=lambda: results.update(a=backend._db_version("alice")))
        a.start()
        assert a_started.wait(5)
        clock["now"] += 1
        b = threading.Thread(name="B", target=lambda: results.update(b=backend._db_version("alice")))
        b.start()
        a.join(5)
        assert backend._version_cache["alice"][0] == 2

        clock["now"] += 9.5  # A's entry expired; B's start + TTL has not passed
        b_return.set()
        b.join(5)
        assert results == {"a": 2, "b": 2}
        assert backend._version_cache["alice"][0] == 2

    def test_fresh_entry_is_not_lowered_by_a_later_read(self, backend, db):
        """A later read that sees an older value (e.g. a stale snapshot) does
        not lower a fresh entry."""
        db["alice"] = 2
        assert backend._db_version("alice") == 2
        db["alice"] = 1
        assert backend._db_version("alice", token_version=3) == 2
        assert backend._version_cache["alice"][0] == 2

    def test_entry_ages_from_the_start_of_the_read(self, backend, db, monkeypatch):
        """A slow read caches what it saw when it started; its entry must
        not stay fresh for a full TTL after the read finished."""
        import types

        import dagster_authkit.auth.session as sess_mod

        clock = {"now": 1000.0}
        monkeypatch.setattr(sess_mod, "time", types.SimpleNamespace(time=lambda: clock["now"]))

        def slow(username):
            clock["now"] += 8  # the read takes 8 s
            return db[username]

        backend._version_getter = slow
        assert backend._db_version("alice") == 1
        assert backend._version_cache["alice"][1] == 1000.0

    def test_concurrent_first_validation_waits_for_the_getter(self, backend, db):
        """A request arriving while the first one is still resolving the
        getter must not see "resolved" without a getter and skip the check."""
        import threading

        token = backend.create({"username": "alice", "role": "VIEWER", "session_version": 1})
        db["alice"] = 2  # the session is revoked by the version
        backend._version_getter = None
        backend._version_getter_resolved = False

        building = threading.Event()
        release = threading.Event()

        def slow_build():
            building.set()
            release.wait(5)
            return lambda u: db[u]

        backend._build_version_getter = slow_build
        first = threading.Thread(target=backend._resolve_version_getter)
        first.start()
        assert building.wait(5)

        result = {}
        second = threading.Thread(target=lambda: result.update(data=backend.validate(token)))
        second.start()
        second.join(0.2)
        assert second.is_alive()  # waits for the first resolution

        release.set()
        first.join(5)
        second.join(5)
        assert result == {"data": None}

    def test_without_sql_backend_sessions_are_stored_unchanged(self, monkeypatch):
        import sys
        from unittest.mock import MagicMock

        from dagster_authkit.auth.session import RedisBackend

        monkeypatch.setattr("dagster_authkit.utils.config.config.AUTH_BACKEND", "ldap")
        redis_module = MagicMock()
        redis_module.from_url = MagicMock(return_value=FakeRedis())
        monkeypatch.setitem(sys.modules, "redis", redis_module)
        be = RedisBackend(redis_url="redis://localhost:6379/0", max_age=3600)

        token = be.create({"username": "bob", "role": "VIEWER"})

        assert self.stored(be, token) == {"username": "bob", "role": "VIEWER"}
        assert be.validate(token) == {"username": "bob", "role": "VIEWER"}


class TestLoginRacingAccountChange:
    """End to end: a login that verified the old password just before an
    account change must not leave a valid session behind."""

    @pytest.fixture
    def sql_backend(self, monkeypatch):
        from dagster_authkit.auth.backends.base import Role
        from dagster_authkit.auth.backends.sql import PeeweeAuthBackend, UserTable

        monkeypatch.setattr("dagster_authkit.utils.config.config.AUTH_BACKEND", "sql")
        be = PeeweeAuthBackend({"DAGSTER_AUTH_DATABASE_URL": "sqlite:///:memory:"})
        be.add_user("alice", "old-secret", Role.VIEWER)
        yield be
        UserTable.drop_table(safe=True)

    @pytest.fixture
    def redis_backend(self, monkeypatch):
        import sys
        from unittest.mock import MagicMock

        from dagster_authkit.auth.session import RedisBackend

        redis_module = MagicMock()
        redis_module.from_url = MagicMock(return_value=FakeRedis())
        monkeypatch.setitem(sys.modules, "redis", redis_module)
        return RedisBackend(redis_url="redis://localhost:6379/0", max_age=3600)

    @pytest.mark.parametrize("session_backend", ["redis", "cookie"])
    def test_session_of_racing_login_is_rejected(
        self, sql_backend, redis_backend, monkeypatch, session_backend
    ):
        backend = (
            redis_backend
            if session_backend == "redis"
            else CookieBackend(secret_key="test-key", max_age=3600)
        )
        monkeypatch.setattr(sessions, "backend", backend)

        # The login verifies the old password ...
        user = sql_backend.authenticate("alice", "old-secret")
        assert user is not None
        # ... the password is changed and all sessions revoked ...
        assert sql_backend.change_password("alice", "new-secret", performed_by="admin")
        # ... and only then does the login register its session.
        token = sessions.create(user.to_dict())

        backend._version_cache.clear()  # cache TTL elapsed
        assert sessions.validate(token) is None

    @pytest.mark.parametrize("session_backend", ["redis", "cookie"])
    def test_sessions_survive_a_restart_before_the_first_login(
        self, sql_backend, redis_backend, monkeypatch, session_backend
    ):
        """After a restart the users table is unbound until the SQL backend is
        created; the version lookup must set it up instead of rejecting every
        session until someone logs in."""
        from dagster_authkit.auth.backends.sql import UserTable
        from dagster_authkit.auth.session import RedisBackend

        def make():  # a new process; Redis sessions live in the shared store
            if session_backend == "redis":
                return RedisBackend(redis_url="redis://localhost:6379/0", max_age=3600)
            return CookieBackend(secret_key="test-key", max_age=3600)

        token = make().create(sql_backend.authenticate("alice", "old-secret").to_dict())

        bound = UserTable._meta.database
        monkeypatch.setattr(UserTable._meta, "database", None)  # fresh process
        set_up = []

        def fake_get_backend(name, config):
            set_up.append(name)
            UserTable._meta.database = bound

        monkeypatch.setattr("dagster_authkit.core.registry.get_backend", fake_get_backend)
        restarted = make()

        assert restarted.validate(token)["username"] == "alice"
        assert set_up == ["sql"]
