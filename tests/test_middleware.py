"""
Unit tests for dagster_authkit/core/middleware.py

Covers:
- WebSocket authentication (public path, failure, success)
- HTTP routing (health, metrics, public paths, auth redirect, API 401)
- GraphQL RBAC (mutation allowed, denied, unparseable, invalid batch)
- Service token (valid, wrong, disabled, RBAC, cookie precedence, WebSocket)
- REST write RBAC (allowed, denied)
- Proxy mode (disabled endpoints, trusted proxy, untrusted proxy)
- Helper methods (_parse_json, _normalize_graphql_items, etc.)
- Security headers injection via _inject_headers_send
- _passthrough with track_request_duration
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from dagster_authkit.auth.backends.base import AuthUser, Role
from dagster_authkit.auth.security import SecurityHardening
from dagster_authkit.core.graphql_analyzer import _SENTINEL_UNPARSEABLE, GraphQLMutationAnalyzer
from dagster_authkit.core.middleware import DagsterAuthMiddleware
from dagster_authkit.utils.config import config


def _get_header_dict(headers):
    return {k.decode("latin-1"): v.decode("latin-1") for k, v in (headers or [])}


# ---------------------------------------------------------------------------
# WebSocket Authentication
# ---------------------------------------------------------------------------


class TestWebSocket:
    """WebSocket authentication via _handle_websocket."""

    @pytest.mark.asyncio
    async def test_public_path_passthrough(self):
        """Public /auth/ paths should pass through without authentication."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "websocket",
            "path": "/auth/login",
            "headers": [],
            "query_string": b"",
        }

        await middleware._handle_websocket(scope, None, None)
        assert app_called

    @pytest.mark.asyncio
    async def test_auth_failure_closes_connection(self):
        """Unauthenticated WS connections should receive close code 4001."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False
        sent_message = None

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def send_fn(message):
            nonlocal sent_message
            sent_message = message

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "websocket",
            "path": "/graphql",
            "headers": [],
            "query_string": b"",
        }

        await middleware._handle_websocket(scope, None, send_fn)

        assert not app_called
        assert sent_message is not None
        assert sent_message["type"] == "websocket.close"
        assert sent_message["code"] == 4001

    @pytest.mark.asyncio
    async def test_auth_success_session_mode(self):
        """Authenticated WS connection should pass through."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "websocket",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
        }

        with patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}):
            await middleware._handle_websocket(scope, None, None)

        assert app_called

    @pytest.mark.asyncio
    async def test_auth_success_proxy_mode(self):
        """Authenticated WS in proxy mode should pass through."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        mock_backend = MagicMock()
        mock_backend.get_user_from_headers.return_value = AuthUser(
            username="john", role=Role.ADMIN, email="john@c.com"
        )

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset()),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", True),
            patch("dagster_authkit.core.middleware.get_backend", return_value=mock_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "websocket",
                "path": "/graphql",
                "headers": [(b"remote-user", b"john")],
                "query_string": b"",
            }

            await mw._handle_websocket(scope, None, None)

        assert app_called

    @staticmethod
    def _proxy_ws_scope(client):
        scope = {
            "type": "websocket",
            "path": "/graphql",
            "headers": [
                (b"x-authentik-username", b"mallory"),
                (b"x-authentik-groups", b"admins"),
            ],
            "query_string": b"",
        }
        if client is not None:
            scope["client"] = client
        return scope

    async def _run_proxy_ws(self, client, trusted_ips, trust_all=False, path="/graphql"):
        """Run _handle_websocket in proxy mode; return (app_called, sent, backend)."""
        app_called = False
        sent = []

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def send_fn(message):
            sent.append(message)

        mock_backend = MagicMock()
        mock_backend.get_user_from_headers.return_value = AuthUser(
            username="mallory", role=Role.ADMIN, email="m@c.com"
        )

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset(trusted_ips)),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", trust_all),
            patch("dagster_authkit.core.middleware.get_backend", return_value=mock_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)
            scope = self._proxy_ws_scope(client)
            scope["path"] = path
            await mw._handle_websocket(scope, None, send_fn)

        return app_called, sent, mock_backend

    @pytest.mark.asyncio
    async def test_proxy_mode_untrusted_ip_closes_4001(self):
        """Spoofed proxy headers over WS from an untrusted IP must be rejected."""
        app_called, sent, backend = await self._run_proxy_ws(("172.18.0.99", 40000), {"172.18.0.2"})

        assert not app_called
        assert sent == [{"type": "websocket.close", "code": 4001, "reason": "Untrusted proxy"}]
        # Headers must not even be parsed when the peer is untrusted.
        backend.get_user_from_headers.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/static/app.js", "/auth/login", "/auth/anything"])
    async def test_proxy_mode_public_path_untrusted_ip_closes_4001(self, path):
        """Proxy mode has no public WS paths: an untrusted peer is rejected everywhere."""
        app_called, sent, backend = await self._run_proxy_ws(
            ("172.18.0.99", 40000), {"172.18.0.2"}, path=path
        )

        assert not app_called
        assert sent == [{"type": "websocket.close", "code": 4001, "reason": "Untrusted proxy"}]
        backend.get_user_from_headers.assert_not_called()

    @pytest.mark.asyncio
    async def test_proxy_mode_missing_client_closes_4001(self):
        """WS without scope['client'] cannot be verified and must be rejected."""
        app_called, sent, _ = await self._run_proxy_ws(None, {"172.18.0.2"})

        assert not app_called
        assert sent[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_proxy_mode_trusted_ip_passes(self):
        """WS from a trusted proxy IP with valid headers should pass through."""
        app_called, sent, backend = await self._run_proxy_ws(
            ("172.18.0.2", 40000), {"172.18.0.2", "10.0.0.1"}
        )

        assert app_called
        assert sent == []
        backend.get_user_from_headers.assert_called_once()

    @pytest.mark.asyncio
    async def test_proxy_mode_trust_all_passes_any_ip(self):
        """TRUST_ALL with no trusted IPs keeps the HTTP semantics for WS."""
        app_called, sent, _ = await self._run_proxy_ws(
            ("192.168.1.1", 40000), set(), trust_all=True
        )

        assert app_called
        assert sent == []

    @pytest.mark.asyncio
    async def test_proxy_mode_trust_all_ignored_when_ips_set(self):
        """As for HTTP, TRUST_ALL does not override an explicit trusted IP list."""
        app_called, sent, _ = await self._run_proxy_ws(
            ("192.168.1.1", 40000), {"172.18.0.2"}, trust_all=True
        )

        assert not app_called
        assert sent[0]["code"] == 4001


# ---------------------------------------------------------------------------
# HTTP Routing
# ---------------------------------------------------------------------------


class TestHTTPRouting:
    """HTTP request routing decisions."""

    @pytest.mark.asyncio
    async def test_options_passthrough(self):
        """OPTIONS requests should pass through without any auth."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "OPTIONS",
            "path": "/graphql",
            "headers": [],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        await middleware._handle_http(scope, receive, None)
        assert app_called

    @pytest.mark.asyncio
    async def test_health_endpoint_routed(self):
        """/auth/health should be handled by health_endpoint."""
        from starlette.responses import JSONResponse

        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        health_called = False

        async def mock_health(request):
            nonlocal health_called
            health_called = True
            return JSONResponse({"status": "ok"})

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def noop_send(message):
            pass

        with patch("dagster_authkit.core.middleware.health_endpoint", mock_health):
            middleware = DagsterAuthMiddleware(MagicMock())

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/auth/health",
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            await middleware._handle_http(scope, receive, noop_send)

        assert health_called

    @pytest.mark.asyncio
    async def test_metrics_endpoint_routed(self):
        """/auth/metrics should be handled by metrics_endpoint."""
        from starlette.responses import JSONResponse

        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        metrics_called = False

        async def mock_metrics(request):
            nonlocal metrics_called
            metrics_called = True
            return JSONResponse({"counters": {}})

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def noop_send(message):
            pass

        with patch("dagster_authkit.core.middleware.metrics_endpoint", mock_metrics):
            middleware = DagsterAuthMiddleware(MagicMock())

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/auth/metrics",
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            await middleware._handle_http(scope, receive, noop_send)

        assert metrics_called

    @pytest.mark.asyncio
    async def test_public_path_passthrough(self):
        """Public paths (/auth/login, /auth/logout, /auth/process) skip auth."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        for path in ("/auth/login", "/auth/logout", "/auth/process"):
            app_called = False

            async def mock_app(scope, receive, send):
                nonlocal app_called
                app_called = True

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            middleware = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": path,
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            await middleware._handle_http(scope, receive, None)
            assert app_called, f"Expected passthrough for {path}"

    @pytest.mark.asyncio
    async def test_unauthenticated_graphql_returns_401(self):
        """Unauthenticated POST /graphql should return 401."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        await middleware._handle_http(scope, receive, send_fn)

        assert len(sent_messages) >= 1
        start_msg = sent_messages[0]
        assert start_msg["type"] == "http.response.start"
        assert start_msg["status"] == 401

    @pytest.mark.asyncio
    async def test_unauthenticated_xhr_returns_401(self):
        """Unauthenticated XMLHttpRequest should return 401."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/some/api",
            "headers": [(b"x-requested-with", b"XMLHttpRequest")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        await middleware._handle_http(scope, receive, send_fn)

        assert len(sent_messages) >= 1
        start_msg = sent_messages[0]
        assert start_msg["status"] == 401

    @pytest.mark.asyncio
    async def test_unauthenticated_html_redirects_to_login(self):
        """Unauthenticated regular requests should redirect to /auth/login."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/some/page",
            "headers": [],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        await middleware._handle_http(scope, receive, send_fn)

        assert len(sent_messages) >= 1
        start_msg = sent_messages[0]
        assert start_msg["status"] == 302

    @pytest.mark.asyncio
    async def test_authenticated_user_stored_in_scope(self):
        """Authenticated user should be stored in scope state."""
        from starlette.datastructures import State

        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        captured_scope = None

        async def mock_app(scope, receive, send):
            nonlocal captured_scope
            captured_scope = scope

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/workspace",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}):
            await middleware._handle_http(scope, receive, None)

        assert captured_scope is not None
        state = captured_scope["state"]
        assert isinstance(state, State)
        assert state.user.username == "admin"
        assert state.user.role == Role.ADMIN

    @pytest.mark.asyncio
    async def test_preserves_existing_scope_state(self):
        """Existing scope state dict should be merged into the State object."""
        from starlette.datastructures import State

        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        captured_scope = None

        async def mock_app(scope, receive, send):
            nonlocal captured_scope
            captured_scope = scope

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/workspace",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
            "state": {"existing_key": "existing_value"},
        }

        with patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}):
            await middleware._handle_http(scope, receive, None)

        assert captured_scope is not None
        state = captured_scope["state"]
        assert isinstance(state, State)
        assert state.existing_key == "existing_value"
        assert state.user.username == "admin"


# ---------------------------------------------------------------------------
# Service Token
# ---------------------------------------------------------------------------


class TestServiceToken:
    """Service token authentication for non-interactive API clients."""

    TOKEN = "t" * 32

    @staticmethod
    def _scope(headers, method="POST", path="/graphql"):
        return {
            "type": "http",
            "method": method,
            "path": path,
            "headers": headers,
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("10.0.0.9", 12345),
        }

    async def _run(self, headers, body=None, method="POST", path="/graphql", token=TOKEN, **cfg):
        """Run a request through the middleware and return (captured scope, sent messages)."""
        captured = []
        sent_messages = []

        async def mock_app(scope, receive, send):
            captured.append(scope)

        async def send_fn(message):
            sent_messages.append(message)

        payload = json.dumps(body or {"query": "{ version }"}).encode("utf-8")

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        with patch.multiple(config, DAGSTER_AUTH_SERVICE_TOKEN=token, **cfg):
            await middleware._handle_http(self._scope(headers, method, path), receive, send_fn)

        return (captured[0] if captured else None), sent_messages

    @pytest.mark.asyncio
    async def test_valid_token_authenticates_query(self):
        """A valid token should pass queries through as the configured service user."""
        scope, _ = await self._run([(b"dagster-cloud-api-token", self.TOKEN.encode())])

        assert scope is not None
        user = scope["state"].user
        assert user.username == "service-token"
        assert user.role == Role.VIEWER

    @pytest.mark.asyncio
    async def test_custom_header_role_and_user(self):
        """Header name, role and username should follow the configuration."""
        scope, _ = await self._run(
            [(b"x-api-token", self.TOKEN.encode())],
            DAGSTER_AUTH_SERVICE_TOKEN_HEADER="X-Api-Token",
            DAGSTER_AUTH_SERVICE_TOKEN_ROLE="LAUNCHER",
            DAGSTER_AUTH_SERVICE_TOKEN_USER="prometheus",
        )

        assert scope is not None
        user = scope["state"].user
        assert user.username == "prometheus"
        assert user.role == Role.LAUNCHER

    @pytest.mark.asyncio
    async def test_missing_header_returns_401(self):
        """Without the header, /graphql should still return 401."""
        scope, sent_messages = await self._run([])

        assert scope is None
        assert sent_messages[0]["status"] == 401

    @pytest.mark.asyncio
    async def test_wrong_token_returns_401_and_audits(self):
        """A wrong token should be rejected and recorded in the audit log."""
        with patch("dagster_authkit.core.middleware.log_login_attempt") as mock_audit:
            scope, sent_messages = await self._run([(b"dagster-cloud-api-token", b"x" * 32)])

        assert scope is None
        assert sent_messages[0]["status"] == 401
        mock_audit.assert_called_once_with(
            "service-token", False, "10.0.0.9", "INVALID_SERVICE_TOKEN"
        )

    @pytest.mark.asyncio
    async def test_wrong_token_on_page_returns_401_not_redirect(self):
        """Token clients should get 401 instead of a redirect to the login page."""
        scope, sent_messages = await self._run(
            [(b"dagster-cloud-api-token", b"x" * 32)], method="GET", path="/server_info"
        )

        assert scope is None
        assert sent_messages[0]["status"] == 401

    @pytest.mark.asyncio
    async def test_empty_token_returns_401_and_audits(self):
        """An empty header value is still a presented (invalid) token, not a missing one."""
        with patch("dagster_authkit.core.middleware.log_login_attempt") as mock_audit:
            scope, sent_messages = await self._run(
                [(b"dagster-cloud-api-token", b"")], method="GET", path="/server_info"
            )

        assert scope is None
        assert sent_messages[0]["status"] == 401
        mock_audit.assert_called_once_with(
            "service-token", False, "10.0.0.9", "INVALID_SERVICE_TOKEN"
        )

    @pytest.mark.asyncio
    async def test_header_ignored_when_feature_disabled(self):
        """With no token configured, the header must not authenticate anything."""
        with patch("dagster_authkit.core.middleware.log_login_attempt") as mock_audit:
            scope, sent_messages = await self._run(
                [(b"dagster-cloud-api-token", self.TOKEN.encode())], token=None
            )

        assert scope is None
        assert sent_messages[0]["status"] == 401
        mock_audit.assert_not_called()

    @pytest.mark.asyncio
    async def test_viewer_token_denied_mutation(self):
        """A VIEWER token should go through RBAC and be denied mutations."""
        with patch("dagster_authkit.core.middleware.log_access_control") as mock_audit:
            scope, sent_messages = await self._run(
                [(b"dagster-cloud-api-token", self.TOKEN.encode())],
                body={
                    "query": "mutation { launchPipelineExecution(executionParams: {}) { __typename } }"
                },
            )

        assert scope is None
        payload = json.loads(sent_messages[1]["body"])
        assert "Access Denied" in payload["errors"][0]["message"]
        assert mock_audit.call_args.args[0] == "service-token"

    @pytest.mark.asyncio
    async def test_session_cookie_takes_precedence(self):
        """A valid session should win over the token header."""
        from dagster_authkit.auth.session import sessions

        with patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}):
            scope, _ = await self._run(
                [
                    (b"cookie", b"dagster_session=valid-token"),
                    (b"dagster-cloud-api-token", self.TOKEN.encode()),
                ]
            )

        assert scope is not None
        assert scope["state"].user.username == "admin"

    @pytest.mark.asyncio
    async def test_websocket_ignores_token(self):
        """WebSocket connections stay cookie-only."""
        app_called = False
        sent_messages = []

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def send_fn(message):
            sent_messages.append(message)

        middleware = DagsterAuthMiddleware(mock_app)
        scope = {
            "type": "websocket",
            "path": "/graphql",
            "headers": [(b"dagster-cloud-api-token", self.TOKEN.encode())],
            "query_string": b"",
        }

        with patch.object(config, "DAGSTER_AUTH_SERVICE_TOKEN", self.TOKEN):
            await middleware._handle_websocket(scope, None, send_fn)

        assert not app_called
        assert sent_messages[0]["code"] == 4001


# ---------------------------------------------------------------------------
# GraphQL RBAC
# ---------------------------------------------------------------------------


class TestGraphQLRBAC:
    """GraphQL mutation RBAC enforcement."""

    @pytest.mark.asyncio
    async def test_allowed_mutation_passes(self):
        """Mutations allowed by user's role should pass through."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        body = json.dumps({"query": "mutation { logTelemetry(input: {}) }"}).encode("utf-8")

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}),
            patch.object(
                GraphQLMutationAnalyzer,
                "extract_mutation_names",
                return_value={"logTelemetry"},
            ),
        ):
            await middleware._handle_http(scope, receive, None)

        assert app_called

    @pytest.mark.asyncio
    async def test_denied_mutation_blocked(self):
        """Mutations denied by user's role should return error response."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        sent_messages = []

        async def send_fn(message):
            sent_messages.append(message)

        body = json.dumps({"query": "mutation { launchPipelineExecution(input: {}) }"}).encode(
            "utf-8"
        )

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}),
            patch.object(
                GraphQLMutationAnalyzer,
                "extract_mutation_names",
                return_value={"launchPipelineExecution"},
            ),
        ):
            await middleware._handle_http(scope, receive, send_fn)

        assert not app_called
        assert len(sent_messages) >= 1
        assert sent_messages[0]["status"] == 200

    @pytest.mark.asyncio
    async def test_unparseable_query_blocked(self):
        """Unparseable GraphQL queries should return 400."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        sent_messages = []

        async def send_fn(message):
            sent_messages.append(message)

        body = json.dumps({"query": "mutation { invalid }"}).encode("utf-8")

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}),
            patch.object(
                GraphQLMutationAnalyzer,
                "extract_mutation_names",
                return_value={_SENTINEL_UNPARSEABLE},
            ),
        ):
            await middleware._handle_http(scope, receive, send_fn)

        assert not app_called
        assert sent_messages[0]["status"] == 400

    @pytest.mark.asyncio
    async def test_empty_batch_passthrough(self):
        """Query with no mutations should pass through."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        body = json.dumps({"query": "{ pipelines { name } }"}).encode("utf-8")

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}),
            patch.object(GraphQLMutationAnalyzer, "extract_mutation_names", return_value=set()),
        ):
            await middleware._handle_http(scope, receive, None)

        assert app_called

    @pytest.mark.asyncio
    async def test_invalid_batch_returns_400(self):
        """Non-dict GraphQL batch item should return 400."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False
        sent_messages = []

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def send_fn(message):
            sent_messages.append(message)

        body = json.dumps([{"query": "mutation { a }"}, 42]).encode("utf-8")

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}):
            await middleware._handle_http(scope, receive, send_fn)

        assert not app_called
        assert sent_messages[0]["status"] == 400


# ---------------------------------------------------------------------------
# REST RBAC
# ---------------------------------------------------------------------------


class TestRESTRBAC:
    """REST write RBAC enforcement."""

    @pytest.mark.asyncio
    async def test_viewer_write_blocked(self):
        """VIEWER should be blocked from POST/PUT/DELETE/PATCH to non-GraphQL paths."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        for method in ("POST", "PUT", "DELETE", "PATCH"):
            app_called = False
            sent_messages = []

            async def mock_app(scope, receive, send):
                nonlocal app_called
                app_called = True

            async def send_fn(message):
                sent_messages.append(message)

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            middleware = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": method,
                "path": "/some/api",
                "headers": [(b"cookie", b"dagster_session=valid-token")],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            with patch.object(
                sessions, "validate", return_value={"username": "viewer", "role": 10}
            ):
                await middleware._handle_http(scope, receive, send_fn)

            assert not app_called, f"Expected VIEWER blocked for {method}"
            assert sent_messages[0]["status"] == 403, f"Expected 403 for {method}"

    @pytest.mark.asyncio
    async def test_editor_post_allowed(self):
        """EDITOR should be allowed to POST to non-GraphQL paths."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/some/api",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch.object(sessions, "validate", return_value={"username": "editor", "role": 30}):
            await middleware._handle_http(scope, receive, None)

        assert app_called

    @pytest.mark.asyncio
    async def test_launcher_post_blocked(self):
        """LAUNCHER should be blocked from POST to non-GraphQL paths."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/some/api",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch.object(sessions, "validate", return_value={"username": "launcher", "role": 20}):
            await middleware._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 403


# ---------------------------------------------------------------------------
# GraphQL query in the URL
# ---------------------------------------------------------------------------


class TestGraphQLQueryInURL:
    """Dagster also executes a query from the URL, so mutations there must not pass."""

    LAUNCH = "mutation { launchRun(executionParams: {}) { __typename } }"

    @staticmethod
    async def _run(
        method,
        params,
        role=10,
        headers=(),
        body=b"",
        path="/graphql",
        path_prefix="",
        messages=None,
    ):
        from urllib.parse import urlencode

        from dagster_authkit.auth.session import sessions

        reached = []
        sent = [] if messages is None else messages

        async def app(scope, receive, send):
            reached.append(scope)

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "headers": [(b"cookie", b"dagster_session=valid-token"), *headers],
            "query_string": urlencode(params).encode(),
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }
        with patch.object(sessions, "validate", return_value={"username": "u", "role": role}):
            middleware = DagsterAuthMiddleware(app, path_prefix=path_prefix)
            await middleware._handle_http(scope, receive, send)
        return bool(reached), sent[0]["status"] if sent else None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("role", [10, 20, 30, 40])
    async def test_mutation_over_get_rejected(self, role):
        assert await self._run("GET", {"query": self.LAUNCH}, role) == (False, 405)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("body", [b'{"query": "{ __typename }"}', b"[]", b"0"])
    async def test_mutation_in_url_of_post_rejected(self, body):
        headers = [(b"content-type", b"text/plain")]
        result = await self._run("POST", {"query": self.LAUNCH}, headers=headers, body=body)
        assert result == (False, 400)

    @pytest.mark.asyncio
    async def test_mutation_selected_by_operation_name_rejected(self):
        query = "query A { __typename } mutation B { deleteRun(runId: 1) { __typename } }"
        params = {"query": query, "operationName": "B"}
        assert await self._run("GET", params) == (False, 405)
        params["operationName"] = "A"
        assert await self._run("GET", params) == (True, None)

    @pytest.mark.asyncio
    async def test_unparseable_query_rejected(self):
        assert await self._run("GET", {"query": "mutation {"}) == (False, 400)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("params", [{}, {"query": "{ version }"}])
    async def test_reading_over_get_still_works(self, params):
        assert await self._run("GET", params) == (True, None)

    @pytest.mark.asyncio
    async def test_launcher_json_post_still_works(self):
        headers = [(b"content-type", b"application/json")]
        body = json.dumps({"query": self.LAUNCH}).encode()
        assert await self._run("POST", {}, 20, headers, body) == (True, None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("method", ["HEAD", "PUT", "PATCH", "DELETE"])
    async def test_mutation_in_url_of_other_methods_rejected(self, method):
        messages = []
        result = await self._run(method, {"query": self.LAUNCH}, 40, messages=messages)
        assert result == (False, 405)
        assert (b"allow", b"POST") in messages[0]["headers"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("content_type", [b"application/json", b"application/graphql"])
    async def test_mutation_in_url_rejected_whatever_the_content_type(self, content_type):
        headers = [(b"content-type", content_type)]
        body = b'{"query": "{ __typename }"}'
        result = await self._run("POST", {"query": self.LAUNCH}, 40, headers, body)
        assert result == (False, 400)

    @pytest.mark.asyncio
    async def test_rejection_is_audited(self):
        with patch("dagster_authkit.core.middleware.log_access_control") as audit:
            await self._run("GET", {"query": self.LAUNCH})
        audit.assert_called_once_with("u", "GET", "/graphql", False, ["VIEWER"], "MUTATION_IN_URL")

    @pytest.mark.asyncio
    async def test_path_prefix_mutation_over_get_rejected(self):
        result = await self._run(
            "GET", {"query": self.LAUNCH}, path="/dag/graphql", path_prefix="/dag"
        )
        assert result == (False, 405)

    @pytest.mark.asyncio
    async def test_path_prefix_json_post_is_checked_per_mutation(self):
        query = (
            'mutation { shutdownRepositoryLocation(repositoryLocationName: "x") { __typename } }'
        )
        messages = []
        result = await self._run(
            "POST",
            {},
            30,
            body=json.dumps({"query": query}).encode(),
            path="/dag/graphql",
            path_prefix="/dag",
            messages=messages,
        )
        assert result == (False, 200)
        assert b"Access Denied: ADMIN" in messages[1]["body"]

    @pytest.mark.asyncio
    async def test_asset_key_ending_in_graphql_keeps_rest_rbac(self):
        result = await self._run(
            "POST",
            {},
            body=b'{"query": "{ __typename }"}',
            path="/report_asset_materialization/a/graphql",
        )
        assert result == (False, 403)

    @pytest.mark.asyncio
    async def test_host_header_does_not_change_the_checked_path(self):
        headers = [(b"host", b"localhost/auth/login?x=")]
        assert await self._run("GET", {"query": self.LAUNCH}, headers=headers) == (False, 405)

    def test_patch_passes_path_prefix_to_middleware(self, monkeypatch):
        import dagster_webserver.webserver as webserver_module

        from dagster_authkit.core import patch as patch_module

        cls = webserver_module.DagsterWebserver
        for name in ("build_routes", "index_html_endpoint"):
            monkeypatch.setattr(cls, name, getattr(cls, name))
        monkeypatch.setattr(cls, "build_middleware", lambda self: [])
        monkeypatch.setattr(cls, "_authkit_patched", False, raising=False)
        monkeypatch.setattr(patch_module, "original_index_html", patch_module.original_index_html)

        patch_module.apply_patches()
        server = MagicMock(_app_path_prefix="/dag")

        assert cls.build_middleware(server)[0].kwargs == {"path_prefix": "/dag"}


# ---------------------------------------------------------------------------
# Proxy Mode
# ---------------------------------------------------------------------------


class TestProxyMode:
    """Proxy authentication mode."""

    @pytest.fixture
    def proxy_backend(self):
        mock_backend = MagicMock()
        mock_backend.get_user_from_headers.return_value = AuthUser(
            username="john",
            role=Role.ADMIN,
            email="john@c.com",
        )
        return mock_backend

    @pytest.mark.asyncio
    async def test_login_endpoint_disabled(self, proxy_backend):
        """GET /auth/login should return 404 in proxy mode."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/auth/login",
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            await mw._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 404

    @pytest.mark.asyncio
    async def test_process_endpoint_disabled(self, proxy_backend):
        """POST /auth/process should return 404 in proxy mode."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "POST",
                "path": "/auth/process",
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("127.0.0.1", 12345),
            }

            await mw._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 404

    @pytest.mark.asyncio
    async def test_trusted_proxy_with_headers(self, proxy_backend):
        """Request from trusted proxy with valid headers should pass through."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/workspace",
                "headers": [(b"remote-user", b"john")],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("10.0.0.1", 12345),
            }

            await mw._handle_http(scope, receive, None)

        assert app_called

    @pytest.mark.asyncio
    async def test_untrusted_proxy_returns_403(self, proxy_backend):
        """Request from untrusted IP should return 403."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/workspace",
                "headers": [(b"remote-user", b"john")],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("10.0.0.2", 12345),
            }

            await mw._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 403

    @pytest.mark.asyncio
    async def test_proxy_missing_headers_returns_401(self, proxy_backend):
        """Request from trusted proxy without auth headers should return 401."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        proxy_backend.get_user_from_headers.return_value = None
        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/workspace",
                "headers": [],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("10.0.0.1", 12345),
            }

            await mw._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 401

    @pytest.mark.asyncio
    async def test_proxy_trust_all_bypasses_ip_check(self, proxy_backend):
        """TRUST_ALL=true should skip IP check."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        with (
            patch.object(config, "AUTH_BACKEND", "proxy"),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset()),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", True),
            patch("dagster_authkit.core.middleware.get_backend", return_value=proxy_backend),
        ):
            mw = DagsterAuthMiddleware(mock_app)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/workspace",
                "headers": [(b"remote-user", b"john")],
                "query_string": b"",
                "server": ("localhost", 3000),
                "client": ("192.168.1.1", 12345),
            }

            await mw._handle_http(scope, receive, None)

        assert app_called


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class TestHelpers:
    """Helper method unit tests."""

    def test_is_public_path(self):
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        mw = DagsterAuthMiddleware(MagicMock())
        assert mw._is_public_path("/auth/login") is True
        assert mw._is_public_path("/auth/health") is True
        assert mw._is_public_path("/auth/metrics") is True
        assert mw._is_public_path("/auth/some-random") is True
        assert mw._is_public_path("/static/main.js") is True
        assert mw._is_public_path("/graphql") is False
        assert mw._is_public_path("/workspace") is False
        assert mw._is_public_path("/") is False

    def test_parse_json_valid(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._parse_json(b'{"key": "value"}')
        assert result == {"key": "value"}

    def test_parse_json_invalid(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._parse_json(b"not json")
        assert result == {}

    def test_parse_json_utf8_error(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._parse_json(b"\xff\xfe")
        assert result == {}

    def test_normalize_graphql_items_single_dict(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._normalize_graphql_items({"query": "mutation { test }"})
        assert result == [{"query": "mutation { test }"}]

    def test_normalize_graphql_items_list(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._normalize_graphql_items(
            [{"query": "mutation { a }"}, {"query": "mutation { b }"}]
        )
        assert len(result) == 2

    def test_normalize_graphql_items_non_dict_returns_empty(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._normalize_graphql_items([42, "string"])
        assert result == []

    def test_scope_headers_to_dict(self):
        mw = DagsterAuthMiddleware(MagicMock())
        scope = {
            "headers": [
                (b"host", b"localhost"),
                (b"cookie", b"session=abc"),
                (b"x-custom", b"value"),
            ]
        }
        result = mw._scope_headers_to_dict(scope)
        assert result == {"host": "localhost", "cookie": "session=abc", "x-custom": "value"}

    def test_parse_cookie_header(self):
        mw = DagsterAuthMiddleware(MagicMock())
        result = mw._parse_cookie_header("session=abc; token=xyz; other=value")
        assert result == {"session": "abc", "token": "xyz", "other": "value"}

    def test_parse_cookie_header_empty(self):
        mw = DagsterAuthMiddleware(MagicMock())
        assert mw._parse_cookie_header("") == {}

    def test_parse_cookie_header_no_equals(self):
        mw = DagsterAuthMiddleware(MagicMock())
        assert mw._parse_cookie_header("justtext") == {}

    @pytest.mark.asyncio
    async def test_inject_headers_send(self):
        """_inject_headers_send should add security headers to responses."""
        captured = []

        async def mock_send(message):
            captured.append(message)

        wrapped_send = DagsterAuthMiddleware._inject_headers_send(mock_send)
        await wrapped_send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/html")],
            }
        )

        headers = _get_header_dict(captured[0].get("headers", []))
        expected = SecurityHardening.get_security_headers()
        for key, value in expected.items():
            assert headers[key] == value

    def test_generate_dagster_error_response(self):
        mw = DagsterAuthMiddleware(MagicMock())
        user = AuthUser(username="viewer", role=Role.VIEWER)
        response = mw._generate_dagster_error_response(user, "launchPipeline", Role.EDITOR)
        assert response.status_code == 200
        data = json.loads(response.body)
        assert "errors" in data
        assert "Access Denied" in data["errors"][0]["message"]

    def test_generate_dagster_error_response_format(self):
        mw = DagsterAuthMiddleware(MagicMock())
        user = AuthUser(username="admin", role=Role.ADMIN)
        response = mw._generate_dagster_error_response(user, "deletePipeline", Role.ADMIN)
        body = json.loads(response.body)
        assert body["data"]["deletePipeline"]["__typename"] == "PythonError"
        assert body["data"]["deletePipeline"]["cls_name"] == "AccessControlError"

    def test_forbidden_html_response(self):
        mw = DagsterAuthMiddleware(MagicMock())
        user = AuthUser(username="viewer", role=Role.VIEWER, email="v@c.com")
        response = mw._forbidden_html_response(user, "/api", "POST", "REQUIRES_EDITOR")
        assert response.status_code == 403
        assert response.media_type == "text/html"

    def test_is_request_from_trusted_proxy_trusted(self):
        with patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})):
            mw = DagsterAuthMiddleware(MagicMock())
            request = MagicMock()
            request.client.host = "10.0.0.1"
            assert mw._is_request_from_trusted_proxy(request) is True

    def test_is_request_from_trusted_proxy_untrusted(self):
        with patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})):
            mw = DagsterAuthMiddleware(MagicMock())
            request = MagicMock()
            request.client.host = "10.0.0.2"
            assert mw._is_request_from_trusted_proxy(request) is False

    def test_is_request_from_trusted_proxy_no_client(self):
        with patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})):
            mw = DagsterAuthMiddleware(MagicMock())
            request = MagicMock()
            request.client = None
            assert mw._is_request_from_trusted_proxy(request) is False

    def test_is_request_from_trusted_proxy_trust_all(self):
        with patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset()):
            mw = DagsterAuthMiddleware(MagicMock())
            request = MagicMock()
            request.client = None
            with patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", True):
                assert mw._is_request_from_trusted_proxy(request) is True

    def test_is_trusted_proxy_ip_shared_helper(self):
        """HTTP and WS share one IP-level trust check."""
        with (
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUSTED_IPS", frozenset({"10.0.0.1"})),
            patch.object(config, "DAGSTER_AUTH_PROXY_TRUST_ALL", False),
        ):
            assert DagsterAuthMiddleware._is_trusted_proxy_ip("10.0.0.1") is True
            assert DagsterAuthMiddleware._is_trusted_proxy_ip("10.0.0.2") is False
            assert DagsterAuthMiddleware._is_trusted_proxy_ip(None) is False

    def test_is_request_from_trusted_proxy_delegates_to_ip_helper(self):
        mw = DagsterAuthMiddleware(MagicMock())
        request = MagicMock()
        request.client.host = "10.0.0.7"
        with patch.object(
            DagsterAuthMiddleware, "_is_trusted_proxy_ip", return_value=True
        ) as helper:
            assert mw._is_request_from_trusted_proxy(request) is True
        helper.assert_called_once_with("10.0.0.7")


# ---------------------------------------------------------------------------
# Tracking / Logging
# ---------------------------------------------------------------------------


class TestTracking:
    """Tracking and logging in middleware."""

    @pytest.mark.asyncio
    async def test_passthrough_tracks_duration(self):
        """_passthrough should call track_request_duration."""
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        app_called = False

        async def mock_app(scope, receive, send):
            nonlocal app_called
            app_called = True

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/workspace",
            "headers": [],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch("dagster_authkit.core.middleware.track_request_duration") as mock_track:
            await middleware._passthrough(scope, receive, None)

        assert app_called
        mock_track.assert_called_once()
        args = mock_track.call_args[0]
        assert args[0] == "/workspace"
        assert isinstance(args[1], float)

    @pytest.mark.asyncio
    async def test_rbac_allowed_tracks_decision(self):
        """Allowed mutations should call track_rbac_decision with True."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        async def mock_app(scope, receive, send):
            pass

        body = json.dumps({"query": "mutation { launchPipelineExecution(input: {}) }"}).encode(
            "utf-8"
        )

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "admin", "role": 40}),
            patch.object(
                GraphQLMutationAnalyzer,
                "extract_mutation_names",
                return_value={"launchPipelineExecution"},
            ),
            patch("dagster_authkit.core.middleware.track_rbac_decision") as mock_track,
        ):
            await middleware._handle_http(scope, receive, None)

        mock_track.assert_called_once_with(True, "ADMIN")

    @pytest.mark.asyncio
    async def test_rbac_denied_tracks_decision(self):
        """Denied mutations should call track_rbac_decision with False."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        async def mock_app(scope, receive, send):
            pass

        sent_messages = []

        async def send_fn(message):
            sent_messages.append(message)

        body = json.dumps({"query": "mutation { launchPipelineExecution(input: {}) }"}).encode(
            "utf-8"
        )

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/graphql",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}),
            patch.object(
                GraphQLMutationAnalyzer,
                "extract_mutation_names",
                return_value={"launchPipelineExecution"},
            ),
            patch("dagster_authkit.core.middleware.track_rbac_decision") as mock_track,
        ):
            await middleware._handle_http(scope, receive, send_fn)

        mock_track.assert_called_once_with(False, "VIEWER")

    @pytest.mark.asyncio
    async def test_rest_denied_logs_access_control(self):
        """Denied REST writes should call log_access_control."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        async def mock_app(scope, receive, send):
            pass

        sent_messages = []

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/some/api",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with (
            patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}),
            patch("dagster_authkit.core.middleware.log_access_control") as mock_log,
        ):
            await middleware._handle_http(scope, receive, send_fn)

        mock_log.assert_called_once()

    @pytest.mark.asyncio
    async def test_rest_denied_returns_html_forbidden(self):
        """Denied REST writes should return 403 with HTML body."""
        from dagster_authkit.auth.session import sessions
        from dagster_authkit.core.middleware import DagsterAuthMiddleware

        sent_messages = []

        async def mock_app(scope, receive, send):
            pass

        async def send_fn(message):
            sent_messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        middleware = DagsterAuthMiddleware(mock_app)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/some/api",
            "headers": [(b"cookie", b"dagster_session=valid-token")],
            "query_string": b"",
            "server": ("localhost", 3000),
            "client": ("127.0.0.1", 12345),
        }

        with patch.object(sessions, "validate", return_value={"username": "viewer", "role": 10}):
            await middleware._handle_http(scope, receive, send_fn)

        assert sent_messages[0]["status"] == 403


class TestDuplicateProxyHeaders:
    """Repeated request headers must be merged, not collapsed.

    Teleport app access forwards one header line per trait value, so a user in
    three groups arrives with three repeated ``Remote-Groups`` lines. RFC 9110
    (section 5.3) treats field lines with the same name as one comma-separated
    value; reading headers into a plain dict keeps a single occurrence and makes
    every group except one invisible to role mapping.
    """

    @pytest.fixture
    def middleware(self):
        from dagster_authkit.auth.backends.proxy import ProxyAuthBackend

        async def app(scope, receive, send):
            pass

        mw = DagsterAuthMiddleware(app)
        mw.proxy_backend = ProxyAuthBackend(
            {
                "DAGSTER_AUTH_PROXY_USER_HEADER": "Remote-User",
                "DAGSTER_AUTH_PROXY_GROUPS_HEADER": "Remote-Groups",
                "DAGSTER_AUTH_PROXY_EMAIL_HEADER": "Remote-Email",
                "DAGSTER_AUTH_PROXY_NAME_HEADER": "Remote-Name",
                "DAGSTER_AUTH_PROXY_GROUP_PATTERN": "dagster-{role}",
            }
        )
        return mw

    @staticmethod
    def _proxy_request(groups):
        from starlette.requests import Request

        headers = [
            (b"host", b"dagster.phft.team"),
            (b"remote-user", b"red"),
            (b"remote-email", b"red@phft.team"),
        ]
        headers += [(b"remote-groups", group.encode("latin-1")) for group in groups]
        return Request({"type": "http", "headers": headers})

    def test_repeated_remote_groups_headers_map_role(self, middleware):
        """The admin group is the LAST of three repeated Remote-Groups lines.

        Keeping only the first line (or the last) loses the admin group and
        maps the user to the VIEWER default instead of ADMIN.
        """
        request = self._proxy_request(["mail-users", "teleport-admin", "dagster-admins"])
        user = middleware._get_user_from_proxy(request)

        assert user is not None, "proxy auth should succeed with repeated headers"
        assert user.role == Role.ADMIN

    def test_repeated_headers_role_independent_of_order(self, middleware):
        """Order independence: with the admin group FIRST the role resolves.

        Starlette's dict() keeps the first line, so this passes today; it pins
        that the merge must not regress to a different single-occurrence rule
        (e.g. last-wins) and must not reorder values.
        """
        request = self._proxy_request(["dagster-admins", "mail-users"])
        user = middleware._get_user_from_proxy(request)

        assert user is not None
        assert user.role == Role.ADMIN

    def test_scope_headers_to_dict_joins_duplicates(self):
        """_scope_headers_to_dict joins repeated header lines with commas."""
        scope = {
            "type": "websocket",
            "headers": [
                (b"remote-groups", b"mail-users"),
                (b"remote-groups", b"dagster-admins"),
            ],
        }

        merged = DagsterAuthMiddleware._scope_headers_to_dict(scope)

        assert merged["remote-groups"] == "mail-users,dagster-admins"

    def test_scope_headers_to_dict_single_value_unchanged(self):
        """Headers appearing once are not modified by the merge."""
        scope = {
            "type": "websocket",
            "headers": [
                (b"remote-user", b"red"),
                (b"remote-groups", b"dagster-admins"),
            ],
        }

        merged = DagsterAuthMiddleware._scope_headers_to_dict(scope)

        assert merged["remote-user"] == "red"
        assert merged["remote-groups"] == "dagster-admins"

    def test_scope_headers_to_dict_keeps_first_cookie_line(self):
        """Cookie is the folding exception: RFC 9110 section 5.3 excludes it.

        RFC 6265 cookie syntax has no comma-folding form and
        _parse_cookie_header splits on ';' only, so repeated Cookie lines
        keep the first occurrence instead of being comma-joined.
        """
        scope = {
            "type": "websocket",
            "headers": [
                (b"cookie", b"dagster_session=token-a"),
                (b"cookie", b"other=token-b"),
            ],
        }

        merged = DagsterAuthMiddleware._scope_headers_to_dict(scope)

        assert merged["cookie"] == "dagster_session=token-a"

    @pytest.fixture
    def dn_middleware(self):
        """Middleware whose backend maps full LDAP DNs (commas inside)."""
        from dagster_authkit.auth.backends.proxy import ProxyAuthBackend

        async def app(scope, receive, send):
            pass

        mw = DagsterAuthMiddleware(app)
        mw.proxy_backend = ProxyAuthBackend(
            {
                "DAGSTER_AUTH_PROXY_USER_HEADER": "Remote-User",
                "DAGSTER_AUTH_PROXY_GROUPS_HEADER": "Remote-Groups",
                "DAGSTER_AUTH_PROXY_EMAIL_HEADER": "Remote-Email",
                "DAGSTER_AUTH_PROXY_NAME_HEADER": "Remote-Name",
                "DAGSTER_AUTH_PROXY_GROUP_PATTERN": "cn={role},ou=dagster,dc=phft",
            }
        )
        return mw

    def test_repeated_ldap_dn_lines_parsed_separately(self, dn_middleware):
        """Each repeated line is parsed separately: a comma is INSIDE a DN.

        Comma-joining the lines yields one bogus DN blob — _parse_groups_header
        treats commas as DN-internal and falls back to "single LDAP DN", so no
        role matches. The admin DN is not the first line.
        """
        request = self._proxy_request(
            [
                "cn=editors,ou=dagster,dc=phft",
                "cn=admins,ou=dagster,dc=phft",
            ]
        )
        user = dn_middleware._get_user_from_proxy(request)

        assert user is not None
        assert user.role == Role.ADMIN

    def test_repeated_json_array_lines_parsed_separately(self, middleware):
        """Each repeated JSON-array line is parsed separately.

        Comma-joining breaks the JSON framing (["a"],["b"] is not a JSON
        array), so the arrays must be decoded per line and combined.
        """
        request = self._proxy_request(
            [
                '["mail-users"]',
                '["dagster-admins"]',
            ]
        )
        user = middleware._get_user_from_proxy(request)

        assert user is not None
        assert user.role == Role.ADMIN
