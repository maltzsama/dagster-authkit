"""
Tests for dagster_authkit/api/routes.py

Covers:
- CSRF double-submit cookie pattern
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from dagster_authkit.api.routes import _generate_csrf_token, _validate_csrf_token


class TestCsrfDoubleSubmit:
    """Verifies the double-submit cookie CSRF pattern."""

    def test_validate_matching_token_and_cookie(self):
        """Token e cookie iguais → válido."""
        token = _generate_csrf_token()
        assert _validate_csrf_token(token, cookie=token) is True

    def test_validate_mismatched_token_and_cookie(self):
        """Token e cookie diferentes → inválido."""
        token_a = _generate_csrf_token()
        token_b = _generate_csrf_token()
        assert _validate_csrf_token(token_a, cookie=token_b) is False

    def test_validate_token_with_empty_cookie(self):
        """Token assinado sem cookie → inválido."""
        token = _generate_csrf_token()
        assert _validate_csrf_token(token, cookie="") is False

    @pytest.mark.parametrize(
        "token,cookie",
        [("tókén", "abc"), ("abc", "tókén"), ("tókén", "tókén")],
    )
    def test_validate_non_ascii_input(self, token, cookie):
        """Entrada não ASCII → inválido, sem TypeError."""
        assert _validate_csrf_token(token, cookie=cookie) is False

    def test_validate_empty_token(self):
        """Token vazio → inválido."""
        assert _validate_csrf_token("", cookie="x") is False

    def test_validate_expired_token(self):
        """Token expirado → inválido."""
        token = _generate_csrf_token()
        with patch("dagster_authkit.api.routes._CSRF_MAX_AGE", -1):
            assert _validate_csrf_token(token, cookie=token) is False

    def test_validate_tampered_token(self):
        """Token adulterado → inválido."""
        token = _generate_csrf_token() + "x"
        assert _validate_csrf_token(token, cookie=token) is False

    @pytest.mark.asyncio
    async def test_login_page_sets_csrf_cookie(self):
        """GET /auth/login deve setar cookie csrf_token."""
        from dagster_authkit.api.routes import login_page

        request = MagicMock()
        request.query_params.get.return_value = "/"

        response = await login_page(request)

        cookie_headers = response.headers.getlist("set-cookie")
        csrf_cookie = next((h for h in cookie_headers if h.startswith("csrf_token=")), None)
        assert csrf_cookie is not None, "Response must set csrf_token cookie"
        assert "HttpOnly" in csrf_cookie
        assert "SameSite=lax" in csrf_cookie or "SameSite=Lax" in csrf_cookie

    @pytest.mark.asyncio
    async def test_login_page_token_matches_cookie(self):
        """Token no form e no cookie devem ser o mesmo valor."""
        from dagster_authkit.api.routes import login_page

        request = MagicMock()
        request.query_params.get.return_value = "/"

        response = await login_page(request)

        cookie_headers = response.headers.getlist("set-cookie")
        csrf_cookie = next((h for h in cookie_headers if h.startswith("csrf_token=")), "")
        cookie_value = csrf_cookie.split(";")[0].split("=", 1)[1]

        body = response.body.decode("utf-8")
        assert f'value="{cookie_value}"' in body, "Form token must match cookie value"

    @pytest.mark.asyncio
    async def test_login_page_reuses_valid_existing_csrf_cookie(self):
        """A still-valid existing csrf_token cookie must not be rotated
        otherwise an incidental request to a protected path (e.g. the
        browser's automatic /favicon.ico call, redirected to /auth/login by
        DagsterAuthMiddleware) silently breaks a login form already open in
        the user's browser."""
        from dagster_authkit.api.routes import login_page

        existing_token = _generate_csrf_token()
        request = MagicMock()
        request.query_params.get.return_value = "/"
        request.cookies = {"csrf_token": existing_token}

        response = await login_page(request)

        cookie_headers = response.headers.getlist("set-cookie")
        csrf_cookie = next((h for h in cookie_headers if h.startswith("csrf_token=")), None)
        assert csrf_cookie is None, "Must not rotate a still-valid csrf_token cookie"

        body = response.body.decode("utf-8")
        assert f'value="{existing_token}"' in body, "Form must reuse the existing cookie's token"

    @pytest.mark.asyncio
    async def test_login_page_rotates_invalid_existing_csrf_cookie(self):
        """An expired/malformed existing cookie must still be safely replaced."""
        from dagster_authkit.api.routes import login_page

        request = MagicMock()
        request.query_params.get.return_value = "/"
        request.cookies = {"csrf_token": "not-a-valid-token"}

        response = await login_page(request)

        cookie_headers = response.headers.getlist("set-cookie")
        csrf_cookie = next((h for h in cookie_headers if h.startswith("csrf_token=")), None)
        assert csrf_cookie is not None, "Must mint a fresh token when the existing one is invalid"

    @pytest.mark.asyncio
    async def test_process_login_rejects_mismatched_cookie(self):
        """Cookie diferente do form → redirect com erro."""
        from dagster_authkit.api.routes import process_login

        form_token = _generate_csrf_token()
        cookie_token = _generate_csrf_token()

        form_data = {
            "username": "admin",
            "password": "admin",
            "csrf_token": form_token,
            "next": "/",
        }

        request = MagicMock()
        request.form = AsyncMock(return_value=form_data)
        request.cookies = {"csrf_token": cookie_token}

        response = await process_login(request)

        assert response.status_code == 302
        assert "error=Invalid+request" in str(response.headers.get("location", ""))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "cookies",
        [{}, {"csrf_token": ""}, {"csrf_token": "tókén"}],
        ids=["missing", "empty", "non-ascii"],
    )
    async def test_process_login_rejects_unusable_cookie(self, cookies):
        """Login CSRF: um token assinado válido sem o cookie não pode logar."""
        from dagster_authkit.api.routes import process_login

        request = MagicMock()
        request.form = AsyncMock(
            return_value={
                "username": "admin",
                "password": "admin",
                "csrf_token": _generate_csrf_token(),
                "next": "/",
            }
        )
        request.cookies = cookies
        request.client.host = "127.0.0.1"

        with (
            patch("dagster_authkit.api.routes.get_rate_limiter") as mock_rl,
            patch("dagster_authkit.api.routes.get_backend") as mock_get_backend,
            patch("dagster_authkit.api.routes.sessions") as mock_sessions,
        ):
            mock_rl.return_value.check_and_record.return_value = (False, 1)
            mock_sessions.create.return_value = "fake-session-token"

            response = await process_login(request)

        assert response.status_code == 302
        assert "error=Invalid+request." in response.headers.get("location", "")
        assert "set-cookie" not in response.headers
        mock_get_backend.assert_not_called()
        mock_sessions.create.assert_not_called()

    @pytest.mark.asyncio
    async def test_process_login_accepts_matching_cookie(self):
        """Cookie e form iguais + credenciais válidas → login OK."""
        from dagster_authkit.api.routes import process_login

        token = _generate_csrf_token()
        form_data = {
            "username": "admin",
            "password": "admin",
            "csrf_token": token,
            "next": "/",
        }

        request = MagicMock()
        request.form = AsyncMock(return_value=form_data)
        request.cookies = {"csrf_token": token}
        request.client.host = "127.0.0.1"

        with (
            patch("dagster_authkit.api.routes.get_rate_limiter") as mock_rl,
            patch("dagster_authkit.api.routes.get_backend") as mock_get_backend,
            patch("dagster_authkit.api.routes.sessions") as mock_sessions,
        ):
            mock_limiter = MagicMock()
            mock_limiter.check_and_record.return_value = (False, 1)
            mock_rl.return_value = mock_limiter

            mock_backend = MagicMock()
            mock_backend.authenticate.return_value = MagicMock(
                to_dict=MagicMock(return_value={"username": "admin", "role": "ADMIN"})
            )
            mock_get_backend.return_value = mock_backend

            mock_sessions.create.return_value = "fake-session-token"

            response = await process_login(request)

        assert response.status_code == 302
        location = response.headers.get("location", "")
        assert "error=" not in location.replace("/auth/login?", ""), (
            f"Expected success redirect, got: {location}"
        )

    @pytest.mark.asyncio
    async def test_process_login_shows_error_when_no_session_can_be_created(self):
        """A session that cannot get its version is refused; the user gets
        the login page with an error instead of a bare 500."""
        from dagster_authkit.api.routes import process_login
        from dagster_authkit.auth.session import SessionVersionUnavailableError

        token = _generate_csrf_token()
        request = MagicMock()
        request.form = AsyncMock(
            return_value={
                "username": "admin",
                "password": "admin",
                "csrf_token": token,
                "next": "/",
            }
        )
        request.cookies = {"csrf_token": token}
        request.client.host = "127.0.0.1"

        with (
            patch("dagster_authkit.api.routes.get_rate_limiter") as mock_rl,
            patch("dagster_authkit.api.routes.get_backend") as mock_get_backend,
            patch("dagster_authkit.api.routes.sessions") as mock_sessions,
        ):
            mock_rl.return_value.check_and_record.return_value = (False, 1)
            mock_get_backend.return_value.authenticate.return_value = MagicMock(
                to_dict=MagicMock(return_value={"username": "admin", "role": "ADMIN"})
            )
            mock_sessions.create.side_effect = SessionVersionUnavailableError("db down")

            response = await process_login(request)

        assert response.status_code == 302
        assert "error=System+error." in response.headers.get("location", "")
        assert "set-cookie" not in response.headers


class TestLogout:
    """Verifies that logout ends the presented session."""

    @staticmethod
    def request_with_session(token):
        from dagster_authkit.utils.config import config

        request = MagicMock()
        request.cookies = {config.SESSION_COOKIE_NAME: token}
        request.client.host = "127.0.0.1"
        return request

    @pytest.mark.asyncio
    async def test_logout_revokes_valid_session(self, monkeypatch):
        from dagster_authkit.api.routes import logout

        monkeypatch.setattr("dagster_authkit.api.routes.config.AUTH_BACKEND", "sql")
        with patch("dagster_authkit.api.routes.sessions") as mock_sessions:
            mock_sessions.validate.return_value = {"username": "admin"}
            response = await logout(self.request_with_session("tok"))

        mock_sessions.revoke.assert_called_once_with("tok")
        assert response.status_code == 302

    @pytest.mark.asyncio
    async def test_logout_revokes_session_that_does_not_validate(self, monkeypatch):
        """validate() fails closed while the DB is down; the stored session
        must still be revoked, or it becomes valid again once the DB is back."""
        from dagster_authkit.api.routes import logout

        monkeypatch.setattr("dagster_authkit.api.routes.config.AUTH_BACKEND", "sql")
        with (
            patch("dagster_authkit.api.routes.sessions") as mock_sessions,
            patch("dagster_authkit.api.routes.log_logout") as mock_log,
        ):
            mock_sessions.validate.return_value = None
            response = await logout(self.request_with_session("tok"))

        mock_sessions.revoke.assert_called_once_with("tok")
        assert mock_log.call_args[0][0] == "unknown"
        assert response.status_code == 302
