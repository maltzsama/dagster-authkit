"""
Unit tests for utils/display.py

Covers:
- print_banner output format
- print_config_summary masking of sensitive keys
- show_security_banner output format
"""


from dagster_authkit.utils.display import (
    print_banner,
    print_config_summary,
    redact_url_credentials,
    show_security_banner,
)


class TestPrintBanner:
    """Verifies the startup banner."""

    def test_prints_dagster_authkit(self, capsys):
        """Banner should mention Dagster AuthKit."""
        print_banner()
        output = capsys.readouterr().out
        assert "DAGSTER AUTHKIT" in output

    def test_returns_none(self):
        """print_banner should return None."""
        assert print_banner() is None


class TestPrintConfigSummary:
    """Verifies configuration summary printing."""

    def test_prints_config_keys(self, capsys):
        """Summary should include non-sensitive config keys."""
        print_config_summary({"AUTH_BACKEND": "sql", "ENV": "production"})
        output = capsys.readouterr().out
        assert "AUTH_BACKEND" in output
        assert "sql" in output

    def test_masks_password(self, capsys):
        """PASSWORD keys should be masked."""
        print_config_summary({"ADMIN_PASSWORD": "secret123"})
        output = capsys.readouterr().out
        assert "********" in output
        assert "secret123" not in output

    def test_masks_secret_key(self, capsys):
        """SECRET_KEY should be masked."""
        print_config_summary({"SECRET_KEY": "my-secret"})
        output = capsys.readouterr().out
        assert "********" in output
        assert "my-secret" not in output

    def test_masks_token(self, capsys):
        """TOKEN keys should be masked."""
        print_config_summary({"OAUTH_TOKEN": "abc123"})
        output = capsys.readouterr().out
        assert "********" in output

    def test_shows_non_sensitive_values(self, capsys):
        """Non-sensitive values should be visible."""
        print_config_summary({"SESSION_MAX_AGE": 86400})
        output = capsys.readouterr().out
        assert "86400" in output

    def test_returns_none(self):
        """print_config_summary should return None."""
        assert print_config_summary({}) is None

    def test_redacts_database_and_redis_url_passwords_by_default(self, capsys):
        """DSN credentials should be redacted by default."""
        print_config_summary(
            {
                "DAGSTER_AUTH_DATABASE_URL": "postgresql://dagster_auth:s3cr3t@postgres:5432/dagster_auth",
                "REDIS_URL": "redis://:r3dis-pass@redis:6379/0",
                "SHOW_SECRETS": False,
            }
        )
        output = capsys.readouterr().out
        assert "s3cr3t" not in output
        assert "r3dis-pass" not in output
        assert "postgresql://dagster_auth:********@postgres:5432/dagster_auth" in output
        assert "redis://:********@redis:6379/0" in output
        assert "SHOW_SECRETS: False" in output

    def test_show_secrets_prints_raw_values(self, capsys):
        """show_secrets=True should print secrets and DSN passwords unredacted."""
        print_config_summary(
            {
                "ADMIN_PASSWORD": "secret123",
                "SECRET_KEY": "my-secret",
                "DAGSTER_AUTH_DATABASE_URL": "postgresql://dagster_auth:s3cr3t@postgres:5432/dagster_auth",
                "REDIS_URL": "redis://:r3dis-pass@redis:6379/0",
            },
            show_secrets=True,
        )
        output = capsys.readouterr().out
        assert "secret123" in output
        assert "my-secret" in output
        assert "postgresql://dagster_auth:s3cr3t@postgres:5432/dagster_auth" in output
        assert "redis://:r3dis-pass@redis:6379/0" in output


class TestRedactUrlCredentials:
    """Verifies URL/DSN credential redaction helper."""

    def test_redacts_postgres_user_password(self):
        url = "postgresql://dagster_auth:topsecret@postgres:5432/dagster_auth"
        assert (
            redact_url_credentials(url)
            == "postgresql://dagster_auth:********@postgres:5432/dagster_auth"
        )

    def test_redacts_redis_password_only(self):
        url = "redis://:redis-secret@redis:6379/0"
        assert redact_url_credentials(url) == "redis://:********@redis:6379/0"

    def test_redacts_ipv6_host_and_at_in_password(self):
        url = "rediss://default:p@ss:word@[::1]:6379/0"
        assert redact_url_credentials(url) == "rediss://default:********@[::1]:6379/0"

    def test_redacts_sensitive_query_params(self):
        url = "postgresql://postgres:5432/auth?sslmode=require&password=s3cr3t&token=tok123"
        assert (
            redact_url_credentials(url)
            == "postgresql://postgres:5432/auth?sslmode=require&password=********&token=********"
        )

    def test_leaves_credential_free_urls_and_plain_strings_unchanged(self):
        unchanged = [
            "sqlite:///./dagster_auth.db",
            "redis://redis:6379/0",
            "postgresql://dagster@postgres:5432/dagster",
            "https://dagster.example.com/logout",
            "not-a-url",
        ]
        for value in unchanged:
            assert redact_url_credentials(value) == value


class TestShowSecurityBanner:
    """Verifies first-run security banner."""

    def test_prints_admin_password(self, capsys):
        """Banner should display the generated password."""
        show_security_banner("temp-pass-123")
        output = capsys.readouterr().out
        assert "temp-pass-123" in output

    def test_prints_warning_message(self, capsys):
        """Banner should warn user to save the password."""
        show_security_banner("pass")
        output = capsys.readouterr().out
        assert "SAVE THIS PASSWORD" in output

    def test_prints_username_admin(self, capsys):
        """Banner should show username as admin."""
        show_security_banner("pass")
        output = capsys.readouterr().out
        assert "Username: admin" in output

    def test_returns_none(self):
        """show_security_banner should return None."""
        assert show_security_banner("pass") is None
