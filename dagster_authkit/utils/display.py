"""
Display Utilities - AuthKit UI for Terminal
"""

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SENSITIVE_KEY_PARTS = ("PASSWORD", "SECRET", "KEY", "TOKEN")
_SENSITIVE_QUERY_PARTS = ("password", "secret", "token")


def redact_url_credentials(value: str) -> str:
    """
    Redact embedded passwords and sensitive query parameters from a URL/DSN.

    Non-URL strings and URLs without credentials are returned unchanged.
    """
    if not isinstance(value, str) or "://" not in value:
        return value

    try:
        parsed = urlsplit(value)
    except ValueError:
        return "********"

    netloc = parsed.netloc
    changed = False

    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        user, colon, _password = userinfo.partition(":")
        if colon:
            netloc = f"{user}:********@{hostport}"
            changed = True

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = []
        query_changed = False
        for param_key, param_val in pairs:
            if any(part in param_key.lower() for part in _SENSITIVE_QUERY_PARTS):
                redacted_pairs.append((param_key, "********"))
                query_changed = True
            else:
                redacted_pairs.append((param_key, param_val))
        if query_changed:
            query = urlencode(redacted_pairs, safe="*")
            changed = True

    if not changed:
        return value

    return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def print_banner():
    """
    Prints the Dagster AuthKit startup banner.
    """
    banner = r"""
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║        🔒  DAGSTER AUTHKIT  🔒                             ║
    ║                                                           ║
    ║        Secure Authentication Layer for Dagster OSS        ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_config_summary(config_dict, show_secrets: bool = False):
    """
    Prints a summary of the current security configuration.

    By default (``show_secrets=False``), keys matching sensitive names
    (``PASSWORD``, ``SECRET``, ``KEY``, ``TOKEN``) are masked and credentials
    embedded in URL/DSN values (such as ``DAGSTER_AUTH_DATABASE_URL`` and
    ``REDIS_URL``) are redacted. Pass ``show_secrets=True`` (or set
    ``DAGSTER_AUTH_SHOW_SECRETS=true``) to print raw values for debugging.
    """
    print("\n🔧 Current Configuration Summary:")
    print("─────────────────────────────────────────────")
    for key, value in config_dict.items():
        if show_secrets:
            display_value = value
        elif not isinstance(value, bool) and any(
            secret in key.upper() for secret in _SENSITIVE_KEY_PARTS
        ):
            display_value = "********"
        elif isinstance(value, str):
            display_value = redact_url_credentials(value)
        else:
            display_value = value
        print(f"• {key}: {display_value}")
    print("─────────────────────────────────────────────\n")


def show_security_banner(admin_pw: str):
    """
    Display first-run credentials with a high-visibility border.

    Args:
        admin_pw: Auto-generated admin password to display.
    """
    width = 60
    header = "🚀 FIRST RUN: ADMIN ACCOUNT CREATED"

    print("\n" + "╔" + "═" * (width - 2) + "╗")
    print(f"║ {header:^{width - 4}} ║")
    print("╠" + "═" * (width - 2) + "╣")
    print("║  Username: admin" + " " * (width - 20) + "║")
    print(f"║  Password: {admin_pw}" + " " * (width - 13 - len(admin_pw)) + "║")
    print("╠" + "═" * (width - 2) + "╣")
    print(f"║ {'⚠️  SAVE THIS PASSWORD! It will not be shown again.':^{width - 4}} ║")
    print("╚" + "═" * (width - 2) + "╝\n")
