"""
Unified SQL Backend via Peewee - v1.0 Production-Ready
Implements identity management with support for SQLite, PostgreSQL, and MySQL.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from peewee import BooleanField, CharField, DateTimeField, DoesNotExist, IntegerField, Model
from playhouse.db_url import connect

from dagster_authkit.auth.backends.base import AuthBackend, AuthUser, Role
from dagster_authkit.auth.security import SecurityHardening
from dagster_authkit.utils.audit import log_audit_event

logger = logging.getLogger(__name__)


class UserTable(Model):
    """
    Internal Peewee model for user persistence.
    Mapped to 'users' table.
    """

    username = CharField(primary_key=True, max_length=255)
    password_hash = CharField(max_length=255)
    role_value = IntegerField(column_name="role")  # Stored as INT (e.g., 40)
    email = CharField(max_length=255, null=True)
    full_name = CharField(max_length=255, null=True)
    is_active = BooleanField(default=True)
    created_at = DateTimeField(default=lambda: datetime.now(timezone.utc))
    last_login = DateTimeField(null=True)
    session_version = IntegerField(
        default=1
    )  # Bumped on revoke_all, change_password, change_role, delete_user

    class Meta:
        table_name = "users"


# --- Backend Implementation ---


# Dummy bcrypt hash (cost 12) used to equalize authentication timing
# when the user does not exist, preventing username enumeration via
# timing side-channel.
_DUMMY_BCRYPT_HASH = "$2b$12$CvDWkgholgbRFh0fo3UTVe0lNcgnh.ZRdzvRMsWAD0mGFrSjDOdw2"


class PeeweeAuthBackend(AuthBackend):
    """
    Peewee-based auth backend supporting SQLite, PostgreSQL, and MySQL.
    Automatically detects and handles legacy _meta.database for backward compat.
    """

    # Outcome of the session revocation done by the last account change
    # (password, role, deactivation). False means the user's stored sessions
    # (Redis) could not be revoked and stay valid until they expire; the CLI
    # reports it instead of claiming the sessions were revoked.
    sessions_revoked: bool = True

    def __init__(self, config: Dict[str, Any]):
        """
        Initialise database connection, create tables, run migrations, bootstrap admin.

        Args:
            config: Dict with keys ``DAGSTER_AUTH_DATABASE_URL`` (or
                    ``DAGSTER_AUTH_DB`` for SQLite path) and optional
                    ``ADMIN_PASSWORD`` for first-run admin creation.

        Raises:
            peewee.DatabaseError: If the database connection fails.
            RuntimeError: If the ``session_version`` migration fails.
        """
        super().__init__(config)

        # Connection string from ENV (e.g., postgresql://user:pass@localhost:5432/db)
        # Defaults to local SQLite for development
        db_url = config.get("DAGSTER_AUTH_DATABASE_URL") or "sqlite:///dagster_auth.db"

        try:
            self.db = connect(db_url)
            self.db.bind([UserTable], bind_refs=False, bind_backrefs=False)

            # Idempotent table creation
            self.db.create_tables([UserTable])

            # Migration: add session_version column if upgrading from pre-v0.4
            self._migrate_session_version()

            self._bootstrap_admin()

            logger.info(f"PeeweeAuthBackend: Initialized using {type(self.db).__name__}")
        except Exception as e:
            logger.error(f"Failed to initialize SQL database: {e}", exc_info=True)
            raise

    def get_name(self) -> str:
        return "sql"

    # ========================================
    # Core Authentication Methods
    # ========================================

    def authenticate(self, username: str, password: str) -> Optional[AuthUser]:
        """Validates credentials and returns a universal AuthUser."""
        if not password:
            return None

        try:
            user_obj = UserTable.get(
                (UserTable.username == username) & (UserTable.is_active)
            )

            if SecurityHardening.verify_password(password, user_obj.password_hash):
                # Write only last_login. user_obj.save() would write back the
                # whole row as read above, undoing a password, role or
                # deactivation change (and its session_version bump) made
                # while the password was being verified.
                UserTable.update(last_login=datetime.now(timezone.utc)).where(
                    UserTable.username == user_obj.username
                ).execute()

                return AuthUser.from_dict(
                    {
                        "username": user_obj.username,
                        "role": user_obj.role_value,  # Int handled by AuthUser logic
                        "email": user_obj.email or "",
                        "full_name": user_obj.full_name or "",
                        # Read in the same SELECT as the password hash: a
                        # change committed after it bumps the version past
                        # this value, so the new session is rejected.
                        "session_version": user_obj.session_version,
                    }
                )
        except DoesNotExist:
            # Constant-time bcrypt verify against a dummy hash to prevent
            # username enumeration via timing side-channel.
            SecurityHardening.verify_password(password, _DUMMY_BCRYPT_HASH)

        return None

    def get_user(self, username: str) -> Optional[AuthUser]:
        """Fetches user metadata without password verification."""
        try:
            user_obj = UserTable.get(UserTable.username == username)
            return AuthUser.from_dict(
                {
                    "username": user_obj.username,
                    "role": user_obj.role_value,
                    "email": user_obj.email or "",
                    "full_name": user_obj.full_name or "",
                }
            )
        except DoesNotExist:
            return None

    # ========================================
    # Management Methods (Optional Implementation)
    # ========================================

    def add_user(
        self,
        username: str,
        password: str,
        role: Role,
        email: str = "",
        full_name: str = "",
        performed_by: str = "system",
        **kwargs,
    ) -> bool:
        """Creates a new user and logs the event to stdout."""
        username = SecurityHardening.sanitize_username(username)
        try:
            UserTable.create(
                username=username,
                password_hash=SecurityHardening.hash_password(password),
                role_value=role.value,
                email=email,
                full_name=full_name,
            )
            log_audit_event("USER_CREATED", performed_by, target=username, role=role.name)
            return True
        except Exception as e:
            logger.error(f"SQL Error adding user {username}: {e}", exc_info=True)
            return False

    def delete_user(self, username: str, performed_by: str = "system") -> bool:
        """Deactivates user (soft delete) and bumps session version to revoke all sessions."""
        if self._bump_session_version(username, is_active=False):
            log_audit_event("USER_DELETED", performed_by, target=username)
            return True
        return False

    def change_password(
        self, username: str, new_password: str, performed_by: str = "system"
    ) -> bool:
        """Updates password hash and bumps session version to revoke all sessions."""
        if self._bump_session_version(
            username, password_hash=SecurityHardening.hash_password(new_password)
        ):
            log_audit_event("PASSWORD_CHANGED", performed_by, target=username)
            return True
        return False

    def list_users(self) -> List[AuthUser]:
        """Lists all active users in the system."""
        users = UserTable.select().where(UserTable.is_active)
        return [
            AuthUser.from_dict(
                {
                    "username": u.username,
                    "role": u.role_value,
                    "email": u.email or "",
                    "full_name": u.full_name or "",
                }
            )
            for u in users
        ]

    def change_role(self, username: str, new_role: Role, performed_by: str = "system") -> bool:
        """Updates user role and bumps session version to propagate the change."""
        if self._bump_session_version(username, role_value=new_role.value):
            log_audit_event("ROLE_CHANGED", performed_by, target=username, new_role=new_role.name)
            return True
        return False

    def _bump_session_version(self, username: str, **changes: Any) -> bool:
        """Increment session_version to invalidate all existing sessions for a user.
        This is the DB-backed source of truth for cross-pod session revocation.

        ``changes`` (column values such as ``password_hash``) are written in
        the same UPDATE as the bump. With separate statements, a login landing
        between them would see the new credentials or role with the old
        version, and its session would be rejected right after it was issued.

        Returns:
            ``True`` if the user exists and was updated, ``False`` otherwise
            (stored sessions are then left alone).
        """
        updated = (
            UserTable.update(session_version=UserTable.session_version + 1, **changes)
            .where(UserTable.username == username)
            .execute()
        )
        if not updated:
            return False
        self.sessions_revoked = self._revoke_stored_sessions(username)
        return True

    @staticmethod
    def _revoke_stored_sessions(username: str) -> bool:
        """Drop the user's sessions from a stateful session store (Redis).

        Redis sessions carrying a session_version are also rejected by the
        bump, but only after the version cache expires, and sessions created
        before versions were stored are not checked at all; deleting them
        here ends them right away. Cookie sessions in DB-backed mode need
        nothing here: they are invalidated by the bump itself.

        Best-effort: the credential/role change is already committed, so a
        session store failure is logged instead of raised.

        Returns:
            ``False`` if the session store failed, ``True`` otherwise.
        """
        try:
            # Imported here to avoid a circular import; inside the try because
            # the first import builds the session manager (and may fail too).
            from dagster_authkit.auth.session import sessions

            sessions.revoke_all(username)
        except NotImplementedError:
            pass
        except Exception as e:
            logger.error(
                f"Failed to revoke stored sessions for '{username}': {e}. "
                "Existing sessions stay valid until they expire.",
                exc_info=True,
            )
            return False
        return True

    @staticmethod
    def get_session_version(username: str) -> int:
        """Get the current session_version for a user. Returns 1 if user not found."""
        if UserTable._meta.database is None:
            raise RuntimeError("UserTable has no database bound; PeeweeAuthBackend not initialized")
        try:
            user = UserTable.get(UserTable.username == username)
            return user.session_version
        except DoesNotExist:
            return 1

    # ========================================
    # Private Helpers
    # ========================================

    def _migrate_session_version(self):
        """Add session_version column to existing databases (pre-v0.4 upgrade).

        Peewee's create_tables() does not alter existing tables, so users
        upgrading from v0.3.x need the column added. Fails the boot because
        the column is required for cross-pod session revocation.
        """
        try:
            columns = [col.name for col in self.db.get_columns("users")]
            if "session_version" in columns:
                return
            self.db.execute_sql("ALTER TABLE users ADD COLUMN session_version INTEGER DEFAULT 1")
            logger.info("Migration: added session_version column to users table")
        except Exception as e:
            raise RuntimeError(
                f"Failed to add session_version column to users table: {e}\n"
                "This column is required for session revocation.\n"
                "Run manually: ALTER TABLE users ADD COLUMN session_version INTEGER DEFAULT 1"
            ) from e

    def _bootstrap_admin(self):
        """Auto-creates admin user if specified in configuration."""
        admin_pass = self.config.get("ADMIN_PASSWORD")
        admin_user = self.config.get("ADMIN_USER", "admin")
        if admin_pass and not self.get_user(admin_user):
            self.add_user(
                username=admin_user,
                password=admin_pass,
                role=Role.ADMIN,
                full_name="System Administrator",
                performed_by="bootstrap",
            )
            logger.info("Bootstrap: Admin user '%s' created via environment variable.", admin_user)
