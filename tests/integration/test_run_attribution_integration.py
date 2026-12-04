"""
End-to-end integration coverage for run attribution (``dagster_authkit/core/run_tags.py``).

Unlike ``tests/test_run_tags.py`` (which unit-tests the request-rewriting logic and
validates the rewritten *shape* against Dagster's real GraphQL schema), these tests
exercise the real, unmodified ``DagsterAuthMiddleware`` wired into a real
``dagster-webserver`` ASGI app -- via ``apply_patches()``, exactly as
``dagster_authkit.cli.main`` does at startup -- backed by a real ``DagsterInstance``
and an out-of-process repository location (a real Dagster gRPC code server
subprocess). Requests are sent over real HTTP (``starlette.testclient``), authenticated
by the real middleware, executed against Dagster's real GraphQL schema, and the
resulting runs are actually launched and inspected afterward.

Covers, per the reviewer's request on PR #38:

* a normal launch, and both ``launchRunReexecution`` forms (``reexecutionParams`` and
  the legacy ``executionParams``), including overriding a client-supplied tag;
* backfill creation and the tags on its child runs, with the backfill *daemon* actually
  running (``execute_backfill_iteration``, not just the GraphQL mutation that creates
  the ``PartitionBackfill`` record);
* attribution when authenticating via the configured service token instead of a session;
* a nullable/omitted nested variable (``executionMetadata: $m``) and a multi-operation
  document selected via ``operationName``;
* runs automatically across the Dagster version matrix in CI (``.github/workflows/ci.yml``
  pins both the minimum supported version and a recent one), so both ends are covered
  without anything extra here.

Scope: this is attribution for launches that go *through* AuthKit's middleware. It does
not and cannot cover runs created directly via the Python API, dagster-daemon schedules
and sensors, or any other path that reaches Dagster without going through the GraphQL
endpoint AuthKit patches -- those have no AuthKit session to attribute. See the
"Limitations" section of the README.
"""

import json
import logging
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

httpx = pytest.importorskip("httpx")  # required by starlette.testclient
pytest.importorskip("dagster_webserver")

from dagster import DagsterRunStatus, RunsFilter  # noqa: E402
from dagster._core.execution.backfill import BulkActionStatus  # noqa: E402
from dagster._core.test_utils import instance_for_test  # noqa: E402
from dagster._daemon.backfill import execute_backfill_iteration  # noqa: E402
from dagster_graphql.test.utils import (  # noqa: E402
    define_out_of_process_workspace,
    main_repo_location_name,
)
from dagster_webserver.webserver import DagsterWebserver  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from dagster_authkit.auth.backends.base import AuthUser, Role  # noqa: E402
from dagster_authkit.auth.session import sessions  # noqa: E402
from dagster_authkit.core.patch import apply_patches  # noqa: E402
from dagster_authkit.utils.config import config  # noqa: E402

# ---------------------------------------------------------------------------
# Fixtures: a real webserver app, backed by a real instance and repository
# ---------------------------------------------------------------------------

REPO_FILE = str(Path(__file__).parent / "repos" / "run_attribution_repo.py")
REPO_FN_NAME = "run_attribution_test_repo"
REPO_NAME = "run_attribution_test_repo"
LOCATION_NAME = main_repo_location_name()
PARTITION_SET_NAME = "backfill_job_partition_set"
TAG_KEY = "authkit/user"

REPOSITORY_SELECTOR = {"repositoryName": REPO_NAME, "repositoryLocationName": LOCATION_NAME}
JOB_SELECTOR = {"jobName": "attribution_job", **REPOSITORY_SELECTOR}

_FINISHED_BACKFILL_STATUSES = frozenset(
    {
        BulkActionStatus.COMPLETED,
        BulkActionStatus.COMPLETED_SUCCESS,
        BulkActionStatus.COMPLETED_FAILED,
        BulkActionStatus.FAILED,
        BulkActionStatus.CANCELED,
    }
)

_RESTORED_CONFIG_ATTRS = (
    "RUN_TAGS_ENABLED",
    "RUN_TAG_USER_KEY",
    "AUTH_BACKEND",
    "DAGSTER_AUTH_SERVICE_TOKEN",
    "DAGSTER_AUTH_SERVICE_TOKEN_HEADER",
    "DAGSTER_AUTH_SERVICE_TOKEN_USER",
    "DAGSTER_AUTH_SERVICE_TOKEN_ROLE",
)


@pytest.fixture(scope="module")
def dagster_app():
    """A real webserver ASGI app (middleware + routes patched in, like production),
    backed by a real instance and a real out-of-process repository location.

    Module-scoped: the gRPC code server subprocess and sqlite-backed instance are
    expensive to start, so one is shared across every test below. Auth/config state
    is reset per-test by ``_reset_auth_state`` instead.
    """
    apply_patches()  # idempotent; same patch dagster_authkit.cli.main applies at startup

    with instance_for_test(
        synchronous_run_launcher=True,
        synchronous_run_coordinator=True,
    ) as instance:
        with define_out_of_process_workspace(REPO_FILE, REPO_FN_NAME, instance) as process_context:
            app = DagsterWebserver(process_context).create_asgi_app()
            with TestClient(app) as client:
                yield SimpleNamespace(
                    client=client, instance=instance, process_context=process_context
                )


@pytest.fixture(autouse=True)
def _reset_auth_state(dagster_app):
    """Each test gets run attribution enabled, a clean cookie jar, and no stray
    service-token header; config attributes mutated by a test are restored after."""
    original = {attr: getattr(config, attr) for attr in _RESTORED_CONFIG_ATTRS}
    config.RUN_TAGS_ENABLED = True
    config.AUTH_BACKEND = "dummy"

    dagster_app.client.cookies.clear()
    dagster_app.client.headers.pop(config.DAGSTER_AUTH_SERVICE_TOKEN_HEADER, None)

    yield

    for attr, value in original.items():
        setattr(config, attr, value)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _login(client, username: str, role: Role) -> None:
    user = AuthUser(username=username, role=role, email=f"{username}@example.com")
    client.cookies.set(config.SESSION_COOKIE_NAME, sessions.create(user.to_dict()))


def _use_service_token(client, token: str) -> None:
    client.cookies.clear()
    client.headers[config.DAGSTER_AUTH_SERVICE_TOKEN_HEADER] = token


def _graphql(client, query: str, variables=None, operation_name=None) -> dict:
    payload = {"query": query}
    if variables is not None:
        payload["variables"] = variables
    if operation_name is not None:
        payload["operationName"] = operation_name
    resp = client.post("/graphql", json=payload)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _launched_run(result: dict, mutation_field: str) -> dict:
    """Unwrap a ``LaunchRunSuccess``/``LaunchRunReexecutionSuccess`` payload, failing
    with the Dagster-side error message (not just a KeyError) if it wasn't one."""
    assert "errors" not in result, result
    payload = result["data"][mutation_field]
    assert payload["__typename"] == "LaunchRunSuccess", payload
    return payload["run"]


def _gql_literal(value) -> str:
    """Render a Python value as a GraphQL input-object literal (unquoted field names),
    for building inline query text -- not a JSON ``variables`` payload."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {_gql_literal(v)}" for k, v in value.items()) + "}"
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_gql_literal(v) for v in value) + "]"
    if isinstance(value, str):
        return json.dumps(value)
    return str(value)


def _run_backfill_daemon_to_completion(process_context, instance, backfill_id: str, timeout=30.0):
    """Actually run the backfill daemon's iteration body (not just the GraphQL mutation
    that records the backfill request) until it finishes, the way ``dagster-daemon``
    would -- just without the long-lived process and its polling sleep."""
    logger = logging.getLogger("test-backfill-daemon")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        list(execute_backfill_iteration(process_context, logger))
        backfill = instance.get_backfill(backfill_id)
        if backfill.status in _FINISHED_BACKFILL_STATUSES:
            return backfill
        time.sleep(0.05)
    raise TimeoutError(f"Backfill {backfill_id} did not finish within {timeout}s")


LAUNCH_RUN = """
mutation($p: ExecutionParams!) {
  launchRun(executionParams: $p) {
    __typename
    ... on LaunchRunSuccess { run { runId status tags { key value } } }
    ... on PythonError { message }
  }
}
"""

REEXECUTE_VIA_REEXECUTION_PARAMS = """
mutation($r: ReexecutionParams!) {
  launchRunReexecution(reexecutionParams: $r) {
    __typename
    ... on LaunchRunSuccess { run { runId status tags { key value } } }
    ... on PythonError { message }
  }
}
"""

REEXECUTE_VIA_EXECUTION_PARAMS = """
mutation($p: ExecutionParams!) {
  launchRunReexecution(executionParams: $p) {
    __typename
    ... on LaunchRunSuccess { run { runId status tags { key value } } }
    ... on PythonError { message }
  }
}
"""

LAUNCH_BACKFILL = """
mutation($b: LaunchBackfillParams!) {
  launchPartitionBackfill(backfillParams: $b) {
    __typename
    ... on LaunchBackfillSuccess { backfillId }
    ... on PythonError { message }
  }
}
"""

# executionMetadata is passed via its own variable, nested inside an inline
# executionParams literal -- the shape the reviewer specifically called out:
# "a valid launchRun can use executionMetadata: $metadata with $metadata set to
# null or omitted". $m is deliberately *not* supplied by variables in the omitted case.
LAUNCH_WITH_NESTED_METADATA_VARIABLE = f"""
mutation($m: ExecutionMetadata) {{
  launchRun(executionParams: {{selector: {_gql_literal(JOB_SELECTOR)}, executionMetadata: $m}}) {{
    __typename
    ... on LaunchRunSuccess {{ run {{ runId status tags {{ key value }} }} }}
    ... on PythonError {{ message }}
  }}
}}
"""

_INVALID_SELECTOR = _gql_literal({"jobName": "does_not_exist", **REPOSITORY_SELECTOR})
_VALID_SELECTOR = _gql_literal(JOB_SELECTOR)

# Two mutations in one document, both declaring a same-named variable ($p) with their
# *own*, different default (one pointing at a job that doesn't exist). Only the
# operation picked by operationName may be touched or executed.
MULTI_OPERATION_DOCUMENT = f"""
mutation LaunchA($p: ExecutionParams! = {{selector: {_INVALID_SELECTOR}}}) {{
  launchRun(executionParams: $p) {{
    __typename
    ... on LaunchRunSuccess {{ run {{ runId status tags {{ key value }} }} }}
    ... on PythonError {{ message }}
  }}
}}
mutation LaunchB($p: ExecutionParams! = {{selector: {_VALID_SELECTOR}}}) {{
  launchRun(executionParams: $p) {{
    __typename
    ... on LaunchRunSuccess {{ run {{ runId status tags {{ key value }} }} }}
    ... on PythonError {{ message }}
  }}
}}
"""


# ---------------------------------------------------------------------------
# Normal launch
# ---------------------------------------------------------------------------


class TestNormalLaunch:
    def test_launch_is_tagged_with_the_logged_in_user(self, dagster_app):
        _login(dagster_app.client, "jdoe", Role.LAUNCHER)

        result = _graphql(dagster_app.client, LAUNCH_RUN, {"p": {"selector": JOB_SELECTOR}})
        run = _launched_run(result, "launchRun")

        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "jdoe"} in run["tags"]

        # Also true in the instance itself, not just the GraphQL response.
        stored = dagster_app.instance.get_run_by_id(run["runId"])
        assert stored.tags[TAG_KEY] == "jdoe"

    def test_client_supplied_tag_is_overridden(self, dagster_app):
        """A client can't impersonate another user by sending its own authkit/user tag."""
        _login(dagster_app.client, "jdoe", Role.LAUNCHER)

        result = _graphql(
            dagster_app.client,
            LAUNCH_RUN,
            {
                "p": {
                    "selector": JOB_SELECTOR,
                    "executionMetadata": {"tags": [{"key": TAG_KEY, "value": "ceo"}]},
                }
            },
        )
        run = _launched_run(result, "launchRun")
        assert run["tags"].count({"key": TAG_KEY, "value": "jdoe"}) == 1
        assert {"key": TAG_KEY, "value": "ceo"} not in run["tags"]


# ---------------------------------------------------------------------------
# Reexecution -- both forms
# ---------------------------------------------------------------------------


class TestReexecution:
    def _launch_parent(self, dagster_app, username="alice"):
        _login(dagster_app.client, username, Role.LAUNCHER)
        result = _graphql(dagster_app.client, LAUNCH_RUN, {"p": {"selector": JOB_SELECTOR}})
        return _launched_run(result, "launchRun")["runId"]

    def test_reexecution_params_form_overrides_tag(self, dagster_app):
        parent_run_id = self._launch_parent(dagster_app, "alice")

        # bob reexecutes alice's run; the tag must flip to bob, not stay "alice", and a
        # client-supplied spoof in extraTags must still be dropped.
        _login(dagster_app.client, "bob", Role.LAUNCHER)
        result = _graphql(
            dagster_app.client,
            REEXECUTE_VIA_REEXECUTION_PARAMS,
            {
                "r": {
                    "parentRunId": parent_run_id,
                    "strategy": "ALL_STEPS",
                    "extraTags": [{"key": TAG_KEY, "value": "ceo"}],
                }
            },
        )
        run = _launched_run(result, "launchRunReexecution")
        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "bob"} in run["tags"]

        stored = dagster_app.instance.get_run_by_id(run["runId"])
        assert stored.tags[TAG_KEY] == "bob"
        assert stored.tags.get("dagster/parent_run_id") == parent_run_id

    def test_execution_params_form_overrides_tag(self, dagster_app):
        """The legacy ``launchRunReexecution(executionParams: ...)`` form must be
        attributed to the reexecuting user too, not whoever launched the parent."""
        parent_run_id = self._launch_parent(dagster_app, "alice")

        _login(dagster_app.client, "bob", Role.LAUNCHER)
        result = _graphql(
            dagster_app.client,
            REEXECUTE_VIA_EXECUTION_PARAMS,
            {
                "p": {
                    "selector": JOB_SELECTOR,
                    "executionMetadata": {
                        "rootRunId": parent_run_id,
                        "parentRunId": parent_run_id,
                        "tags": [{"key": TAG_KEY, "value": "ceo"}],
                    },
                }
            },
        )
        run = _launched_run(result, "launchRunReexecution")
        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "bob"} in run["tags"]

        stored = dagster_app.instance.get_run_by_id(run["runId"])
        assert stored.tags[TAG_KEY] == "bob"


# ---------------------------------------------------------------------------
# Backfill creation + child-run tags, with the backfill daemon actually running
# ---------------------------------------------------------------------------


class TestBackfill:
    def test_child_runs_are_tagged_with_the_launching_user(self, dagster_app):
        # launchPartitionBackfill requires EDITOR, unlike launchRun (LAUNCHER).
        _login(dagster_app.client, "jdoe", Role.EDITOR)

        variables = {
            "b": {
                "partitionNames": ["2024-01-01", "2024-01-02"],
                "selector": {
                    "partitionSetName": PARTITION_SET_NAME,
                    "repositorySelector": REPOSITORY_SELECTOR,
                },
            }
        }
        result = _graphql(dagster_app.client, LAUNCH_BACKFILL, variables)
        assert "errors" not in result, result
        payload = result["data"]["launchPartitionBackfill"]
        assert payload["__typename"] == "LaunchBackfillSuccess", payload
        backfill_id = payload["backfillId"]

        # Creating the backfill only records the request; actually run the daemon
        # logic that turns it into child runs, the way `dagster-daemon run` would.
        backfill = _run_backfill_daemon_to_completion(
            dagster_app.process_context, dagster_app.instance, backfill_id
        )
        assert backfill.status == BulkActionStatus.COMPLETED_SUCCESS, backfill

        child_runs = dagster_app.instance.get_runs(
            filters=RunsFilter(tags={"dagster/backfill": backfill_id})
        )
        assert len(child_runs) == 2
        for run in child_runs:
            assert run.status == DagsterRunStatus.SUCCESS
            assert run.tags[TAG_KEY] == "jdoe"
            assert run.tags["dagster/partition"] in ("2024-01-01", "2024-01-02")


# ---------------------------------------------------------------------------
# Service token attribution
# ---------------------------------------------------------------------------


class TestServiceToken:
    def test_launch_via_service_token_is_tagged_with_the_token_user(self, dagster_app):
        config.DAGSTER_AUTH_SERVICE_TOKEN = "a" * 40
        config.DAGSTER_AUTH_SERVICE_TOKEN_ROLE = "LAUNCHER"
        config.DAGSTER_AUTH_SERVICE_TOKEN_USER = "ci-exporter"

        _use_service_token(dagster_app.client, config.DAGSTER_AUTH_SERVICE_TOKEN)

        result = _graphql(dagster_app.client, LAUNCH_RUN, {"p": {"selector": JOB_SELECTOR}})
        run = _launched_run(result, "launchRun")

        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "ci-exporter"} in run["tags"]

    def test_wrong_service_token_is_rejected_not_attributed(self, dagster_app):
        config.DAGSTER_AUTH_SERVICE_TOKEN = "a" * 40
        config.DAGSTER_AUTH_SERVICE_TOKEN_ROLE = "LAUNCHER"

        _use_service_token(dagster_app.client, "b" * 40)  # wrong token

        resp = dagster_app.client.post(
            "/graphql", json={"query": LAUNCH_RUN, "variables": {"p": {"selector": JOB_SELECTOR}}}
        )
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Nullable / omitted nested variable (executionMetadata: $m)
# ---------------------------------------------------------------------------


class TestNullableOmittedVariable:
    """A valid launchRun can use `executionMetadata: $metadata` with $metadata set to
    null or omitted; either the tag must still land, or the request must be rejected --
    it must never silently reach Dagster untagged."""

    def test_omitted_metadata_variable_is_still_tagged(self, dagster_app):
        _login(dagster_app.client, "jdoe", Role.LAUNCHER)

        # $m is declared but never supplied.
        result = _graphql(dagster_app.client, LAUNCH_WITH_NESTED_METADATA_VARIABLE, {})
        run = _launched_run(result, "launchRun")

        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "jdoe"} in run["tags"]

    def test_null_metadata_variable_is_still_tagged(self, dagster_app):
        _login(dagster_app.client, "jdoe", Role.LAUNCHER)

        result = _graphql(dagster_app.client, LAUNCH_WITH_NESTED_METADATA_VARIABLE, {"m": None})
        run = _launched_run(result, "launchRun")

        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "jdoe"} in run["tags"]


# ---------------------------------------------------------------------------
# Multi-operation documents
# ---------------------------------------------------------------------------


class TestMultiOperationDocument:
    def test_only_the_named_operation_is_tagged_and_executed(self, dagster_app):
        """Two mutations share a variable name ($p) with different defaults -- one of
        them defaulting to a job that doesn't exist. Only the operation selected by
        operationName may be touched or run; the other must never be resolved."""
        _login(dagster_app.client, "jdoe", Role.LAUNCHER)

        result = _graphql(
            dagster_app.client,
            MULTI_OPERATION_DOCUMENT,
            variables={},
            operation_name="LaunchB",
        )
        run = _launched_run(result, "launchRun")

        assert run["status"] == "SUCCESS"
        assert {"key": TAG_KEY, "value": "jdoe"} in run["tags"]

        # Exactly one run exists for the real job; LaunchA's nonexistent-job default
        # was never touched, let alone executed.
        stored = dagster_app.instance.get_run_by_id(run["runId"])
        assert stored.job_name == "attribution_job"
