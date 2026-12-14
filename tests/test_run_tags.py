"""
Unit tests for dagster_authkit/core/run_tags.py and its middleware integration.

Covers:
- Every run/backfill creating mutation, with arguments inline and via variables
- Mixed forms ({executionMetadata: $meta}), defaults, aliases, fragments, batches
- Existing tags are preserved; a client-supplied reserved tag is replaced (anti-spoofing)
- Idempotency, unsupported shapes (fail closed), mutations that must not be touched
- Middleware: body rewrite, content-length, disabled flag, fail-closed 400
"""

import copy
import json
from unittest.mock import patch

import pytest
from graphql import OperationDefinitionNode, parse, validate
from graphql.execution.values import get_variable_values

from dagster_authkit.auth.backends.base import AuthUser, Role
from dagster_authkit.core.middleware import DagsterAuthMiddleware
from dagster_authkit.core.run_tags import (
    RunTagInjectionError,
    inject_user_run_tag,
    needs_run_tags,
)
from dagster_authkit.utils.config import config

KEY = "dagster/user"


def run(query, variables=None, user="jdoe", **extra):
    item = {"query": query}
    if variables is not None:
        item["variables"] = variables
    item.update(extra)
    changed = inject_user_run_tag(item, user, KEY)
    return changed, item


def tags_of(item, *path):
    node = item["variables"]
    for step in path:
        node = node[step]
    return node


# ---------------------------------------------------------------------------
# The rewritten requests must still be valid against Dagster's real GraphQL schema
# ---------------------------------------------------------------------------

SELECTOR = '{jobName: "j", repositoryName: "r", repositoryLocationName: "l"}'
JOB_SELECTOR = {"jobName": "j", "repositoryName": "r", "repositoryLocationName": "l"}

SCHEMA_CASES = {
    "launchRun variables": (
        "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
        {"p": {"selector": JOB_SELECTOR}},
    ),
    "launchRun variables with existing tags": (
        "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
        {
            "p": {
                "selector": JOB_SELECTOR,
                "executionMetadata": {"tags": [{"key": "a", "value": "b"}], "rootRunId": "r1"},
            }
        },
    ),
    "launchRun inline": (
        f"mutation {{ launchRun(executionParams: {{selector: {SELECTOR}}}) {{ __typename }} }}",
        None,
    ),
    "launchRun inline with tags": (
        "mutation { launchRun(executionParams: {selector: " + SELECTOR + ", "
        'executionMetadata: {tags: [{key: "a", value: "b"}]}}) { __typename } }',
        None,
    ),
    "launchRun mixed inline and variable tags": (
        "mutation($t: [ExecutionTag!]) { launchRun(executionParams: {selector: "
        + SELECTOR
        + ", executionMetadata: {tags: $t}}) { __typename } }",
        {"t": [{"key": "a", "value": "b"}]},
    ),
    "launchRun metadata variable": (
        "mutation($m: ExecutionMetadata) { launchRun(executionParams: {selector: "
        + SELECTOR
        + ", executionMetadata: $m}) { __typename } }",
        {"m": {"rootRunId": "r1"}},
    ),
    "launchRun variable default": (
        "mutation($p: ExecutionParams! = {selector: " + SELECTOR + "}) "
        "{ launchRun(executionParams: $p) { __typename } }",
        None,
    ),
    "launchPipelineExecution": (
        "mutation($p: ExecutionParams!) { launchPipelineExecution(executionParams: $p) "
        "{ __typename } }",
        {"p": {"selector": JOB_SELECTOR}},
    ),
    "launchMultipleRuns": (
        "mutation($l: [ExecutionParams!]!) { launchMultipleRuns(executionParamsList: $l) "
        "{ __typename } }",
        {"l": [{"selector": JOB_SELECTOR}, {"selector": JOB_SELECTOR}]},
    ),
    "launchRunReexecution reexecutionParams": (
        "mutation($r: ReexecutionParams) { launchRunReexecution(reexecutionParams: $r) "
        "{ __typename } }",
        {"r": {"parentRunId": "p1", "strategy": "ALL_STEPS"}},
    ),
    "launchRunReexecution executionParams": (
        "mutation($p: ExecutionParams) { launchRunReexecution(executionParams: $p) "
        "{ __typename } }",
        {"p": {"selector": JOB_SELECTOR}},
    ),
    "launchPipelineReexecution": (
        "mutation($r: ReexecutionParams) { launchPipelineReexecution(reexecutionParams: $r) "
        "{ __typename } }",
        {"r": {"parentRunId": "p1", "strategy": "FROM_FAILURE", "extraTags": []}},
    ),
    "launchPartitionBackfill": (
        "mutation($b: LaunchBackfillParams!) { launchPartitionBackfill(backfillParams: $b) "
        "{ __typename } }",
        {"b": {"partitionNames": ["2024-01-01"]}},
    ),
    "launchPartitionBackfill existing tags": (
        "mutation($b: LaunchBackfillParams!) { launchPartitionBackfill(backfillParams: $b) "
        "{ __typename } }",
        {"b": {"allPartitions": True, "tags": [{"key": "a", "value": "b"}]}},
    ),
    "aliased and via fragment": (
        "mutation($p: ExecutionParams!) { ...M } "
        "fragment M on Mutation { go: launchRun(executionParams: $p) { __typename } }",
        {"p": {"selector": JOB_SELECTOR}},
    ),
    "launchMultipleRuns singleton inline": (
        "mutation { launchMultipleRuns(executionParamsList: {selector: " + SELECTOR + "}) "
        "{ __typename } }",
        None,
    ),
    "launchMultipleRuns singleton variable": (
        "mutation($l: [ExecutionParams!]!) { launchMultipleRuns(executionParamsList: $l) "
        "{ __typename } }",
        {"l": {"selector": JOB_SELECTOR}},
    ),
    "launchRun spoofed tag variable, sole use": (
        "mutation($spoof: ExecutionTag!) { launchRun(executionParams: {selector: "
        + SELECTOR
        + ", executionMetadata: {tags: [$spoof]}}) { __typename } }",
        {"spoof": {"key": KEY, "value": "ceo"}},
    ),
    "launchRun omitted metadata variable": (
        "mutation($m: ExecutionMetadata) { launchRun(executionParams: {selector: "
        + SELECTOR
        + ", executionMetadata: $m}) { __typename } }",
        None,
    ),
}


@pytest.fixture(scope="module")
def dagster_schema():
    schema_module = pytest.importorskip("dagster_graphql.schema")
    return schema_module.create_schema().graphql_schema


def schema_errors(schema, item):
    """Validation errors of the query plus variable-coercion errors, as strings."""
    errors = [str(e) for e in validate(schema, parse(item["query"]))]
    operation = next(
        d for d in parse(item["query"]).definitions if isinstance(d, OperationDefinitionNode)
    )
    coerced = get_variable_values(
        schema, list(operation.variable_definitions or ()), item.get("variables") or {}
    )
    if isinstance(coerced, list):
        errors.extend(str(e) for e in coerced)
    return errors


@pytest.mark.parametrize("name", list(SCHEMA_CASES))
def test_rewritten_request_is_valid_for_dagster_schema(dagster_schema, name):
    query, variables = SCHEMA_CASES[name]
    original = {"query": query}
    if variables is not None:
        original["variables"] = copy.deepcopy(variables)

    # Guard: the case itself is a valid Dagster request, so a failure below is ours.
    assert schema_errors(dagster_schema, original) == []

    item = copy.deepcopy(original)
    assert inject_user_run_tag(item, "jdoe", KEY)
    assert schema_errors(dagster_schema, item) == []
    assert KEY in json.dumps(item), "tag not present in the rewritten request"


def test_schema_has_the_mutations_and_arguments_we_rewrite(dagster_schema):
    """Fails when a Dagster upgrade renames a mutation or argument that RUN_TAG_TARGETS relies on."""
    from dagster_authkit.core.run_tags import RUN_TAG_TARGETS

    mutations = dagster_schema.mutation_type.fields
    for mutation, targets in RUN_TAG_TARGETS.items():
        assert mutation in mutations, f"Dagster no longer has mutation {mutation}"
        for arg_name, _, _ in targets:
            assert arg_name in mutations[mutation].args, f"{mutation} lost argument {arg_name}"


# ---------------------------------------------------------------------------
# launchRun / launchPipelineExecution
# ---------------------------------------------------------------------------


class TestLaunchRun:
    def test_variables_without_metadata(self):
        changed, item = run(
            "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
            {"p": {"selector": {"jobName": "j"}}},
        )
        assert changed
        assert tags_of(item, "p", "executionMetadata", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_variables_keep_existing_tags(self):
        _, item = run(
            "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
            {"p": {"executionMetadata": {"tags": [{"key": "team", "value": "bi"}]}}},
        )
        assert tags_of(item, "p", "executionMetadata", "tags") == [
            {"key": "team", "value": "bi"},
            {"key": KEY, "value": "jdoe"},
        ]

    def test_spoofed_tag_is_replaced(self):
        _, item = run(
            "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
            {"p": {"executionMetadata": {"tags": [{"key": KEY, "value": "ceo"}]}}},
        )
        assert tags_of(item, "p", "executionMetadata", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_launch_pipeline_execution(self):
        _, item = run(
            "mutation($p: ExecutionParams!) { launchPipelineExecution(executionParams: $p) { __typename } }",
            {"p": {}},
        )
        assert tags_of(item, "p", "executionMetadata", "tags")[-1]["value"] == "jdoe"

    def test_inline_arguments(self):
        changed, item = run(
            'mutation { launchRun(executionParams: {selector: {jobName: "j"}, '
            'executionMetadata: {tags: [{key: "a", value: "b"}]}}) { __typename } }'
        )
        assert changed
        assert '{key: "a", value: "b"}' in item["query"]
        assert f'{{key: "{KEY}", value: "jdoe"}}' in item["query"]

    def test_inline_without_metadata(self):
        _, item = run(
            'mutation { launchRun(executionParams: {selector: {jobName: "j"}}) { __typename } }'
        )
        assert "executionMetadata: {tags: [{key:" in item["query"]

    def test_inline_spoof_is_removed(self):
        _, item = run(
            "mutation { launchRun(executionParams: {executionMetadata: "
            f'{{tags: [{{key: "{KEY}", value: "ceo"}}]}}}}) {{ __typename }} }}'
        )
        assert '"ceo"' not in item["query"]
        assert '"jdoe"' in item["query"]

    def test_mixed_inline_params_with_tags_variable(self):
        _, item = run(
            "mutation($t: [ExecutionTag!]) { launchRun(executionParams: "
            '{selector: {jobName: "j"}, executionMetadata: {tags: $t}}) { __typename } }',
            {"t": [{"key": "a", "value": "b"}, {"key": KEY, "value": "ceo"}]},
        )
        assert item["variables"]["t"] == [{"key": "a", "value": "b"}, {"key": KEY, "value": "jdoe"}]

    def test_mixed_inline_params_with_metadata_variable(self):
        _, item = run(
            "mutation($m: ExecutionMetadata) { launchRun(executionParams: {executionMetadata: $m}) "
            "{ __typename } }",
            {"m": {"rootRunId": "r"}},
        )
        assert item["variables"]["m"] == {"rootRunId": "r", "tags": [{"key": KEY, "value": "jdoe"}]}

    def test_mixed_inline_params_with_omitted_metadata_variable(self):
        """executionMetadata: $m where $m is never supplied: must still be tagged by
        materializing an empty metadata object, not silently skipped."""
        changed, item = run(
            "mutation($m: ExecutionMetadata) { launchRun(executionParams: "
            '{selector: {jobName: "j"}, executionMetadata: $m}) { __typename } }',
            {},
        )
        assert changed
        assert '{tags: [{key: "' + KEY + '", value: "jdoe"}]}' in item["query"]
        # $m was never resolvable, so its reference is gone and the declaration is dropped.
        assert "$m" not in item["query"]

    def test_mixed_inline_params_with_null_metadata_variable(self):
        changed, item = run(
            "mutation($m: ExecutionMetadata) { launchRun(executionParams: "
            '{selector: {jobName: "j"}, executionMetadata: $m}) { __typename } }',
            {"m": None},
        )
        assert changed
        assert '{tags: [{key: "' + KEY + '", value: "jdoe"}]}' in item["query"]

    def test_spoofed_tag_variable_drops_orphaned_definition(self):
        """A tag supplied only via its own variable (e.g. tags: [$spoof]) is replaced
        entirely; $spoof's declaration must be dropped too, or the rewritten operation
        is rejected as having an unused variable."""
        changed, item = run(
            "mutation($spoof: ExecutionTag!) { launchRun(executionParams: "
            "{executionMetadata: {tags: [$spoof]}}) { __typename } }",
            {"spoof": {"key": KEY, "value": "ceo"}},
        )
        assert changed
        assert "$spoof" not in item["query"]
        assert f'{{key: "{KEY}", value: "jdoe"}}' in item["query"]

    def test_spoofed_tag_variable_keeps_definition_if_still_used_elsewhere(self):
        """If the same variable is also referenced somewhere else in the operation, its
        declaration must survive even though its use as a spoofed tag was removed."""
        changed, item = run(
            "mutation($spoof: ExecutionTag) { "
            "launchRun(executionParams: {executionMetadata: {tags: [$spoof]}}) { __typename } "
            "other(arg: $spoof) }",
            {"spoof": {"key": KEY, "value": "ceo"}},
        )
        assert changed
        # The spoofed use is gone from the tags list...
        assert "tags: [$spoof]" not in item["query"]
        # ...but the declaration remains because "other"'s argument still references it.
        assert "$spoof: ExecutionTag" in item["query"]
        assert "other(arg: $spoof)" in item["query"]

    def test_tag_key_from_variable_is_checked(self):
        _, item = run(
            "mutation($k: String!) { launchRun(executionParams: {executionMetadata: "
            '{tags: [{key: $k, value: "ceo"}]}}) { __typename } }',
            {"k": KEY},
        )
        assert '"ceo"' not in item["query"]

    def test_unresolvable_tag_key_fails_closed(self):
        with pytest.raises(RunTagInjectionError):
            run(
                "mutation($k: String!) { launchRun(executionParams: {executionMetadata: "
                '{tags: [{key: $k, value: "x"}]}}) { __typename } }',
                {},
            )

    def test_variable_default_is_preserved(self):
        _, item = run(
            'mutation($t: [ExecutionTag!] = [{key: "d", value: "1"}]) '
            "{ launchRun(executionParams: {executionMetadata: {tags: $t}}) { __typename } }"
        )
        assert item["variables"]["t"] == [
            {"key": "d", "value": "1"},
            {"key": KEY, "value": "jdoe"},
        ]

    def test_alias_is_still_detected(self):
        changed, item = run(
            "mutation($p: ExecutionParams!) { go: launchRun(executionParams: $p) { __typename } }",
            {"p": {}},
        )
        assert changed
        assert tags_of(item, "p", "executionMetadata", "tags")

    def test_fragment_is_followed(self):
        changed, item = run(
            "mutation($p: ExecutionParams!) { ...F } "
            "fragment F on Mutation { launchRun(executionParams: $p) { __typename } }",
            {"p": {}},
        )
        assert changed
        assert tags_of(item, "p", "executionMetadata", "tags")

    def test_idempotent(self):
        query = "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }"
        _, item = run(query, {"p": {}})
        inject_user_run_tag(item, "jdoe", KEY)
        assert tags_of(item, "p", "executionMetadata", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_same_variable_used_twice_is_tagged_once(self):
        _, item = run(
            "mutation($p: ExecutionParams!) { a: launchRun(executionParams: $p) { __typename } "
            "b: launchRun(executionParams: $p) { __typename } }",
            {"p": {}},
        )
        assert len(tags_of(item, "p", "executionMetadata", "tags")) == 1

    def test_operation_name_and_other_keys_preserved(self):
        _, item = run(
            "mutation Go($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
            {"p": {}},
            operationName="Go",
        )
        assert item["operationName"] == "Go"
        assert item["query"].startswith("mutation Go(")

    def test_null_execution_params_untouched(self):
        changed, _ = run(
            "mutation($p: ExecutionParams) { launchRun(executionParams: $p) { __typename } }",
            {"p": None},
        )
        assert not changed


# ---------------------------------------------------------------------------
# Re-execution, multiple runs, backfills
# ---------------------------------------------------------------------------


class TestOtherMutations:
    def test_reexecution_params_extra_tags(self):
        _, item = run(
            "mutation($r: ReexecutionParams) { launchRunReexecution(reexecutionParams: $r) { __typename } }",
            {"r": {"parentRunId": "x", "strategy": "ALL_STEPS"}},
        )
        assert tags_of(item, "r", "extraTags") == [{"key": KEY, "value": "jdoe"}]

    def test_reexecution_execution_params(self):
        _, item = run(
            "mutation($p: ExecutionParams) { launchPipelineReexecution(executionParams: $p) { __typename } }",
            {"p": {}},
        )
        assert tags_of(item, "p", "executionMetadata", "tags")[-1]["value"] == "jdoe"

    def test_reexecution_overrides_parent_user(self):
        _, item = run(
            "mutation($r: ReexecutionParams) { launchRunReexecution(reexecutionParams: $r) { __typename } }",
            {"r": {"extraTags": [{"key": KEY, "value": "someone-else"}]}},
        )
        assert tags_of(item, "r", "extraTags") == [{"key": KEY, "value": "jdoe"}]

    def test_launch_multiple_runs_variables(self):
        _, item = run(
            "mutation($l: [ExecutionParams!]!) { launchMultipleRuns(executionParamsList: $l) { __typename } }",
            {"l": [{}, {"executionMetadata": {"tags": [{"key": "a", "value": "b"}]}}]},
        )
        for entry in item["variables"]["l"]:
            assert entry["executionMetadata"]["tags"][-1] == {"key": KEY, "value": "jdoe"}
        assert item["variables"]["l"][1]["executionMetadata"]["tags"][0] == {
            "key": "a",
            "value": "b",
        }

    def test_launch_multiple_runs_inline(self):
        _, item = run(
            'mutation { launchMultipleRuns(executionParamsList: [{selector: {jobName: "a"}}, '
            '{selector: {jobName: "b"}}]) { __typename } }'
        )
        assert item["query"].count('value: "jdoe"') == 2

    def test_launch_multiple_runs_singleton_inline(self):
        """GraphQL coerces a lone object into a one-item list for a List-typed arg; a
        single inline ExecutionParams object (no brackets) must still be tagged."""
        changed, item = run(
            'mutation { launchMultipleRuns(executionParamsList: {selector: {jobName: "a"}}) '
            "{ __typename } }"
        )
        assert changed
        assert item["query"].count('value: "jdoe"') == 1
        assert "executionParamsList: [{" in item["query"]

    def test_launch_multiple_runs_singleton_variable(self):
        _, item = run(
            "mutation($l: [ExecutionParams!]) { launchMultipleRuns(executionParamsList: $l) "
            "{ __typename } }",
            {"l": {"selector": {"jobName": "a"}}},
        )
        assert item["variables"]["l"] == [
            {
                "selector": {"jobName": "a"},
                "executionMetadata": {"tags": [{"key": KEY, "value": "jdoe"}]},
            }
        ]

    def test_backfill_tags(self):
        _, item = run(
            "mutation($b: LaunchBackfillParams!) { launchPartitionBackfill(backfillParams: $b) { __typename } }",
            {"b": {"allPartitions": True, "tags": [{"key": KEY, "value": "ceo"}]}},
        )
        assert tags_of(item, "b", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_backfill_without_tags(self):
        _, item = run(
            "mutation($b: LaunchBackfillParams!) { launchPartitionBackfill(backfillParams: $b) { __typename } }",
            {"b": {"allPartitions": True}},
        )
        assert tags_of(item, "b", "tags") == [{"key": KEY, "value": "jdoe"}]

    @pytest.mark.parametrize(
        "query",
        [
            'mutation { terminateRun(runId: "x") { __typename } }',
            "mutation { startSchedule(scheduleSelector: {}) { __typename } }",
            "query { runsOrError { __typename } }",
        ],
    )
    def test_other_operations_untouched(self, query):
        changed, item = run(query)
        assert not changed
        assert item["query"] == query

    def test_custom_key(self):
        item = {
            "query": "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
            "variables": {"p": {}},
        }
        inject_user_run_tag(item, "jdoe", "my/user")
        assert item["variables"]["p"]["executionMetadata"]["tags"] == [
            {"key": "my/user", "value": "jdoe"}
        ]


# ---------------------------------------------------------------------------
# operationName-scoped rewriting: a request's variables are shared by every
# operation in the document, so only the operation that will actually execute
# may be rewritten.
# ---------------------------------------------------------------------------

MULTI_OP_QUERY = (
    "mutation A($p: ExecutionParams) { launchRun(executionParams: $p) { __typename } } "
    "mutation B($p: ExecutionParams) { launchRun(executionParams: $p) { __typename } }"
)


class TestOperationNameSelection:
    def test_named_operation_is_rewritten(self):
        item = {"query": MULTI_OP_QUERY, "variables": {"p": {}}, "operationName": "A"}
        changed = inject_user_run_tag(item, "jdoe", KEY, operation_name="A")
        assert changed
        assert tags_of(item, "p", "executionMetadata", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_other_operations_defaults_are_not_disturbed(self):
        """Operation B is never executed; its own default for $p must stay exactly as
        written, so it can't accidentally gain or lose a tag by being touched."""
        query = (
            'mutation A($p: ExecutionParams = {selector: {jobName: "a"}}) '
            "{ launchRun(executionParams: $p) { __typename } } "
            'mutation B($p: ExecutionParams = {selector: {jobName: "b"}}) '
            "{ launchRun(executionParams: $p) { __typename } }"
        )
        item = {"query": query, "operationName": "A"}
        changed = inject_user_run_tag(item, "jdoe", KEY, operation_name="A")
        assert changed
        assert 'jobName: "b"' in item["query"]  # B's own default, untouched
        assert "$p" in item["query"]  # arg stays a variable reference; A's AST is untouched
        # The tag was attributed through A's default (jobName "a"), not B's ("b").
        assert item["variables"]["p"] == {
            "selector": {"jobName": "a"},
            "executionMetadata": {"tags": [{"key": KEY, "value": "jdoe"}]},
        }

    def test_ambiguous_without_operation_name_is_left_untouched(self):
        item = {"query": MULTI_OP_QUERY, "variables": {"p": {}}}
        changed = inject_user_run_tag(item, "jdoe", KEY)
        assert not changed
        assert item["query"] == MULTI_OP_QUERY

    def test_sole_mutation_is_rewritten_without_operation_name(self):
        query = "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }"
        item = {"query": query, "variables": {"p": {}}}
        changed = inject_user_run_tag(item, "jdoe", KEY)
        assert changed
        assert tags_of(item, "p", "executionMetadata", "tags") == [{"key": KEY, "value": "jdoe"}]

    def test_unknown_operation_name_is_left_untouched(self):
        query = "mutation A($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }"
        item = {"query": query, "variables": {"p": {}}, "operationName": "DoesNotExist"}
        changed = inject_user_run_tag(item, "jdoe", KEY, operation_name="DoesNotExist")
        assert not changed
        assert item["query"] == query


# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------


class TestFailClosed:
    def test_non_object_variables(self):
        with pytest.raises(RunTagInjectionError):
            run("mutation { launchRun(executionParams: {}) { __typename } }", ["x"])

    def test_params_variable_not_an_object(self):
        with pytest.raises(RunTagInjectionError):
            run(
                "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
                {"p": "nope"},
            )

    def test_tags_not_a_list(self):
        with pytest.raises(RunTagInjectionError):
            run(
                "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }",
                {"p": {"executionMetadata": {"tags": "nope"}}},
            )

    def test_unknown_fragment(self):
        with pytest.raises(RunTagInjectionError):
            run("mutation { ...Missing }")

    def test_missing_query(self):
        with pytest.raises(RunTagInjectionError):
            inject_user_run_tag({"variables": {}}, "jdoe", KEY)


def test_needs_run_tags():
    assert needs_run_tags({"launchRun"})
    assert needs_run_tags({"terminateRun", "launchPartitionBackfill"})
    assert not needs_run_tags({"terminateRun"})
    assert not needs_run_tags(set())


# ---------------------------------------------------------------------------
# Middleware integration
# ---------------------------------------------------------------------------

LAUNCH = "mutation($p: ExecutionParams!) { launchRun(executionParams: $p) { __typename } }"


async def _post(body_obj, role=Role.LAUNCHER, **cfg):
    seen = {}

    async def app(scope, receive, send):
        message = await receive()
        seen["body"] = json.loads(message["body"])
        seen["headers"] = dict(scope["headers"])
        seen["user"] = scope["state"].user

    sent = []

    async def send(message):
        sent.append(message)

    raw = json.dumps(body_obj).encode()

    async def receive():
        return {"type": "http.request", "body": raw, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/graphql",
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(raw)).encode()),
        ],
        "query_string": b"",
        "server": ("localhost", 3000),
        "client": ("127.0.0.1", 1234),
    }
    user = AuthUser(username="jdoe", role=role, email="j@x.com")
    with patch.object(config, "AUTH_BACKEND", "dummy"):
        mw = DagsterAuthMiddleware(app)
    with patch.object(mw, "_get_authenticated_user", return_value=user):
        for key, value in cfg.items():
            setattr(config, key, value)
        await mw._handle_http(scope, receive, send)
    return seen, sent


@pytest.fixture(autouse=True)
def _restore_run_tag_config():
    """Run attribution is opt-in; tests that enable/reconfigure it via ``_post(**cfg)``
    must not leak that state into other tests."""
    original_enabled = config.RUN_TAGS_ENABLED
    original_key = config.RUN_TAG_USER_KEY
    yield
    config.RUN_TAGS_ENABLED = original_enabled
    config.RUN_TAG_USER_KEY = original_key


class TestMiddleware:
    @pytest.mark.asyncio
    async def test_disabled_by_default(self):
        """Run attribution must be off unless explicitly enabled."""
        original = {"query": LAUNCH, "variables": {"p": {}}}
        seen, _ = await _post(original)
        assert seen["body"] == original

    @pytest.mark.asyncio
    async def test_launch_is_tagged_when_enabled(self):
        seen, _ = await _post({"query": LAUNCH, "variables": {"p": {}}}, RUN_TAGS_ENABLED=True)
        assert seen["body"]["variables"]["p"]["executionMetadata"]["tags"] == [
            {"key": "authkit/user", "value": "jdoe"}
        ]

    @pytest.mark.asyncio
    async def test_content_length_matches_rewritten_body(self):
        seen, _ = await _post({"query": LAUNCH, "variables": {"p": {}}}, RUN_TAGS_ENABLED=True)
        assert int(seen["headers"][b"content-length"]) == len(json.dumps(seen["body"]).encode())

    @pytest.mark.asyncio
    async def test_batch_each_item_tagged(self):
        seen, _ = await _post(
            [
                {"query": LAUNCH, "variables": {"p": {}}},
                {"query": "query { runsOrError { __typename } }"},
            ],
            RUN_TAGS_ENABLED=True,
        )
        assert seen["body"][0]["variables"]["p"]["executionMetadata"]["tags"][0]["value"] == "jdoe"
        assert "variables" not in seen["body"][1]

    @pytest.mark.asyncio
    async def test_queries_pass_through_unchanged(self):
        original = {"query": "query { runsOrError { __typename } }"}
        seen, _ = await _post(original, RUN_TAGS_ENABLED=True)
        assert seen["body"] == original

    @pytest.mark.asyncio
    async def test_disabled_flag_explicit(self):
        original = {"query": LAUNCH, "variables": {"p": {}}}
        seen, _ = await _post(original, RUN_TAGS_ENABLED=False)
        assert seen["body"] == original

    @pytest.mark.asyncio
    async def test_custom_key(self):
        seen, _ = await _post(
            {"query": LAUNCH, "variables": {"p": {}}},
            RUN_TAGS_ENABLED=True,
            RUN_TAG_USER_KEY="x/launched_by",
        )
        assert seen["body"]["variables"]["p"]["executionMetadata"]["tags"] == [
            {"key": "x/launched_by", "value": "jdoe"}
        ]

    @pytest.mark.asyncio
    async def test_unsafe_shape_is_rejected_not_forwarded(self):
        seen, sent = await _post(
            {"query": LAUNCH, "variables": {"p": "bad"}}, RUN_TAGS_ENABLED=True
        )
        assert "body" not in seen
        assert sent[0]["status"] == 400

    @pytest.mark.asyncio
    async def test_viewer_is_still_denied_before_tagging(self):
        seen, sent = await _post({"query": LAUNCH, "variables": {"p": {}}}, role=Role.VIEWER)
        assert "body" not in seen
        assert any(b"Access Denied" in m.get("body", b"") for m in sent)
