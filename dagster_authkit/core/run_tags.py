"""
Run attribution: stamp the authenticated user onto the runs and backfills they launch.

This is best-effort attribution for launches that go through AuthKit's covered GraphQL
mutations (see ``RUN_TAG_TARGETS``) — not a complete or immutable audit trail. Scheduled
and sensor-triggered runs have no AuthKit user to attribute and are left untagged; a tag
is just a mutable run attribute, not a tamper-evident record. Disabled by default
(``DAGSTER_AUTH_RUN_TAGS_ENABLED``); see the README for what is and isn't covered.

The middleware already parses every ``POST /graphql`` body for RBAC. For the mutations that
create runs or backfills this module rewrites the request so that a tag (``authkit/user`` by
default, configurable, and deliberately outside the ``dagster/`` namespace Dagster reserves
for its own tags) carries the username of the logged-in user.

Why rewrite the request rather than patch Dagster internals:

* It only relies on the public GraphQL schema (``ExecutionParams``, ``ReexecutionParams``,
  ``LaunchBackfillParams``), which is stable, not on private Python APIs.
* Dagster's UI sends arguments both inline in the query text and through ``variables``,
  and the two can be mixed (``{executionMetadata: $meta}``). Both are handled.
* A client-supplied tag with the reserved key is dropped first, so a user cannot impersonate
  somebody else.

Failures raise ``RunTagInjectionError``; callers must reject the request (fail closed)
rather than let an unattributed run through.
"""

import copy
import logging
from typing import Any, Dict, List, Optional, Set, Tuple

from graphql import (
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    InlineFragmentNode,
    ListValueNode,
    NameNode,
    NullValueNode,
    ObjectFieldNode,
    ObjectValueNode,
    OperationDefinitionNode,
    StringValueNode,
    ValueNode,
    VariableNode,
    Visitor,
    parse,
    print_ast,
    value_from_ast_untyped,
    visit,
)

logger = logging.getLogger(__name__)

DEFAULT_USER_TAG_KEY = "authkit/user"

# mutation -> [(argument name, path to the tag list inside the argument, argument is a list)]
_EXEC_TAGS = ("executionMetadata", "tags")
_REEXEC_TAGS = ("extraTags",)

RUN_TAG_TARGETS: Dict[str, List[Tuple[str, Tuple[str, ...], bool]]] = {
    "launchRun": [("executionParams", _EXEC_TAGS, False)],
    "launchPipelineExecution": [("executionParams", _EXEC_TAGS, False)],
    "launchMultipleRuns": [("executionParamsList", _EXEC_TAGS, True)],
    # Dagster accepts exactly one of the two arguments; tag whichever is present.
    "launchRunReexecution": [
        ("executionParams", _EXEC_TAGS, False),
        ("reexecutionParams", _REEXEC_TAGS, False),
    ],
    "launchPipelineReexecution": [
        ("executionParams", _EXEC_TAGS, False),
        ("reexecutionParams", _REEXEC_TAGS, False),
    ],
    "launchPartitionBackfill": [("backfillParams", ("tags",), False)],
}


class RunTagInjectionError(Exception):
    """The request could not be safely rewritten."""


def needs_run_tags(mutation_names: Set[str]) -> bool:
    """True if any of the mutations creates runs or backfills."""
    return bool(set(mutation_names) & set(RUN_TAG_TARGETS))


def inject_user_run_tag(
    item: Dict[str, Any],
    username: str,
    tag_key: str = DEFAULT_USER_TAG_KEY,
    operation_name: Optional[str] = None,
) -> bool:
    """
    Add ``{tag_key: username}`` to every run-creating mutation in one GraphQL request item.

    ``item`` is one decoded request object (``query``, ``variables``, ``operationName``).
    It is modified in place.

    Only the operation that will actually execute is rewritten: the one named by
    ``operation_name``, or — when that's absent, per GraphQL-over-HTTP — the document's
    sole mutation. A document with other, unexecuted operations is left untouched, so
    their own variable defaults can't leak into the executed one through the variables
    object they share.

    Returns:
        True if the request was changed.

    Raises:
        RunTagInjectionError: if the request has a shape that cannot be rewritten safely.
    """
    query = item.get("query")
    if not isinstance(query, str):
        raise RunTagInjectionError("GraphQL request has no query string")

    variables = item.get("variables")
    if variables is None:
        variables = {}
    if not isinstance(variables, dict):
        raise RunTagInjectionError("GraphQL variables must be an object")

    try:
        document = parse(query)
    except Exception as e:  # pragma: no cover - the caller has already parsed the query
        raise RunTagInjectionError(f"Cannot parse query: {e}") from e

    fragments = {
        d.name.value: d for d in document.definitions if isinstance(d, FragmentDefinitionNode)
    }

    mutation_ops = [
        d
        for d in document.definitions
        if isinstance(d, OperationDefinitionNode) and d.operation.value == "mutation"
    ]
    if operation_name is not None:
        target_ops = [op for op in mutation_ops if op.name and op.name.value == operation_name]
    else:
        # GraphQL-over-HTTP requires a document to have exactly one operation when
        # operationName is omitted. Be defensive rather than guessing: only rewrite
        # when that one operation is unambiguously the document's sole mutation.
        target_ops = mutation_ops if len(mutation_ops) == 1 else []

    touched = False
    for op in target_ops:
        rewriter = _Rewriter(variables, op, username, tag_key)
        op_touched = False
        for field in _top_level_fields(op.selection_set.selections, fragments, set()):
            targets = RUN_TAG_TARGETS.get(field.name.value)
            if not targets:
                continue
            for arg_name, path, is_list in targets:
                if rewriter.apply_to_argument(field, arg_name, path, is_list):
                    touched = True
                    op_touched = True

        if op_touched:
            # Replacing a client-supplied tag can drop the only remaining reference to a
            # variable (e.g. tags: [$t1] where $t1's key collided with ours). GraphQL
            # rejects operations with unused variable definitions, so an orphaned one
            # would reject the whole request; drop it instead.
            _drop_unused_variable_definitions(op, fragments)

    if touched:
        item["query"] = print_ast(document)
        item["variables"] = variables
    return touched


def _top_level_fields(selections, fragments, visited: Set[str]):
    """Yield the top-level FieldNodes of an operation, following fragments."""
    for selection in selections:
        if isinstance(selection, FieldNode):
            yield selection
        elif isinstance(selection, InlineFragmentNode):
            yield from _top_level_fields(selection.selection_set.selections, fragments, visited)
        elif isinstance(selection, FragmentSpreadNode):
            name = selection.name.value
            fragment = fragments.get(name)
            if fragment is None:
                raise RunTagInjectionError(f"Unknown fragment {name}")
            if name in visited:
                continue
            visited.add(name)
            yield from _top_level_fields(fragment.selection_set.selections, fragments, visited)


def _used_variable_names(
    node, fragments: Dict[str, FragmentDefinitionNode], visited: Optional[Set[str]] = None
) -> Set[str]:
    """All variable names referenced anywhere under ``node``, following fragment spreads
    into their definitions so fragments reachable from an operation are included."""
    if visited is None:
        visited = set()
    names: Set[str] = set()

    class _Collector(Visitor):
        def enter_variable(self, n, *_args):
            names.add(n.name.value)

        def enter_fragment_spread(self, n, *_args):
            frag_name = n.name.value
            if frag_name in visited:
                return
            visited.add(frag_name)
            fragment = fragments.get(frag_name)
            if fragment is not None:
                names.update(_used_variable_names(fragment, fragments, visited))

    visit(node, _Collector())
    return names


def _drop_unused_variable_definitions(
    op: OperationDefinitionNode, fragments: Dict[str, FragmentDefinitionNode]
) -> None:
    """Remove variable definitions no longer referenced after a rewrite (see caller)."""
    if not op.variable_definitions:
        return
    used = _used_variable_names(op.selection_set, fragments)
    op.variable_definitions = tuple(
        vd for vd in op.variable_definitions if vd.variable.name.value in used
    )


class _Rewriter:
    """Rewrites one mutation operation (AST + variables) in place."""

    def __init__(self, variables: Dict[str, Any], op: OperationDefinitionNode, user: str, key: str):
        self.variables = variables
        self.user = user
        self.key = key
        self.defaults = {
            vd.variable.name.value: vd.default_value
            for vd in (op.variable_definitions or [])
            if vd.default_value is not None
        }

    # --- variables -------------------------------------------------

    def _get_var(self, name: str) -> Any:
        if name in self.variables:
            return self.variables[name]
        default = self.defaults.get(name)
        if default is not None:
            return copy.deepcopy(value_from_ast_untyped(default))
        return None

    def _set_var(self, name: str, value: Any) -> None:
        self.variables[name] = value

    # --- tag objects -----------------------------------------------

    def _tag_node(self) -> ObjectValueNode:
        return ObjectValueNode(
            fields=(
                ObjectFieldNode(name=NameNode(value="key"), value=StringValueNode(value=self.key)),
                ObjectFieldNode(
                    name=NameNode(value="value"), value=StringValueNode(value=self.user)
                ),
            )
        )

    def _tag_dict(self) -> Dict[str, str]:
        return {"key": self.key, "value": self.user}

    # --- entry point -----------------------------------------------

    def apply_to_argument(
        self, field: FieldNode, arg_name: str, path: Tuple[str, ...], is_list: bool
    ) -> bool:
        for arg in field.arguments or ():
            if arg.name.value == arg_name:
                break
        else:
            return False  # argument not supplied, nothing to attach the tag to

        value = arg.value
        if isinstance(value, NullValueNode):
            return False
        if isinstance(value, VariableNode):
            current = self._get_var(value.name.value)
            if current is None:
                return False
            self._set_var(value.name.value, self._py_apply(current, path, is_list))
            return True

        arg.value = self._ast_apply(value, path, is_list)
        return True

    # --- Python (variables) side -----------------------------------

    def _py_apply(self, obj: Any, path: Tuple[str, ...], is_list: bool) -> Any:
        if is_list:
            if isinstance(obj, dict):
                obj = [obj]  # GraphQL list input coercion: a lone object -> a one-item list
            if not isinstance(obj, list):
                raise RunTagInjectionError("Expected a list of execution params")
            for entry in obj:
                self._py_apply(entry, path, False)
            return obj

        if not isinstance(obj, dict):
            raise RunTagInjectionError("Expected an object for run parameters")
        target = obj
        for step in path[:-1]:
            child = target.get(step)
            if child is None:
                child = {}
                target[step] = child
            if not isinstance(child, dict):
                raise RunTagInjectionError(f"Expected {step} to be an object")
            target = child
        target[path[-1]] = self._py_tags(target.get(path[-1]))
        return obj

    def _py_tags(self, existing: Any) -> List[Dict[str, Any]]:
        if existing is None:
            existing = []
        elif isinstance(existing, dict):
            existing = [existing]  # GraphQL list input coercion
        if not isinstance(existing, list):
            raise RunTagInjectionError("Expected tags to be a list")
        kept = []
        for tag in existing:
            if not isinstance(tag, dict):
                raise RunTagInjectionError("Expected each tag to be an object")
            if tag.get("key") != self.key:
                kept.append(tag)
        kept.append(self._tag_dict())
        return kept

    # --- AST (inline literal) side ---------------------------------

    def _ast_apply(self, node: ValueNode, path: Tuple[str, ...], is_list: bool) -> ValueNode:
        if isinstance(node, VariableNode):
            current = self._get_var(node.name.value)
            if current is None:
                # This is a *nested* variable (e.g. executionMetadata: $meta inside an
                # inline executionParams literal): apply_to_argument already handles an
                # omitted/null top-level argument by giving up. Here, there's no variable
                # value to merge our tag into, but we can still attribute the run by
                # materializing an empty object/list literal in its place and recursing,
                # rather than silently leaving the run untagged.
                empty: ValueNode = (
                    ListValueNode(values=()) if is_list else ObjectValueNode(fields=())
                )
                return self._ast_apply(empty, path, is_list)
            self._set_var(node.name.value, self._py_apply(current, path, is_list))
            return node

        if is_list:
            if isinstance(node, ObjectValueNode):
                node = ListValueNode(values=(node,))  # GraphQL list input coercion
            if not isinstance(node, ListValueNode):
                raise RunTagInjectionError("Expected a list of execution params")
            node.values = tuple(self._ast_apply(v, path, False) for v in node.values)
            return node

        if not isinstance(node, ObjectValueNode):
            raise RunTagInjectionError("Expected an object for run parameters")

        head, rest = path[0], path[1:]
        fields = list(node.fields)
        for index, f in enumerate(fields):
            if f.name.value == head:
                break
        else:
            index = None

        if not rest:
            existing = fields[index].value if index is not None else None
            new_value = self._ast_tags(existing)
        else:
            child = fields[index].value if index is not None else None
            if child is None or isinstance(child, NullValueNode):
                child = ObjectValueNode(fields=())
            new_value = self._ast_apply(child, rest, False)

        if index is None:
            fields.append(ObjectFieldNode(name=NameNode(value=head), value=new_value))
        else:
            fields[index].value = new_value
        node.fields = tuple(fields)
        return node

    def _ast_tags(self, existing: Optional[ValueNode]) -> ValueNode:
        if existing is None or isinstance(existing, NullValueNode):
            return ListValueNode(values=(self._tag_node(),))

        if isinstance(existing, VariableNode):
            current = self._get_var(existing.name.value)
            self._set_var(existing.name.value, self._py_tags(current))
            return existing

        if isinstance(existing, ObjectValueNode):
            existing = ListValueNode(values=(existing,))  # single value coerced to a list

        if not isinstance(existing, ListValueNode):
            raise RunTagInjectionError("Expected tags to be a list")

        kept = [v for v in existing.values if self._tag_key_of(v) != self.key]
        kept.append(self._tag_node())
        existing.values = tuple(kept)
        return existing

    def _tag_key_of(self, tag: ValueNode) -> str:
        """The key of a literal or variable tag; raises if it cannot be determined."""
        if isinstance(tag, VariableNode):
            resolved = self._get_var(tag.name.value)
            if not isinstance(resolved, dict):
                raise RunTagInjectionError("Cannot resolve tag variable")
            return str(resolved.get("key"))
        if not isinstance(tag, ObjectValueNode):
            raise RunTagInjectionError("Expected each tag to be an object")
        for f in tag.fields:
            if f.name.value == "key":
                if isinstance(f.value, StringValueNode):
                    return f.value.value
                if isinstance(f.value, VariableNode):
                    resolved = self._get_var(f.value.name.value)
                    if not isinstance(resolved, str):
                        raise RunTagInjectionError("Cannot resolve tag key variable")
                    return resolved
                raise RunTagInjectionError("Unsupported tag key expression")
        raise RunTagInjectionError("Tag has no key")
