"""
Tiny repository loaded (out-of-process, via a real Dagster gRPC code server) by
``tests/integration/test_run_attribution_integration.py``.

Both jobs use ``in_process_executor``: the default ``multiprocess_executor`` forks a
new subprocess per step using the ``spawn`` start method, which re-imports this file
as ``__main__`` under pytest and crashes (no ``if __name__ == "__main__"`` guard, by
design, since this is a Dagster entry-point module, not a script). Running steps
in-process keeps the tests fast and avoids that entirely.
"""

from dagster import StaticPartitionsDefinition, in_process_executor, job, op, repository

PARTITIONS = StaticPartitionsDefinition(["2024-01-01", "2024-01-02", "2024-01-03"])


@op
def noop_op(context) -> int:
    context.log.info("ran")
    return 1


@job(executor_def=in_process_executor)
def attribution_job():
    noop_op()


@job(partitions_def=PARTITIONS, executor_def=in_process_executor)
def backfill_job():
    noop_op()


@repository
def run_attribution_test_repo():
    return [attribution_job, backfill_job]
