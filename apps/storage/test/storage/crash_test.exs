defmodule Storage.CrashTest do
  use ExUnit.Case, async: false

  alias Storage.CrashWorker

  @tag timeout: 180_000
  test "survives 100 progress-driven SIGKILL (kill -9) crashes across chunk/volatile boundaries with double-crash continuation" do
    {:ok, summary} = CrashWorker.run_suite(100, max_concurrency: 10)
    assert summary.runs == 100
    assert summary.min_blocks >= 6
    assert summary.max_blocks >= 50
    assert summary.multi_chunk_runs > 50
    assert summary.multi_volatile_file_runs > 50
    assert summary.double_crash_runs == 20
  end
end
