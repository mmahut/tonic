defmodule TonicNode.Forge.DoubleSignGuardTest do
  use ExUnit.Case, async: false

  alias TonicNode.Forge.DoubleSignGuard

  test "enforces strict slot and OCert monotonicity across restarts" do
    tmp = Path.join(System.tmp_dir!(), "tonic_dsg_#{System.unique_integer([:positive])}")
    lock_dir = Path.join(tmp, "pool_locks")
    on_exit(fn -> File.rm_rf!(tmp) end)

    pool_a = :binary.copy(<<1>>, 28)
    pool_b = :binary.copy(<<2>>, 28)

    {:ok, pid} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: lock_dir)
    assert :none == DoubleSignGuard.last_forged(pid, pool_a)

    assert :ok == DoubleSignGuard.reserve_slot(pid, pool_a, 10, 0, 0)
    assert :ok == DoubleSignGuard.reserve_slot(pid, pool_a, 15, 1, 1)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, 15, 15}} =
             DoubleSignGuard.reserve_slot(pid, pool_a, 15, 2, 1)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, 12, 15}} =
             DoubleSignGuard.reserve_slot(pid, pool_a, 12, 2, 1)

    assert {:error, {:double_sign_prevented, :ocert_seq_regressed, 0, 1}} =
             DoubleSignGuard.reserve_slot(pid, pool_a, 16, 2, 0)

    assert :ok == DoubleSignGuard.reserve_slot(pid, pool_b, 12, 0, 0)
    GenServer.stop(pid)

    assert File.exists?(Path.join(tmp, "forged_slots.dat"))

    {:ok, pid2} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: lock_dir)

    assert {:ok, %{last_slot: 15, last_block_no: 1, last_ocert_seq_no: 1}} =
             DoubleSignGuard.last_forged(pid2, pool_a)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, 15, 15}} =
             DoubleSignGuard.reserve_slot(pid2, pool_a, 15, 2, 1)

    assert :ok == DoubleSignGuard.reserve_slot(pid2, pool_a, 20, 2, 1)

    Process.flag(:trap_exit, true)
    assert {:error, {:double_sign_guard_locked, _}} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: lock_dir)

    assert {:error, {:public_network_forging_forbidden, 1}} =
             DoubleSignGuard.start_link(data_dir: tmp <> "_pub", pool_lock_dir: lock_dir, network_magic: 1)

    GenServer.stop(pid2)

    File.write!(Path.join(tmp, "forged_slots.lock"), "999999999")
    {:ok, pid3} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: lock_dir)
    assert {:ok, %{last_slot: 20}} = DoubleSignGuard.last_forged(pid3, pool_a)
    GenServer.stop(pid3)
  end

  test "shuts down cleanly under Supervisor termination without FunctionClauseError" do
    tmp = Path.join(System.tmp_dir!(), "tonic_dsg_sup_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    children = [
      %{
        id: DoubleSignGuard,
        start: {DoubleSignGuard, :start_link, [[data_dir: tmp, pool_lock_dir: Path.join(tmp, "pool_locks")]]}
      }
    ]

    {:ok, sup} = Supervisor.start_link(children, strategy: :one_for_one)
    lock_path = Path.join(tmp, "forged_slots.lock")
    assert File.exists?(lock_path)
    assert {:error, {:locked, ^lock_path}} = Storage.FileLock.acquire(lock_path)

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        :ok = Supervisor.stop(sup, :normal)
      end)

    refute log =~ "FunctionClauseError"
    {:ok, reacquired} = acquire_with_retry(lock_path, 40)
    Storage.FileLock.release(reacquired)
  end

  test "N13: normal EXIT from a linked process does not terminate DoubleSignGuard" do
    tmp = Path.join(System.tmp_dir!(), "tonic_dsg_exit_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, pid} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: Path.join(tmp, "pool_locks"))
    ref = Process.monitor(pid)

    send(pid, {:EXIT, spawn(fn -> :ok end), :normal})
    refute_receive {:DOWN, ^ref, :process, ^pid, _}, 100
    assert Process.alive?(pid)

    assert :ok == DoubleSignGuard.reserve_slot(pid, :binary.copy(<<9>>, 28), 1, 0, 0)
    GenServer.stop(pid, :normal)
    lock_path = Path.join(tmp, "forged_slots.lock")
    {:ok, reacquired} = Storage.FileLock.acquire(lock_path)
    Storage.FileLock.release(reacquired)
  end

  test "Finding #2: halts guard when directory sync is missing or exits non-zero" do
    tmp = Path.join(System.tmp_dir!(), "tonic_dsg_fsync_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    pool = :binary.copy(<<7>>, 28)
    lock_dir = Path.join(tmp, "pool_locks")
    {:ok, pid_no_sync} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: lock_dir, sync_bin: nil)

    assert {:error, {:forged_slots_write_error, :sync_binary_not_found}} =
             DoubleSignGuard.reserve_slot(pid_no_sync, pool, 10, 0, 0)

    assert {:error, {:double_sign_guard_halted, {:ambiguous_write, :sync_binary_not_found}}} =
             DoubleSignGuard.reserve_slot(pid_no_sync, pool, 11, 1, 0)

    GenServer.stop(pid_no_sync, :normal)

    fail_sync = Path.join(tmp, "fail_sync.sh")
    File.write!(fail_sync, "#!/bin/sh\necho sync_err >&2\nexit 1\n")
    File.chmod!(fail_sync, 0o755)
    dir2 = Path.join(tmp, "d2")

    {:ok, pid_fail} = DoubleSignGuard.start_link(data_dir: dir2, pool_lock_dir: lock_dir, sync_bin: fail_sync)

    assert {:error, {:forged_slots_write_error, {:dir_sync_failed, 1, "sync_err"}}} =
             DoubleSignGuard.reserve_slot(pid_fail, pool, 20, 0, 0)

    assert {:error,
            {:double_sign_guard_halted, {:ambiguous_write, {:dir_sync_failed, 1, "sync_err"}}}} =
             DoubleSignGuard.reserve_slot(pid_fail, pool, 20, 0, 0)

    GenServer.stop(pid_fail, :normal)
  end

  test "stops when its flock port exits unexpectedly" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_dsg_lock_lost_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, pid} = DoubleSignGuard.start_link(data_dir: tmp, pool_lock_dir: Path.join(tmp, "pool_locks"))
    Process.flag(:trap_exit, true)
    ref = Process.monitor(pid)
    %{lock_port: port} = :sys.get_state(pid)

    send(pid, {port, {:exit_status, 1}})
    assert_receive {:DOWN, ^ref, :process, ^pid, {:lock_lost, {:exit_status, 1}}}, 1_000
    Storage.FileLock.release(port)
  end

  defp acquire_with_retry(lock_path, attempts_left) do
    case Storage.FileLock.acquire(lock_path) do
      {:ok, port} ->
        {:ok, port}

      {:error, {:locked, ^lock_path}} when attempts_left > 0 ->
        Process.sleep(25)
        acquire_with_retry(lock_path, attempts_left - 1)

      other ->
        other
    end
  end

  test "SEC-04: defaults pool_lock_dir privately under data_dir and rejects symlinks" do
    tmp = Path.join(System.tmp_dir!(), "tonic_dsg_sec04_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    old_env = System.get_env("TONIC_POOL_LOCK_DIR")
    System.delete_env("TONIC_POOL_LOCK_DIR")

    try do
      d1 = Path.join(tmp, "d1")
      {:ok, pid} = DoubleSignGuard.start_link(data_dir: d1)
      st = :sys.get_state(pid)
      assert st.pool_lock_dir == Path.join(d1, "pool_locks")
      GenServer.stop(pid)

      d_sym = Path.join(tmp, "d_sym")
      sym_target = Path.join(tmp, "real_target")
      File.mkdir_p!(sym_target)
      :ok = File.ln_s(sym_target, d_sym)

      Process.flag(:trap_exit, true)
      assert {:error, {:insecure_symlink, ^d_sym}} = DoubleSignGuard.start_link(data_dir: d_sym)
    after
      if old_env != nil do
        System.put_env("TONIC_POOL_LOCK_DIR", old_env)
      end
    end
  end
end
