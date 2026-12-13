defmodule TonicNode.SoakRecorder do
  use GenServer

  alias TonicNode.{ChainDB, Metrics}

  @default_sample_interval_ms 300_000
  @default_flush_interval_ms 300_000
  @max_sampled_points 500

  def start_link(opts) do
    {gen_opts, rec_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, rec_opts, gen_opts)
  end

  def boot_count(recorder), do: GenServer.call(recorder, :boot_count, 30_000)

  def write_report(recorder), do: GenServer.call(recorder, :write_report, 30_000)

  def record_cli_check(recorder, kind, passed?)
      when kind in [:query_tip, :tx_submit] and is_boolean(passed?) do
    GenServer.call(recorder, {:record_cli_check, kind, passed?}, 30_000)
  end

  def tree_digest(repo_dir) when is_binary(repo_dir) do
    args = ["-C", repo_dir, "ls-files", "-z", "--", ".", ":!reports", ":!docs"]

    case System.cmd("git", args, stderr_to_stdout: true) do
      {raw, 0} ->
        files =
          raw
          |> :binary.split(<<0>>, [:global, :trim_all])
          |> Enum.reject(fn rel ->
            String.starts_with?(rel, "reports/") or String.starts_with?(rel, "docs/")
          end)
          |> Enum.sort()

        manifest =
          Enum.map(files, fn rel ->
            abs = Path.join(repo_dir, rel)

            case File.read(abs) do
              {:ok, bytes} ->
                [rel, <<0>>, <<byte_size(bytes)::64-little>>, Crypto.sha2_256(bytes)]

              {:error, _} ->
                [rel, <<0>>, <<0::64-little>>, <<>>]
            end
          end)

        digest =
          manifest
          |> IO.iodata_to_binary()
          |> Crypto.sha2_256()
          |> Base.encode16(case: :lower)

        {:ok, digest}

      {err, _} ->
        {:error, "git ls-files failed: #{String.trim(err)}"}
    end
  rescue
    e -> {:error, "git ls-files failed: #{Exception.message(e)}"}
  end

  def code_commit(repo_dir) when is_binary(repo_dir) do
    args = ["-C", repo_dir, "log", "-n", "1", "--format=%H", "--", ".", ":!reports", ":!docs"]

    case System.cmd("git", args, stderr_to_stdout: true) do
      {out, 0} ->
        trimmed = String.trim(out)
        if byte_size(trimmed) == 40, do: {:ok, trimmed}, else: {:error, :empty_git_log}

      {err, _} ->
        {:error, "git log failed: #{String.trim(err)}"}
    end
  rescue
    e -> {:error, "git log failed: #{Exception.message(e)}"}
  end

  def worktree_clean?(repo_dir) when is_binary(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "status", "--porcelain", "--untracked-files=no"], stderr_to_stdout: true) do
      {"", 0} -> true
      _ -> false
    end
  rescue
    _ -> false
  end

  def find_repo_dir(start_dir \\ File.cwd!()) do
    do_find_repo_dir(Path.expand(start_dir), 8)
  end

  defp do_find_repo_dir(_dir, 0), do: nil

  defp do_find_repo_dir(dir, remaining) do
    if File.dir?(Path.join(dir, ".git")) do
      dir
    else
      parent = Path.dirname(dir)
      if parent == dir, do: nil, else: do_find_repo_dir(parent, remaining - 1)
    end
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    config = Keyword.fetch!(opts, :config)
    chain_db = Keyword.fetch!(opts, :chain_db)
    metrics = Keyword.get(opts, :metrics)
    data_dir = config.data_dir
    File.mkdir_p!(data_dir)
    boot_count = increment_boot_count!(data_dir)

    report_path = Keyword.get(opts, :report_path, config.soak_report_path)
    repo_dir = Keyword.get_lazy(opts, :repo_dir, &find_repo_dir/0)
    sample_interval_ms = Keyword.get(opts, :sample_interval_ms, @default_sample_interval_ms)
    flush_interval_ms = Keyword.get(opts, :flush_interval_ms, @default_flush_interval_ms)

    ChainDB.subscribe(chain_db, self())
    {:ok, raw_tip} = ChainDB.tip(chain_db)
    start_tip = format_tip(raw_tip)
    snap = if metrics, do: Metrics.snapshot(metrics), else: %{}

    peer_entry =
      case config.peers do
        [%{host: h, port: p} | _] -> %{"host" => to_string(h), "port" => p}
        _ -> nil
      end

    sampled_points =
      case format_sampled_point(raw_tip) do
        nil -> []
        pt -> [pt]
      end

    state = %{
      config: config,
      chain_db: chain_db,
      metrics: metrics,
      report_path: report_path,
      repo_dir: repo_dir,
      boot_count: boot_count,
      started_at: DateTime.utc_now() |> DateTime.truncate(:second),
      start_tip: start_tip,
      last_tip: start_tip,
      start_blocks_applied: Map.get(snap, :tonic_blocks_applied_total, 0),
      sampled_points: sampled_points,
      peer: peer_entry,
      cardano_cli_query_tip_passed: Keyword.get(opts, :cardano_cli_query_tip_passed, false),
      cardano_cli_tx_submit_passed: Keyword.get(opts, :cardano_cli_tx_submit_passed, false),
      sample_interval_ms: sample_interval_ms,
      flush_interval_ms: flush_interval_ms
    }

    Process.send_after(self(), :sample_tick, sample_interval_ms)
    if report_path, do: Process.send_after(self(), :flush_tick, flush_interval_ms)
    if report_path, do: persist_report(state)

    {:ok, state}
  end

  @impl true
  def terminate(_reason, state) do
    state = refresh_tip_state(state)
    if state.report_path, do: persist_report(state)
    :ok
  catch
    _, _ -> :ok
  end

  @impl true
  def handle_call(:boot_count, _from, state) do
    {:reply, state.boot_count, state}
  end

  def handle_call(:write_report, _from, state) do
    next_state = refresh_tip_state(state)
    report = build_report(next_state)
    if next_state.report_path, do: write_report_file(next_state.report_path, report)
    {:reply, {:ok, report}, next_state}
  end

  def handle_call({:record_cli_check, :query_tip, passed?}, _from, state) do
    next_state = %{state | cardano_cli_query_tip_passed: passed?}
    if next_state.report_path, do: persist_report(next_state)
    {:reply, :ok, next_state}
  end

  def handle_call({:record_cli_check, :tx_submit, passed?}, _from, state) do
    next_state = %{state | cardano_cli_tx_submit_passed: passed?}
    if next_state.report_path, do: persist_report(next_state)
    {:reply, :ok, next_state}
  end

  @impl true
  def handle_info({:chain_update, net_tip}, state) do
    formatted = format_tip(net_tip)

    state =
      if state.start_tip == nil and formatted != nil do
        %{state | start_tip: formatted}
      else
        state
      end

    state =
      if formatted != nil do
        %{state | last_tip: formatted}
      else
        state
      end

    state =
      case format_sampled_point(net_tip) do
        nil -> state
        pt -> if state.sampled_points == [], do: %{state | sampled_points: [pt]}, else: state
      end

    {:noreply, state}
  end

  def handle_info(:sample_tick, state) do
    Process.send_after(self(), :sample_tick, state.sample_interval_ms)
    {:noreply, refresh_tip_state(state)}
  end

  def handle_info(:flush_tick, state) do
    Process.send_after(self(), :flush_tick, state.flush_interval_ms)
    next_state = refresh_tip_state(state)
    if next_state.report_path, do: persist_report(next_state)
    {:noreply, next_state}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp refresh_tip_state(state) do
    case ChainDB.tip(state.chain_db) do
      {:ok, net_tip} ->
        formatted = format_tip(net_tip)
        pt = format_sampled_point(net_tip)

        start_tip =
          if state.start_tip == nil and formatted != nil, do: formatted, else: state.start_tip

        last_tip = if formatted != nil, do: formatted, else: state.last_tip

        sampled =
          case pt do
            nil ->
              state.sampled_points

            %{"slot" => s} = point ->
              case List.last(state.sampled_points) do
                %{"slot" => ^s} -> state.sampled_points
                _ -> append_sampled_point(state.sampled_points, point)
              end
          end

        %{state | start_tip: start_tip, last_tip: last_tip, sampled_points: sampled}

      _ ->
        state
    end
  catch
    :exit, _ -> state
  end

  defp append_sampled_point(points, point) do
    updated = points ++ [point]

    if length(updated) <= @max_sampled_points do
      updated
    else
      first = hd(updated)
      last = point
      middle = updated |> Enum.drop(1) |> Enum.drop(-1) |> Enum.take_every(2)
      [first | middle] ++ [last]
    end
  end

  defp persist_report(state) do
    report = build_report(state)
    write_report_file(state.report_path, report)
  end

  defp build_report(state) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    duration = max(DateTime.diff(now, state.started_at, :second), 0)
    snap = if state.metrics, do: Metrics.snapshot(state.metrics), else: %{}
    blocks_applied = max(Map.get(snap, :tonic_blocks_applied_total, 0) - state.start_blocks_applied, 0)
    blocks_served = Map.get(snap, :tonic_blocks_served_total, 0)

    {commit, digest, clean?} =
      if is_binary(state.repo_dir) do
        c =
          case code_commit(state.repo_dir) do
            {:ok, h} -> h
            _ -> nil
          end

        d =
          case tree_digest(state.repo_dir) do
            {:ok, h} -> h
            _ -> nil
          end

        {c, d, worktree_clean?(state.repo_dir)}
      else
        {nil, nil, false}
      end

    restarts = max(state.boot_count - 1, 0)

    passed =
      clean? and
        restarts == 0 and
        state.start_tip != nil and
        state.last_tip != nil and
        blocks_applied > 0 and
        blocks_served > 0 and
        state.cardano_cli_query_tip_passed and
        state.cardano_cli_tx_submit_passed

    %{
      "milestone" => "m7",
      "network" => to_string(state.config.network),
      "passed" => passed,
      "worktree_clean" => clean?,
      "implementation_commit" => commit,
      "implementation_tree_digest" => digest,
      "started_at" => DateTime.to_iso8601(state.started_at),
      "ended_at" => DateTime.to_iso8601(now),
      "soak_duration_seconds" => duration,
      "start_tip" => state.start_tip,
      "end_tip" => state.last_tip,
      "sampled_points" => state.sampled_points,
      "boot_count" => state.boot_count,
      "restarts" => restarts,
      "blocks_adopted" => blocks_applied,
      "haskell_peer_blocks_served" => blocks_served,
      "peer" => state.peer,
      "cardano_cli_query_tip_passed" => state.cardano_cli_query_tip_passed,
      "cardano_cli_tx_submit_passed" => state.cardano_cli_tx_submit_passed
    }
  end

  defp write_report_file(path, report) do
    File.mkdir_p!(Path.dirname(path))
    tmp = path <> ".tmp"
    File.write!(tmp, JSON.encode!(report))
    File.rename!(tmp, path)
    :ok
  rescue
    e -> {:error, Exception.message(e)}
  end

  defp increment_boot_count!(data_dir) do
    path = Path.join(data_dir, "boot_count")

    prev =
      case File.read(path) do
        {:ok, content} ->
          case Integer.parse(String.trim(content)) do
            {n, ""} when n >= 0 -> n
            _ -> 0
          end

        _ ->
          0
      end

    next = prev + 1
    tmp = path <> ".tmp"
    File.write!(tmp, Integer.to_string(next) <> "\n")
    File.rename!(tmp, path)
    next
  end

  defp format_tip(%{point: {slot, hash}, block_no: bno})
       when is_integer(slot) and slot > 0 and is_integer(bno) and bno > 0 and is_binary(hash) do
    %{
      "slot" => slot,
      "block_no" => bno,
      "hash" => Base.encode16(hash, case: :lower)
    }
  end

  defp format_tip(_), do: nil

  defp format_sampled_point(%{point: {slot, hash}})
       when is_integer(slot) and slot > 0 and is_binary(hash) do
    %{"slot" => slot, "hash" => Base.encode16(hash, case: :lower)}
  end

  defp format_sampled_point(_), do: nil
end
