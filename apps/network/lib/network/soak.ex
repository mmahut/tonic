defmodule Network.Soak do
  alias Network.{OracleCheck, Topology}

  @max_sampled_points 200
  @max_oracle_pending 128
  @default_sample_stride 100
  @default_oracle_check_interval_ms 60_000

  def run(opts \\ []) do
    {host, port} = resolve_peer!(opts)
    magic = Keyword.get(opts, :network_magic, 1)
    duration_seconds = Keyword.get(opts, :duration_seconds, 60)
    oracle_host = Keyword.get(opts, :oracle_host, "127.0.0.1")
    oracle_port = Keyword.get(opts, :oracle_port)
    fetch_blocks = Keyword.get(opts, :fetch_blocks, true)
    sample_stride = Keyword.get(opts, :sample_stride, @default_sample_stride)

    oracle_interval_ms =
      Keyword.get(opts, :oracle_check_interval_ms, @default_oracle_check_interval_ms)

    quiet = Keyword.get(opts, :quiet, false)
    report_path = Keyword.get(opts, :report_path)

    started_at = DateTime.utc_now() |> DateTime.truncate(:second)
    start_mono = System.monotonic_time(:millisecond)

    deadline_mono =
      if duration_seconds == :infinity, do: :infinity, else: start_mono + duration_seconds * 1_000

    {:ok, peer} =
      Network.start_peer(
        host: host,
        port: port,
        network_magic: magic,
        start_from: :tip,
        fetch_blocks: fetch_blocks,
        subscriber: self()
      )

    peer_ref = Process.monitor(peer)

    acc = %{
      peer: peer,
      peer_ref: peer_ref,
      host: host,
      port: port,
      network_magic: magic,
      oracle_host: oracle_host,
      oracle_port: oracle_port,
      sample_stride: sample_stride,
      oracle_interval_ms: oracle_interval_ms,
      next_oracle_check_mono: start_mono + oracle_interval_ms,
      quiet: quiet,
      negotiated_version: nil,
      first_tip: nil,
      last_tip: nil,
      headers_seen: 0,
      rollbacks_seen: 0,
      blocks_fetched: 0,
      blocks_decoded: 0,
      hash_mismatches: 0,
      decode_errors: 0,
      oracle_checks: 0,
      oracle_mismatches: 0,
      oracle_pending: [],
      sampled_points: [],
      last_fetched_point: nil,
      reconnect_count: 0,
      pending_disconnect_at: nil,
      peer_restarts: [],
      peer_crashed: false,
      peer_crash_reason: nil
    }

    final_acc =
      try do
        acc
        |> loop(deadline_mono)
        |> flush_oracle_checks()
        |> finalize_sampled_points()
      after
        Process.demonitor(peer_ref, [:flush])
        Network.stop_peer(peer)
      end

    ended_at = DateTime.utc_now() |> DateTime.truncate(:second)
    elapsed_seconds = max(div(System.monotonic_time(:millisecond) - start_mono, 1_000), 0)

    oracle_section =
      if is_integer(oracle_port) do
        %{"host" => oracle_host, "port" => oracle_port}
      else
        nil
      end

    report = %{
      "milestone" => "m2",
      "started_at" => DateTime.to_iso8601(started_at),
      "ended_at" => DateTime.to_iso8601(ended_at),
      "duration_seconds" => elapsed_seconds,
      "implementation_commit" => git_head(),
      "peer" => %{"host" => host, "port" => port, "network_magic" => magic},
      "oracle" => oracle_section,
      "negotiated_version" => final_acc.negotiated_version,
      "first_tip" => format_tip(final_acc.first_tip),
      "last_tip" => format_tip(final_acc.last_tip),
      "headers_seen" => final_acc.headers_seen,
      "rollbacks_seen" => final_acc.rollbacks_seen,
      "blocks_fetched" => final_acc.blocks_fetched,
      "blocks_decoded" => final_acc.blocks_decoded,
      "hash_mismatches" => final_acc.hash_mismatches,
      "decode_errors" => final_acc.decode_errors,
      "oracle_checks" => final_acc.oracle_checks,
      "oracle_mismatches" => final_acc.oracle_mismatches,
      "reconnect_count" => final_acc.reconnect_count,
      "peer_restarts" => Enum.reverse(final_acc.peer_restarts),
      "sampled_points" => final_acc.sampled_points,
      "peer_crashed" => final_acc.peer_crashed,
      "peer_crash_reason" => final_acc.peer_crash_reason
    }

    if is_binary(report_path) do
      File.mkdir_p!(Path.dirname(report_path))
      File.write!(report_path, JSON.encode!(report))
    end

    {:ok, report}
  end

  defp loop(acc, deadline_mono) do
    now = System.monotonic_time(:millisecond)

    wait_ms =
      case deadline_mono do
        :infinity -> 30_000
        dl -> max(dl - now, 0)
      end

    if deadline_mono != :infinity and wait_ms == 0 do
      acc
    else
      acc = maybe_periodic_oracle_check(acc, now)
      peer = acc.peer
      peer_ref = acc.peer_ref

      receive do
        {:DOWN, ^peer_ref, :process, ^peer, reason} ->
          log(acc, "peer_crashed reason=#{inspect(reason)}")
          %{acc | peer_crashed: true, peer_crash_reason: inspect(reason)}

        {:network_peer, ^peer, {:connected, info}} ->
          next = %{
            acc
            | negotiated_version: info.version,
              first_tip: acc.first_tip || info.tip,
              last_tip: info.tip || acc.last_tip
          }

          log(
            next,
            "connected peer=#{acc.host}:#{acc.port} v#{info.version} tip=#{tip_str(info.tip)}"
          )

          next = maybe_fetch_initial_tip(next, info.tip)
          loop(next, deadline_mono)

        {:network_peer, ^peer, {:reconnected, info}} ->
          restart_entry =
            case info.resumed_point do
              {slot, hash} ->
                %{
                  "disconnected_at" => acc.pending_disconnect_at || iso_now(),
                  "reconnected_at" => iso_now(),
                  "resumed_point" => %{"slot" => slot, "hash" => hex(hash)}
                }

              _ ->
                nil
            end

          restarts =
            if restart_entry do
              [restart_entry | acc.peer_restarts]
            else
              acc.peer_restarts
            end

          log(acc, "reconnected resumed_point=#{point_str(info.resumed_point)}")
          loop(%{acc | pending_disconnect_at: nil, peer_restarts: restarts}, deadline_mono)

        {:network_peer, ^peer, {:roll_forward, header, tip}} ->
          next = %{
            acc
            | headers_seen: acc.headers_seen + 1,
              first_tip: acc.first_tip || tip,
              last_tip: tip
          }

          log(
            next,
            "roll_forward era=#{header.era} block=#{header.block_no} slot=#{header.slot} hash=#{hex(header.hash)} tip_block=#{tip.block_no}"
          )

          loop(next, deadline_mono)

        {:network_peer, ^peer, {:roll_backward, point, tip}} ->
          next = %{acc | rollbacks_seen: acc.rollbacks_seen + 1, last_tip: tip}
          log(next, "roll_backward point=#{point_str(point)} tip=#{tip_str(tip)}")
          loop(next, deadline_mono)

        {:network_peer, ^peer, {:block_fetched, expected_hash, block}} ->
          next = verify_fetched_block(acc, expected_hash, block)
          loop(next, deadline_mono)

        {:network_peer, ^peer, {:at_tip, tip}} ->
          next = %{acc | last_tip: tip || acc.last_tip}
          log(next, "at_tip #{tip_str(next.last_tip)}")
          loop(next, deadline_mono)

        {:network_peer, ^peer, {:disconnected, reason}} ->
          next = %{
            acc
            | reconnect_count: acc.reconnect_count + 1,
              pending_disconnect_at: iso_now()
          }

          log(next, "disconnected reason=#{inspect(reason)} reconnects=#{next.reconnect_count}")
          loop(next, deadline_mono)
      after
        min(wait_ms, 5_000) ->
          loop(acc, deadline_mono)
      end
    end
  end

  defp maybe_fetch_initial_tip(%{blocks_fetched: 0} = acc, %{point: {_, expected_hash} = pt}) do
    case Network.fetch_block(acc.peer, pt, 30_000) do
      {:ok, %{hash: _} = block} ->
        verify_fetched_block(acc, expected_hash, block)

      _ ->
        acc
    end
  end

  defp maybe_fetch_initial_tip(acc, _tip), do: acc

  defp verify_fetched_block(acc, expected_hash, block) do
    decoded_ok =
      if block.era == :conway do
        match?({:ok, _}, Codec.decode("block", block.raw_block))
      else
        true
      end

    hash_mismatch = if block.hash == expected_hash, do: 0, else: 1
    count = acc.blocks_fetched + 1

    point_entry =
      if is_integer(block.slot) and is_binary(block.hash) do
        %{"slot" => block.slot, "block_no" => block.block_no, "hash" => hex(block.hash)}
      else
        nil
      end

    sampled_points =
      if point_entry != nil and
           (count == 1 or rem(count, acc.sample_stride) == 0) and
           length(acc.sampled_points) < @max_sampled_points - 1 do
        acc.sampled_points ++ [point_entry]
      else
        acc.sampled_points
      end

    oracle_pending =
      if is_integer(acc.oracle_port) and is_integer(block.slot) and is_binary(block.hash) do
        [{block.slot, block.hash} | acc.oracle_pending] |> Enum.take(@max_oracle_pending)
      else
        acc.oracle_pending
      end

    next = %{
      acc
      | blocks_fetched: count,
        blocks_decoded: acc.blocks_decoded + if(decoded_ok, do: 1, else: 0),
        decode_errors: acc.decode_errors + if(decoded_ok, do: 0, else: 1),
        hash_mismatches: acc.hash_mismatches + hash_mismatch,
        sampled_points: sampled_points,
        last_fetched_point: point_entry || acc.last_fetched_point,
        oracle_pending: oracle_pending
    }

    log(
      next,
      "block_fetched era=#{block.era} block=#{block.block_no} slot=#{block.slot} hash=#{hex(block.hash)} bytes=#{byte_size(block.raw_block)} decoded=#{decoded_ok} hash_match=#{hash_mismatch == 0}"
    )

    next
  end

  defp maybe_periodic_oracle_check(%{oracle_port: nil} = acc, _now), do: acc
  defp maybe_periodic_oracle_check(%{oracle_pending: []} = acc, _now), do: acc

  defp maybe_periodic_oracle_check(acc, now) do
    if now >= acc.next_oracle_check_mono or length(acc.oracle_pending) >= 20 do
      acc
      |> flush_oracle_checks()
      |> Map.put(:next_oracle_check_mono, now + acc.oracle_interval_ms)
    else
      acc
    end
  end

  defp flush_oracle_checks(%{oracle_port: nil} = acc), do: acc
  defp flush_oracle_checks(%{oracle_pending: []} = acc), do: acc

  defp flush_oracle_checks(acc) do
    points = Enum.reverse(acc.oracle_pending)

    case OracleCheck.verify_points(acc.oracle_host, acc.oracle_port, acc.network_magic, points) do
      {:ok, res} ->
        remaining =
          case res.tip do
            %{point: {tip_slot, _}} ->
              Enum.filter(acc.oracle_pending, fn {slot, _} -> slot > tip_slot end)

            _ ->
              []
          end

        log(
          acc,
          "oracle_check matched=#{res.matched} not_found=#{res.not_found} ahead=#{res.ahead}"
        )

        %{
          acc
          | oracle_checks: acc.oracle_checks + res.matched,
            oracle_mismatches: acc.oracle_mismatches + res.not_found,
            oracle_pending: remaining
        }

      {:error, _reason} ->
        acc
    end
  end

  defp finalize_sampled_points(%{last_fetched_point: nil} = acc), do: acc

  defp finalize_sampled_points(acc) do
    if List.last(acc.sampled_points) == acc.last_fetched_point do
      acc
    else
      %{acc | sampled_points: acc.sampled_points ++ [acc.last_fetched_point]}
    end
  end

  defp resolve_peer!(opts) do
    case {Keyword.get(opts, :host), Keyword.get(opts, :port)} do
      {host, port} when is_binary(host) and is_integer(port) ->
        {host, port}

      _ ->
        topo_path = Keyword.get(opts, :topology, "config/preprod-topology.json")

        case Topology.load_file(topo_path) do
          {:ok, [%{host: h, port: p} | _]} -> {h, p}
          {:error, reason} -> raise "failed to load topology #{topo_path}: #{inspect(reason)}"
        end
    end
  end

  defp git_head do
    case System.cmd("git", ["rev-parse", "HEAD"], stderr_to_stdout: true) do
      {out, 0} -> String.trim(out)
      _ -> String.duplicate("0", 40)
    end
  end

  defp format_tip(nil), do: nil

  defp format_tip(%{point: :origin, block_no: bno}) do
    %{"block_no" => bno, "slot" => 0, "hash" => nil}
  end

  defp format_tip(%{point: {slot, hash}, block_no: bno}) do
    %{"block_no" => bno, "slot" => slot, "hash" => hex(hash)}
  end

  defp tip_str(nil), do: "none"
  defp tip_str(%{point: :origin, block_no: bno}), do: "origin##{bno}"

  defp tip_str(%{point: {slot, hash}, block_no: bno}) do
    "block=#{bno} slot=#{slot} hash=#{String.slice(hex(hash), 0, 12)}"
  end

  defp point_str(:origin), do: "origin"
  defp point_str({slot, hash}), do: "slot=#{slot} hash=#{String.slice(hex(hash), 0, 12)}"

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end

  defp hex(bin), do: Base.encode16(bin, case: :lower)

  defp log(%{quiet: true}, _msg), do: :ok
  defp log(_acc, msg), do: IO.puts("[tonic:network] #{msg}")
end
