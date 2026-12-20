defmodule Conformance.DiffFuzz.MockPeer do
  use GenServer

  alias Network.N2N.Server, as: N2NServer

  defmodule NoopMempool do
    def subscribe(_arg, _pid), do: :ok
    def unsubscribe(_arg, _pid), do: :ok
    def has_tx?(_arg, _tx_id), do: false
    def txs_after(_arg, last_ticket, _limit), do: {:ok, [], last_ticket}
    def lookup_tx_by_id(_arg, _tx_id), do: :not_found
    def add_tx(_arg, _raw_tx, _opts \\ []), do: {:error, :noop_mempool}
  end

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts)
  end

  def stop(pid) do
    if Process.alive?(pid), do: GenServer.stop(pid, :normal, 5_000)
  end

  def port(pid), do: GenServer.call(pid, :port)
  def stats(pid), do: GenServer.call(pid, :stats)
  def set_chain(pid, blocks), do: GenServer.call(pid, {:set_chain, blocks})
  def append_block(pid, block), do: GenServer.call(pid, {:append_block, block})
  def set_fault_mode(pid, mode), do: GenServer.call(pid, {:set_fault_mode, mode})

  def subscribe(pid, sub_pid), do: GenServer.call(pid, {:subscribe, sub_pid})
  def unsubscribe(pid, sub_pid), do: GenServer.call(pid, {:unsubscribe, sub_pid})
  def initial_cursor(_pid), do: :origin
  def tip(pid), do: GenServer.call(pid, :tip)
  def find_intersect(pid, points), do: GenServer.call(pid, {:find_intersect, points})
  def next_after(pid, cursor, mode), do: GenServer.call(pid, {:next_after, cursor, mode})

  def get_block_range_points(pid, from_pt, to_pt),
    do: GenServer.call(pid, {:get_block_range_points, from_pt, to_pt})

  def get_block_by_point(pid, pt), do: GenServer.call(pid, {:get_block_by_point, pt})

  def get_block_range(pid, from_pt, to_pt),
    do: GenServer.call(pid, {:get_block_range, from_pt, to_pt})

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    magic = Keyword.get(opts, :network_magic, 42)
    port = Keyword.get(opts, :port, 0)
    host = Keyword.get(opts, :host, {127, 0, 0, 1})
    versions = Keyword.get(opts, :versions, [14, 15])
    provider_pid = self()

    {:ok, server} =
      N2NServer.start_link(
        host: host,
        port: port,
        network_magic: magic,
        versions: versions,
        max_per_ip: 64,
        max_per_subnet: 64,
        hard_limit: 128,
        soft_limit: 96,
        peer_sharing: 0,
        idle_timeout_ms: 120_000,
        chain_provider: {__MODULE__, provider_pid},
        mempool_provider: {__MODULE__.NoopMempool, nil},
        on_peer_disconnect: fn _ip, reason ->
          send(provider_pid, {:peer_disconnect, reason})
        end
      )

    actual_port = N2NServer.port(server)
    init_blocks = Keyword.get(opts, :blocks, [])

    state = %{
      server: server,
      port: actual_port,
      chain: [],
      chain_index: %{},
      blocks_by_point: %{},
      hash_to_point: %{},
      subscribers: %{},
      disconnect_reasons: [],
      fault_mode: :none
    }

    {:ok, apply_chain(state, init_blocks)}
  end

  @impl true
  def terminate(_reason, state) do
    if is_pid(state.server) and Process.alive?(state.server) do
      GenServer.stop(state.server, :normal, 2_000)
    end

    :ok
  end

  @impl true
  def handle_call(:port, _from, state), do: {:reply, state.port, state}

  def handle_call(:stats, _from, state) do
    srv_stats = N2NServer.stats(state.server)

    {:reply,
     Map.merge(srv_stats, %{
       tip: current_tip(state.chain),
       chain_len: length(state.chain),
       subscribers: map_size(state.subscribers),
       disconnect_reasons: state.disconnect_reasons
     }), state}
  end

  def handle_call({:set_chain, blocks}, _from, state) do
    next = apply_chain(state, blocks)
    broadcast_update(next)
    {:reply, :ok, next}
  end

  def handle_call({:append_block, block}, _from, state) do
    next = apply_chain(state, state.chain ++ [block])
    broadcast_update(next)
    {:reply, :ok, next}
  end

  def handle_call({:set_fault_mode, mode}, _from, state) do
    {:reply, :ok, %{state | fault_mode: mode}}
  end

  def handle_call({:subscribe, sub_pid}, _from, state) do
    if Map.has_key?(state.subscribers, sub_pid) do
      {:reply, :ok, state}
    else
      ref = Process.monitor(sub_pid)
      {:reply, :ok, %{state | subscribers: Map.put(state.subscribers, sub_pid, ref)}}
    end
  end

  def handle_call({:unsubscribe, sub_pid}, _from, state) do
    case Map.pop(state.subscribers, sub_pid) do
      {nil, subs} ->
        {:reply, :ok, %{state | subscribers: subs}}

      {ref, subs} ->
        Process.demonitor(ref, [:flush])
        {:reply, :ok, %{state | subscribers: subs}}
    end
  end

  def handle_call(:tip, _from, state) do
    {:reply, {:ok, current_tip(state.chain)}, state}
  end

  def handle_call({:find_intersect, points}, _from, state) do
    tip = current_tip(state.chain)

    found =
      Enum.find(points, fn
        :origin -> true
        {slot, hash} -> Map.has_key?(state.chain_index, {slot, hash})
        _ -> false
      end)

    case found do
      nil -> {:reply, {:not_found, tip}, state}
      pt -> {:reply, {:found, pt, tip}, state}
    end
  end

  def handle_call({:next_after, cursor, mode}, _from, state) do
    tip = current_tip(state.chain)

    reply =
      case cursor do
        :origin ->
          case state.chain do
            [] ->
              :at_tip

            [first | _] ->
              {:roll_forward, item_for_mode(first, mode), block_point(first), tip}
          end

        {slot, hash} = pt ->
          case Map.get(state.chain_index, pt) do
            nil ->
              rollback_pt = find_ancestor_on_chain(state, {slot, hash})
              {:roll_backward, rollback_pt, tip}

            ix ->
              case Enum.at(state.chain, ix + 1) do
                nil ->
                  :at_tip

                nxt ->
                  {:roll_forward, item_for_mode(nxt, mode), block_point(nxt), tip}
              end
          end
      end

    {:reply, reply, state}
  end

  def handle_call({:get_block_range_points, from_pt, to_pt}, _from, state) do
    reply =
      case state.fault_mode do
        :drop_range ->
          :not_found

        :truncate_one ->
          case resolve_range_points(state, from_pt, to_pt) do
            {:ok, [first, _second | _]} -> {:ok, [first, :missing_fault_pt]}
            other -> other
          end

        _ ->
          resolve_range_points(state, from_pt, to_pt)
      end

    {:reply, reply, state}
  end

  def handle_call({:get_block_by_point, :missing_fault_pt}, _from, state) do
    {:reply, :not_found, state}
  end

  def handle_call({:get_block_by_point, pt}, _from, state) do
    case Map.get(state.blocks_by_point, pt) do
      nil -> {:reply, :not_found, state}
      entry -> {:reply, {:ok, entry.raw_wrapped}, state}
    end
  end

  def handle_call({:get_block_range, from_pt, to_pt}, _from, state) do
    case resolve_range_points(state, from_pt, to_pt) do
      :not_found ->
        {:reply, :not_found, state}

      {:ok, pts} ->
        raws = Enum.map(pts, fn pt -> Map.fetch!(state.blocks_by_point, pt).raw_wrapped end)
        {:reply, {:ok, raws}, state}
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    case Map.get(state.subscribers, pid) do
      ^ref -> {:noreply, %{state | subscribers: Map.delete(state.subscribers, pid)}}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:peer_disconnect, reason}, state) do
    next_reasons = Enum.take([reason | state.disconnect_reasons], 20)
    {:noreply, %{state | disconnect_reasons: next_reasons}}
  end

  def handle_info({:EXIT, _pid, _reason}, state) do
    {:noreply, state}
  end

  defp apply_chain(state, blocks) do
    chain_index =
      blocks
      |> Enum.with_index()
      |> Map.new(fn {b, ix} -> {block_point(b), ix} end)

    {blocks_by_point, hash_to_point} =
      Enum.reduce(blocks, {state.blocks_by_point, state.hash_to_point}, fn b, {by_pt, by_h} ->
        pt = block_point(b)
        {Map.put(by_pt, pt, b), Map.put(by_h, b.hash, pt)}
      end)

    %{
      state
      | chain: blocks,
        chain_index: chain_index,
        blocks_by_point: blocks_by_point,
        hash_to_point: hash_to_point
    }
  end

  defp broadcast_update(state) do
    tip = current_tip(state.chain)

    Enum.each(Map.keys(state.subscribers), fn sub_pid ->
      send(sub_pid, {:chain_update, tip})
    end)
  end

  defp current_tip([]), do: %{point: :origin, block_no: 0}

  defp current_tip(blocks) do
    last = List.last(blocks)
    %{point: block_point(last), block_no: last.block_no}
  end

  defp block_point(b), do: {b.slot, b.hash}

  defp item_for_mode(b, :blocks), do: %{raw_wrapped: b.raw_wrapped}
  defp item_for_mode(b, :headers), do: %{era_tag: Map.get(b, :era_tag, 6), raw: b.raw_header}

  defp find_ancestor_on_chain(state, pt) do
    case Map.get(state.blocks_by_point, pt) do
      nil ->
        :origin

      %{prev_hash: nil} ->
        :origin

      %{prev_hash: prev_hash} ->
        case Map.get(state.hash_to_point, prev_hash) do
          nil ->
            :origin

          prev_pt ->
            if Map.has_key?(state.chain_index, prev_pt),
              do: prev_pt,
              else: find_ancestor_on_chain(state, prev_pt)
        end
    end
  end

  defp resolve_range_points(state, from_pt, to_pt) do
    cond do
      from_pt == to_pt and Map.has_key?(state.blocks_by_point, from_pt) ->
        {:ok, [from_pt]}

      Map.has_key?(state.chain_index, from_pt) and Map.has_key?(state.chain_index, to_pt) ->
        from_ix = Map.fetch!(state.chain_index, from_pt)
        to_ix = Map.fetch!(state.chain_index, to_pt)

        if from_ix <= to_ix do
          pts =
            state.chain
            |> Enum.slice(from_ix, to_ix - from_ix + 1)
            |> Enum.map(&block_point/1)

          {:ok, pts}
        else
          :not_found
        end

      true ->
        walk_range_backwards(state, to_pt, from_pt, [])
    end
  end

  defp walk_range_backwards(state, cur_pt, from_pt, acc) do
    case Map.get(state.blocks_by_point, cur_pt) do
      nil ->
        :not_found

      entry when cur_pt == from_pt ->
        _ = entry
        {:ok, [cur_pt | acc]}

      %{prev_hash: nil} ->
        :not_found

      %{prev_hash: prev_hash} ->
        case Map.get(state.hash_to_point, prev_hash) do
          nil -> :not_found
          prev_pt -> walk_range_backwards(state, prev_pt, from_pt, [cur_pt | acc])
        end
    end
  end
end
