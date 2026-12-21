defmodule Consensus.Genesis do
  alias Consensus.SlotClock

  @default_caught_up_margin_slots 1_000
  @default_fall_behind_margin_slots 3_000
  @default_lop_max_tokens 1_000
  @default_lop_drain_per_sec 10
  @default_lop_token_per_header 25
  @max_peer_chain_headers 16_384

  defstruct gsm_state: :catching_up,
            caught_up_margin_slots: @default_caught_up_margin_slots,
            fall_behind_margin_slots: @default_fall_behind_margin_slots,
            sgen_window_slots: 129_600,
            peer_tips: %{},
            peer_chains: %{},
            pair_forks: %{},
            peer_buckets: %{},
            gdd_cache_fork: nil,
            gdd_window_counts: %{},
            lop_max_tokens: @default_lop_max_tokens,
            lop_drain_per_sec: @default_lop_drain_per_sec,
            lop_token_per_header: @default_lop_token_per_header

  @type t :: %__MODULE__{}

  @spec new(SlotClock.t(), keyword()) :: t()
  def new(%SlotClock{} = clock, opts \\ []) when is_list(opts) do
    {f_num, f_den} = clock.active_slot_coeff
    sgen = div(3 * clock.security_param * f_den, f_num)

    caught_up_margin =
      Keyword.get(opts, :caught_up_margin_slots, @default_caught_up_margin_slots)

    fall_behind_margin =
      max(
        Keyword.get(opts, :fall_behind_margin_slots, @default_fall_behind_margin_slots),
        caught_up_margin
      )

    %__MODULE__{
      gsm_state: Keyword.get(opts, :gsm_state, :catching_up),
      caught_up_margin_slots: caught_up_margin,
      fall_behind_margin_slots: fall_behind_margin,
      sgen_window_slots: Keyword.get(opts, :sgen_window_slots, sgen),
      lop_max_tokens: Keyword.get(opts, :lop_max_tokens, @default_lop_max_tokens),
      lop_drain_per_sec: Keyword.get(opts, :lop_drain_per_sec, @default_lop_drain_per_sec),
      lop_token_per_header:
        Keyword.get(opts, :lop_token_per_header, @default_lop_token_per_header)
    }
  end

  @spec update_gsm(t(), non_neg_integer(), non_neg_integer()) ::
          {t(), :unchanged | {:transition, :caught_up | :catching_up}}
  def update_gsm(%__MODULE__{} = g, tip_slot, now_slot)
      when is_integer(tip_slot) and is_integer(now_slot) do
    lag = max(now_slot - tip_slot, 0)

    next_state =
      cond do
        g.gsm_state == :catching_up and lag <= g.caught_up_margin_slots -> :caught_up
        g.gsm_state == :caught_up and lag > g.fall_behind_margin_slots -> :catching_up
        true -> g.gsm_state
      end

    if next_state == g.gsm_state do
      {g, :unchanged}
    else
      {%{g | gsm_state: next_state}, {:transition, next_state}}
    end
  end

  @spec touch_peer(t(), term(), integer()) :: t()
  def touch_peer(%__MODULE__{} = g, peer_id, now_ms) do
    bucket =
      Map.get(g.peer_buckets, peer_id) ||
        %{tokens: g.lop_max_tokens, tokens_milli: g.lop_max_tokens * 1_000, last_ms: now_ms}

    %{g | peer_buckets: Map.put(g.peer_buckets, peer_id, bucket)}
  end

  @spec record_peer_header(t(), term(), map(), integer()) :: t()
  def record_peer_header(
        %__MODULE__{} = g,
        peer_id,
        %{slot: slot, block_no: bno, hash: hash} = hdr,
        now_ms
      ) do
    tip_entry = %{
      slot: slot,
      block_no: bno,
      hash: hash,
      prev_hash: Map.get(hdr, :prev_hash),
      last_header_ms: now_ms
    }

    prev_tip = Map.get(g.peer_tips, peer_id)
    advances? = prev_tip == nil or slot > prev_tip.slot or bno > prev_tip.block_no
    drained = drain_bucket(Map.get(g.peer_buckets, peer_id), g, now_ms)

    credited_milli =
      if advances? do
        min(drained.tokens_milli + g.lop_token_per_header * 1_000, g.lop_max_tokens * 1_000)
      else
        drained.tokens_milli
      end

    max_len = max(@max_peer_chain_headers, g.sgen_window_slots + 2_048)

    prev_chain = Map.get(g.peer_chains, peer_id, empty_chain())
    next_chain = append_bounded_header(prev_chain, tip_entry, max_len)
    changed? = next_chain != prev_chain
    trimmed? = changed? and prev_chain.count == max_len

    bucket = %{tokens: div(credited_milli, 1_000), tokens_milli: credited_milli, last_ms: now_ms}

    next_chains =
      if changed?, do: Map.put(g.peer_chains, peer_id, next_chain), else: g.peer_chains

    next_pair_forks =
      if changed? do
        update_pair_forks_for_peer(
          g.pair_forks,
          next_chains,
          peer_id,
          {:append, prev_tip, tip_entry, trimmed?}
        )
      else
        g.pair_forks
      end

    next_gdd_counts =
      update_gdd_count_on_append(
        g.gdd_window_counts,
        g.gdd_cache_fork,
        peer_id,
        tip_entry.slot,
        changed?,
        trimmed?
      )

    next_tips =
      if advances? or prev_tip == nil do
        Map.put(g.peer_tips, peer_id, tip_entry)
      else
        g.peer_tips
      end

    %{
      g
      | peer_tips: next_tips,
        peer_chains: next_chains,
        pair_forks: next_pair_forks,
        gdd_window_counts: next_gdd_counts,
        peer_buckets: Map.put(g.peer_buckets, peer_id, bucket)
    }
  end

  @spec record_peer_rollback(t(), term(), :origin | {non_neg_integer(), binary()}) :: t()
  def record_peer_rollback(%__MODULE__{} = g, peer_id, :origin) do
    next_chains = Map.delete(g.peer_chains, peer_id)

    %{
      g
      | peer_tips: Map.delete(g.peer_tips, peer_id),
        peer_chains: next_chains,
        pair_forks: delete_pair_forks_for_peer(g.pair_forks, peer_id),
        gdd_window_counts: Map.delete(g.gdd_window_counts, peer_id)
    }
  end

  def record_peer_rollback(%__MODULE__{} = g, peer_id, {rb_slot, rb_hash})
      when is_integer(rb_slot) and is_binary(rb_hash) do
    chain = Map.get(g.peer_chains, peer_id, empty_chain())
    next_chain = rollback_chain(chain, rb_slot, rb_hash)

    case chain_tip(next_chain) do
      nil ->
        %{
          g
          | peer_tips: Map.delete(g.peer_tips, peer_id),
            peer_chains: Map.delete(g.peer_chains, peer_id),
            pair_forks: delete_pair_forks_for_peer(g.pair_forks, peer_id),
            gdd_window_counts: Map.delete(g.gdd_window_counts, peer_id)
        }

      last_entry ->
        next_chains = Map.put(g.peer_chains, peer_id, next_chain)

        %{
          g
          | peer_tips: Map.put(g.peer_tips, peer_id, last_entry),
            peer_chains: next_chains,
            pair_forks: update_pair_forks_for_peer(g.pair_forks, next_chains, peer_id, :rebuild),
            gdd_window_counts: Map.delete(g.gdd_window_counts, peer_id)
        }
    end
  end

  @spec diverged?(t()) :: boolean()
  def diverged?(%__MODULE__{} = g) do
    match?({:fork, _, _, _}, analyze_peer_forks(g))
  end

  @spec reset_peers(t()) :: t()
  def reset_peers(%__MODULE__{} = g) do
    %{
      g
      | peer_tips: %{},
        peer_chains: %{},
        pair_forks: %{},
        peer_buckets: %{},
        gdd_cache_fork: nil,
        gdd_window_counts: %{}
    }
  end

  @spec pause_peer_lop(t(), term(), integer()) :: t()
  def pause_peer_lop(%__MODULE__{} = g, peer_id, now_ms) do
    case Map.get(g.peer_buckets, peer_id) do
      nil ->
        g

      bucket ->
        %{g | peer_buckets: Map.put(g.peer_buckets, peer_id, %{bucket | last_ms: now_ms})}
    end
  end

  @spec remove_peer(t(), term()) :: t()
  def remove_peer(%__MODULE__{} = g, peer_id) do
    %{
      g
      | peer_tips: Map.delete(g.peer_tips, peer_id),
        peer_chains: Map.delete(g.peer_chains, peer_id),
        pair_forks: delete_pair_forks_for_peer(g.pair_forks, peer_id),
        gdd_window_counts: Map.delete(g.gdd_window_counts, peer_id),
        peer_buckets: Map.delete(g.peer_buckets, peer_id)
    }
  end

  @spec loe_anchor_slot(t()) :: non_neg_integer() | nil
  def loe_anchor_slot(%__MODULE__{gsm_state: :caught_up}), do: nil

  def loe_anchor_slot(%__MODULE__{gsm_state: :catching_up, peer_tips: tips})
      when map_size(tips) == 0,
      do: nil

  def loe_anchor_slot(%__MODULE__{gsm_state: :catching_up, peer_tips: tips} = g) do
    case analyze_peer_forks(g) do
      {:fork, fork_slot, _chains, _boundary_peers} ->
        fork_slot

      :aligned ->
        tips
        |> Map.values()
        |> Enum.map(& &1.slot)
        |> Enum.min()
    end
  end

  @spec evaluate_gdd_cached(t()) :: {t(), :ok | {:disconnect, [term()]}}
  def evaluate_gdd_cached(%__MODULE__{gsm_state: :caught_up} = g), do: {g, :ok}

  def evaluate_gdd_cached(%__MODULE__{peer_chains: chains} = g) when map_size(chains) < 2,
    do: {g, :ok}

  def evaluate_gdd_cached(%__MODULE__{} = g) do
    case analyze_peer_forks(g) do
      {:fork, fork_slot, chains, boundary_peers} ->
        window_end = fork_slot + g.sgen_window_slots

        ready_chains =
          Enum.filter(chains, fn {peer, %{min_slot: min_slot} = chain} ->
            case chain_tip(chain) do
              %{slot: tip_slot} ->
                tip_slot >= window_end and is_integer(min_slot) and
                  (min_slot <= fork_slot or MapSet.member?(boundary_peers, peer) or
                     (MapSet.size(boundary_peers) > 0 and min_slot <= fork_slot + 1))

              nil ->
                false
            end
          end)

        if length(ready_chains) < 2 do
          {g, :ok}
        else
          fork_key = {fork_slot, window_end}
          base_counts = if g.gdd_cache_fork == fork_key, do: g.gdd_window_counts, else: %{}

          {next_counts, peer_densities} =
            Enum.reduce(ready_chains, {base_counts, %{}}, fn {peer, chain}, {c_acc, d_acc} ->
              {count, next_c} =
                case Map.fetch(c_acc, peer) do
                  {:ok, cached} ->
                    {cached, c_acc}

                  :error ->
                    computed = count_in_window_r(chain.queue, fork_slot, window_end, 0)
                    {computed, Map.put(c_acc, peer, computed)}
                end

              {next_c, Map.put(d_acc, peer, %{fork_slot: fork_slot, blocks_in_window: count})}
            end)

          next_g = %{g | gdd_cache_fork: fork_key, gdd_window_counts: next_counts}
          {next_g, evaluate_gdd(next_g, peer_densities)}
        end

      :aligned ->
        next_g =
          if g.gdd_cache_fork == nil and map_size(g.gdd_window_counts) == 0 do
            g
          else
            %{g | gdd_cache_fork: nil, gdd_window_counts: %{}}
          end

        {next_g, :ok}
    end
  end

  @spec evaluate_gdd(t()) :: :ok | {:disconnect, [term()]}
  def evaluate_gdd(%__MODULE__{} = g) do
    g |> evaluate_gdd_cached() |> elem(1)
  end

  @spec evaluate_gdd(t(), %{
          term() => %{fork_slot: non_neg_integer(), blocks_in_window: non_neg_integer()}
        }) ::
          :ok | {:disconnect, [term()]}
  def evaluate_gdd(%__MODULE__{} = _g, peer_chains) when map_size(peer_chains) < 2, do: :ok

  def evaluate_gdd(%__MODULE__{}, peer_chains) do
    max_density =
      peer_chains
      |> Map.values()
      |> Enum.map(& &1.blocks_in_window)
      |> Enum.max()

    losers =
      peer_chains
      |> Enum.filter(fn {_peer, info} -> info.blocks_in_window < max_density end)
      |> Enum.map(&elem(&1, 0))
      |> Enum.sort()

    if losers == [], do: :ok, else: {:disconnect, losers}
  end

  @spec evaluate_lop(t(), integer()) :: {t(), [term()]}
  def evaluate_lop(%__MODULE__{gsm_state: :caught_up} = g, _now_ms), do: {g, []}

  def evaluate_lop(%__MODULE__{gsm_state: :catching_up} = g, now_ms) do
    {next_buckets, stalled} =
      Enum.reduce(g.peer_buckets, {%{}, []}, fn {peer_id, bucket}, {b_acc, s_acc} ->
        drained = drain_bucket(bucket, g, now_ms)

        if drained.tokens_milli <= 0 do
          {Map.put(b_acc, peer_id, %{drained | tokens: 0, tokens_milli: 0}), [peer_id | s_acc]}
        else
          {Map.put(b_acc, peer_id, drained), s_acc}
        end
      end)

    {%{g | peer_buckets: next_buckets}, Enum.reverse(stalled)}
  end

  defp drain_bucket(nil, g, now_ms) do
    %{tokens: g.lop_max_tokens, tokens_milli: g.lop_max_tokens * 1_000, last_ms: now_ms}
  end

  defp drain_bucket(%{tokens_milli: tokens_milli, last_ms: last_ms}, g, now_ms) do
    elapsed_ms = max(now_ms - last_ms, 0)
    remaining_milli = max(tokens_milli - elapsed_ms * g.lop_drain_per_sec, 0)
    %{tokens: div(remaining_milli, 1_000), tokens_milli: remaining_milli, last_ms: now_ms}
  end

  defp drain_bucket(%{tokens: tokens, last_ms: last_ms}, g, now_ms) do
    drain_bucket(%{tokens_milli: tokens * 1_000, last_ms: last_ms}, g, now_ms)
  end

  defp empty_chain do
    %{
      queue: :queue.new(),
      hashes: MapSet.new(),
      by_prev: %{},
      oldest: nil,
      newest: nil,
      min_slot: nil,
      count: 0
    }
  end

  defp chain_tip(%{newest: newest}), do: newest

  defp append_bounded_header(%{newest: %{hash: h}} = chain, %{hash: h}, _max_len) do
    chain
  end

  defp append_bounded_header(chain, entry, max_len) do
    if MapSet.member?(chain.hashes, entry.hash) do
      chain
    else
      q1 = :queue.in(entry, chain.queue)
      hashes1 = MapSet.put(chain.hashes, entry.hash)

      by_prev1 =
        if is_binary(entry.prev_hash) do
          Map.put(chain.by_prev, entry.prev_hash, {entry.hash, entry.slot})
        else
          chain.by_prev
        end

      count1 = chain.count + 1

      if count1 > max_len do
        {{:value, dropped}, q2} = :queue.out(q1)
        hashes2 = MapSet.delete(hashes1, dropped.hash)

        by_prev2 =
          if is_binary(dropped.prev_hash) and
               Map.get(by_prev1, dropped.prev_hash) == {dropped.hash, dropped.slot} do
            Map.delete(by_prev1, dropped.prev_hash)
          else
            by_prev1
          end

        new_oldest =
          case :queue.peek(q2) do
            {:value, o} -> o
            :empty -> nil
          end

        %{
          queue: q2,
          hashes: hashes2,
          by_prev: by_prev2,
          oldest: new_oldest,
          newest: entry,
          min_slot: new_oldest && new_oldest.slot,
          count: max_len
        }
      else
        oldest = chain.oldest || entry

        %{
          queue: q1,
          hashes: hashes1,
          by_prev: by_prev1,
          oldest: oldest,
          newest: entry,
          min_slot: oldest.slot,
          count: count1
        }
      end
    end
  end

  defp rollback_chain(%{count: 0} = chain, _rb_slot, _rb_hash), do: chain

  defp rollback_chain(chain, rb_slot, rb_hash) do
    case :queue.peek_r(chain.queue) do
      :empty ->
        empty_chain()

      {:value, entry} ->
        if entry.slot < rb_slot or (entry.slot == rb_slot and entry.hash == rb_hash) do
          chain
        else
          {{:value, dropped}, q2} = :queue.out_r(chain.queue)
          hashes2 = MapSet.delete(chain.hashes, dropped.hash)

          by_prev2 =
            if is_binary(dropped.prev_hash) and
                 Map.get(chain.by_prev, dropped.prev_hash) == {dropped.hash, dropped.slot} do
              Map.delete(chain.by_prev, dropped.prev_hash)
            else
              chain.by_prev
            end

          new_newest =
            case :queue.peek_r(q2) do
              {:value, n} -> n
              :empty -> nil
            end

          new_oldest = if new_newest == nil, do: nil, else: chain.oldest

          rollback_chain(
            %{
              queue: q2,
              hashes: hashes2,
              by_prev: by_prev2,
              oldest: new_oldest,
              newest: new_newest,
              min_slot: new_oldest && new_oldest.slot,
              count: chain.count - 1
            },
            rb_slot,
            rb_hash
          )
        end
    end
  end

  defp count_in_window_r(queue, fork_slot, window_end, acc) do
    case :queue.out_r(queue) do
      {:empty, _} ->
        acc

      {{:value, entry}, rest} ->
        if entry.slot > fork_slot do
          next_acc = if entry.slot <= window_end, do: acc + 1, else: acc
          count_in_window_r(rest, fork_slot, window_end, next_acc)
        else
          acc
        end
    end
  end

  defp pair_key(p_a, p_b) when p_a <= p_b, do: {p_a, p_b}
  defp pair_key(p_a, p_b), do: {p_b, p_a}

  defp delete_pair_forks_for_peer(pair_forks, peer_id) do
    Enum.reduce(pair_forks, %{}, fn
      {{p_a, p_b}, _}, acc when p_a == peer_id or p_b == peer_id -> acc
      {k, v}, acc -> Map.put(acc, k, v)
    end)
  end

  defp update_gdd_count_on_append(counts, _cache_fork, _peer_id, _slot, false, _trimmed?),
    do: counts

  defp update_gdd_count_on_append(counts, _cache_fork, peer_id, _slot, true, true),
    do: Map.delete(counts, peer_id)

  defp update_gdd_count_on_append(counts, {fork_slot, window_end}, peer_id, slot, true, false) do
    case Map.fetch(counts, peer_id) do
      {:ok, count} when slot > fork_slot and slot <= window_end ->
        Map.put(counts, peer_id, count + 1)

      _ ->
        counts
    end
  end

  defp update_gdd_count_on_append(counts, _cache_fork, _peer_id, _slot, true, false), do: counts

  defp update_pair_forks_for_peer(pair_forks, chains, peer_id, mode) do
    case Map.get(chains, peer_id) do
      %{count: c} = chain when c > 0 ->
        Enum.reduce(chains, pair_forks, fn
          {^peer_id, _}, acc ->
            acc

          {other_id, %{count: oc} = other_chain}, acc when oc > 0 ->
            key = pair_key(peer_id, other_id)

            val =
              if pair_diverged?(chain, other_chain) do
                pair_fork_info_incremental(
                  acc,
                  key,
                  {peer_id, chain},
                  {other_id, other_chain},
                  mode
                )
              else
                nil
              end

            if val == nil, do: Map.delete(acc, key), else: Map.put(acc, key, val)

          {other_id, _}, acc ->
            Map.delete(acc, pair_key(peer_id, other_id))
        end)

      _ ->
        delete_pair_forks_for_peer(pair_forks, peer_id)
    end
  end

  defp pair_fork_info_incremental(
         pair_forks,
         key,
         {peer_id, chain},
         {other_id, other_chain},
         {:append, prev_tip, tip_entry, trimmed?}
       ) do
    case Map.get(pair_forks, key) do
      {fork_slot, _peers} = existing
      when not trimmed? and (chain.min_slot == nil or chain.min_slot <= fork_slot) and
             (other_chain.min_slot == nil or other_chain.min_slot <= fork_slot) ->
        existing

      nil
      when not trimmed? and prev_tip != nil and chain.newest.slot <= other_chain.newest.slot and
             tip_entry.slot >= prev_tip.slot and is_binary(tip_entry.prev_hash) and
             tip_entry.prev_hash == prev_tip.hash ->
        if MapSet.member?(other_chain.hashes, tip_entry.prev_hash) do
          {prev_tip.slot, MapSet.new()}
        else
          pair_fork_info({peer_id, chain}, {other_id, other_chain})
        end

      _ ->
        pair_fork_info({peer_id, chain}, {other_id, other_chain})
    end
  end

  defp pair_fork_info_incremental(_pair_forks, _key, pair_a, pair_b, _mode) do
    pair_fork_info(pair_a, pair_b)
  end

  defp analyze_peer_forks(%__MODULE__{pair_forks: pf}) when map_size(pf) == 0, do: :aligned

  defp analyze_peer_forks(%__MODULE__{peer_chains: chains}) when map_size(chains) < 2,
    do: :aligned

  defp analyze_peer_forks(%__MODULE__{peer_chains: chains, pair_forks: pair_forks}) do
    non_empty = Enum.filter(chains, fn {_p, %{count: count}} -> count > 0 end)

    if length(non_empty) < 2 or single_header_per_peer_without_prev?(non_empty) do
      :aligned
    else
      case Map.values(pair_forks) do
        [] ->
          :aligned

        fork_infos ->
          min_fork_slot = fork_infos |> Enum.map(&elem(&1, 0)) |> Enum.min()

          boundary_peers =
            fork_infos
            |> Enum.filter(fn {slot, _peers} -> slot == min_fork_slot end)
            |> Enum.reduce(MapSet.new(), fn {_slot, peers}, acc -> MapSet.union(acc, peers) end)

          {:fork, min_fork_slot, non_empty, boundary_peers}
      end
    end
  end

  defp single_header_per_peer_without_prev?(peer_chains) do
    Enum.all?(peer_chains, fn
      {_p, %{count: 1, newest: %{prev_hash: nil}}} -> true
      _ -> false
    end)
  end

  defp pair_diverged?(c_a, c_b) do
    {earlier, tip_e, later} = order_chains_by_tip(c_a, c_b)

    cond do
      tip_e.slot >= later.min_slot ->
        not MapSet.member?(later.hashes, tip_e.hash)

      is_binary(later.oldest.prev_hash) ->
        case Map.get(earlier.by_prev, later.oldest.prev_hash) do
          {h_e, _slot_e} when h_e != later.oldest.hash -> true
          _ -> false
        end

      true ->
        false
    end
  end

  defp order_chains_by_tip(%{newest: tip_a} = c_a, %{newest: tip_b} = c_b) do
    if tip_a.slot <= tip_b.slot do
      {c_a, tip_a, c_b}
    else
      {c_b, tip_b, c_a}
    end
  end

  defp pair_fork_info({p_a, c_a}, {p_b, c_b}) do
    case find_common_hash_r(c_a.queue, c_b.hashes) do
      %{slot: slot} ->
        {slot, MapSet.new()}

      nil ->
        {{p_e, earlier}, {p_l, later}} =
          if c_a.newest.slot <= c_b.newest.slot do
            {{p_a, c_a}, {p_b, c_b}}
          else
            {{p_b, c_b}, {p_a, c_a}}
          end

        case is_binary(later.oldest.prev_hash) and
               Map.get(earlier.by_prev, later.oldest.prev_hash) do
          {_h_e, slot_e} ->
            {max(min(slot_e, later.oldest.slot) - 1, 0), MapSet.new([p_e, p_l])}

          _ ->
            boundary_slot = max(min(c_a.min_slot, c_b.min_slot) - 1, 0)

            eligible =
              [{p_a, c_a}, {p_b, c_b}]
              |> Enum.filter(fn {_p, c} -> c.min_slot <= boundary_slot + 1 end)
              |> Enum.map(&elem(&1, 0))
              |> MapSet.new()

            {boundary_slot, eligible}
        end
    end
  end

  defp find_common_hash_r(queue, other_hashes) do
    case :queue.out_r(queue) do
      {:empty, _} ->
        nil

      {{:value, entry}, rest} ->
        if MapSet.member?(other_hashes, entry.hash) do
          entry
        else
          find_common_hash_r(rest, other_hashes)
        end
    end
  end
end
