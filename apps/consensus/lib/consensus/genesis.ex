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
            peer_buckets: %{},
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
      lop_token_per_header: Keyword.get(opts, :lop_token_per_header, @default_lop_token_per_header)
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

    drained = drain_bucket(Map.get(g.peer_buckets, peer_id), g, now_ms)
    credited_milli = min(drained.tokens_milli + g.lop_token_per_header * 1_000, g.lop_max_tokens * 1_000)
    max_len = max(@max_peer_chain_headers, g.sgen_window_slots + 2_048)

    next_chain =
      g.peer_chains
      |> Map.get(peer_id, empty_chain())
      |> append_bounded_header(tip_entry, max_len)

    bucket = %{tokens: div(credited_milli, 1_000), tokens_milli: credited_milli, last_ms: now_ms}

    %{
      g
      | peer_tips: Map.put(g.peer_tips, peer_id, tip_entry),
        peer_chains: Map.put(g.peer_chains, peer_id, next_chain),
        peer_buckets: Map.put(g.peer_buckets, peer_id, bucket)
    }
  end

  @spec record_peer_rollback(t(), term(), :origin | {non_neg_integer(), binary()}) :: t()
  def record_peer_rollback(%__MODULE__{} = g, peer_id, :origin) do
    %{
      g
      | peer_tips: Map.delete(g.peer_tips, peer_id),
        peer_chains: Map.delete(g.peer_chains, peer_id)
    }
  end

  def record_peer_rollback(%__MODULE__{} = g, peer_id, {rb_slot, rb_hash})
      when is_integer(rb_slot) and is_binary(rb_hash) do
    kept_rev =
      g.peer_chains
      |> Map.get(peer_id, empty_chain())
      |> Map.fetch!(:entries_rev)
      |> Enum.drop_while(fn entry ->
        not (entry.slot < rb_slot or (entry.slot == rb_slot and entry.hash == rb_hash))
      end)

    case kept_rev do
      [] ->
        %{
          g
          | peer_tips: Map.delete(g.peer_tips, peer_id),
            peer_chains: Map.delete(g.peer_chains, peer_id)
        }

      [last_entry | _] ->
        next_chain = build_chain(kept_rev)

        %{
          g
          | peer_tips: Map.put(g.peer_tips, peer_id, last_entry),
            peer_chains: Map.put(g.peer_chains, peer_id, next_chain)
        }
    end
  end

  @spec diverged?(t()) :: boolean()
  def diverged?(%__MODULE__{} = g) do
    match?({:fork, _, _, _}, analyze_peer_forks(g))
  end

  @spec reset_peers(t()) :: t()
  def reset_peers(%__MODULE__{} = g) do
    %{g | peer_tips: %{}, peer_chains: %{}, peer_buckets: %{}}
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

  @spec evaluate_gdd(t()) :: :ok | {:disconnect, [term()]}
  def evaluate_gdd(%__MODULE__{gsm_state: :caught_up}), do: :ok

  def evaluate_gdd(%__MODULE__{peer_chains: chains}) when map_size(chains) < 2, do: :ok

  def evaluate_gdd(%__MODULE__{} = g) do
    case analyze_peer_forks(g) do
      {:fork, fork_slot, chains, boundary_peers} ->
        window_end = fork_slot + g.sgen_window_slots

        ready_chains =
          Enum.filter(chains, fn {peer, %{entries_rev: rev, min_slot: min_slot}} ->
            case rev do
              [%{slot: tip_slot} | _] ->
                tip_slot >= window_end and
                  ((is_integer(min_slot) and min_slot <= fork_slot) or
                     MapSet.member?(boundary_peers, peer))

              _ ->
                false
            end
          end)

        if length(ready_chains) < 2 do
          :ok
        else
          peer_densities =
            Map.new(ready_chains, fn {peer, %{entries_rev: rev}} ->
              count =
                rev
                |> Enum.take_while(&(&1.slot > fork_slot))
                |> Enum.count(&(&1.slot <= window_end))

              {peer, %{fork_slot: fork_slot, blocks_in_window: count}}
            end)

          evaluate_gdd(g, peer_densities)
        end

      :aligned ->
        :ok
    end
  end

  @spec evaluate_gdd(t(), %{term() => %{fork_slot: non_neg_integer(), blocks_in_window: non_neg_integer()}}) ::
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
      entries_rev: [],
      hashes: MapSet.new(),
      by_prev: %{},
      oldest: nil,
      min_slot: nil,
      count: 0
    }
  end

  defp append_bounded_header(%{entries_rev: [%{hash: h} | _]} = chain, %{hash: h}, _max_len) do
    chain
  end

  defp append_bounded_header(
         %{
           entries_rev: rev,
           hashes: hashes,
           by_prev: by_prev,
           oldest: oldest,
           min_slot: min_slot,
           count: count
         },
         entry,
         max_len
       ) do
    next_rev = [entry | rev]
    next_count = count + 1

    if next_count > max_len do
      next_rev
      |> Enum.take(max_len)
      |> build_chain()
    else
      next_by_prev =
        if is_binary(entry.prev_hash) do
          Map.put(by_prev, entry.prev_hash, {entry.hash, entry.slot})
        else
          by_prev
        end

      %{
        entries_rev: next_rev,
        hashes: MapSet.put(hashes, entry.hash),
        by_prev: next_by_prev,
        oldest: oldest || entry,
        min_slot: min_slot || entry.slot,
        count: next_count
      }
    end
  end

  defp build_chain([]), do: empty_chain()

  defp build_chain(entries_rev) do
    oldest = List.last(entries_rev)

    by_prev =
      Enum.reduce(entries_rev, %{}, fn entry, acc ->
        if is_binary(entry.prev_hash) do
          Map.put(acc, entry.prev_hash, {entry.hash, entry.slot})
        else
          acc
        end
      end)

    %{
      entries_rev: entries_rev,
      hashes: MapSet.new(entries_rev, & &1.hash),
      by_prev: by_prev,
      oldest: oldest,
      min_slot: oldest.slot,
      count: length(entries_rev)
    }
  end

  defp analyze_peer_forks(%__MODULE__{peer_chains: chains}) when map_size(chains) < 2, do: :aligned

  defp analyze_peer_forks(%__MODULE__{peer_chains: chains}) do
    non_empty = Enum.filter(chains, fn {_p, %{count: count}} -> count > 0 end)

    if length(non_empty) < 2 or single_header_per_peer_without_prev?(non_empty) do
      :aligned
    else
      case diverging_pairs(non_empty) do
        [] ->
          :aligned

        pairs ->
          fork_infos = Enum.map(pairs, fn {pair_a, pair_b} -> pair_fork_info(pair_a, pair_b) end)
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
      {_p, %{entries_rev: [%{prev_hash: nil}]}} -> true
      _ -> false
    end)
  end

  defp diverging_pairs([]), do: []

  defp diverging_pairs([{p_a, c_a} | rest]) do
    found =
      for {p_b, c_b} <- rest, pair_diverged?(c_a, c_b) do
        {{p_a, c_a}, {p_b, c_b}}
      end

    found ++ diverging_pairs(rest)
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

  defp order_chains_by_tip(%{entries_rev: [tip_a | _]} = c_a, %{entries_rev: [tip_b | _]} = c_b) do
    if tip_a.slot <= tip_b.slot do
      {c_a, tip_a, c_b}
    else
      {c_b, tip_b, c_a}
    end
  end

  defp pair_fork_info({p_a, c_a}, {p_b, c_b}) do
    case Enum.find(c_a.entries_rev, fn e -> MapSet.member?(c_b.hashes, e.hash) end) do
      %{slot: slot} ->
        {slot, MapSet.new()}

      nil ->
        {{p_e, earlier}, {p_l, later}} =
          if hd(c_a.entries_rev).slot <= hd(c_b.entries_rev).slot do
            {{p_a, c_a}, {p_b, c_b}}
          else
            {{p_b, c_b}, {p_a, c_a}}
          end

        case is_binary(later.oldest.prev_hash) and Map.get(earlier.by_prev, later.oldest.prev_hash) do
          {_h_e, slot_e} ->
            {max(min(slot_e, later.oldest.slot) - 1, 0), MapSet.new([p_e, p_l])}

          _ ->
            {max(min(c_a.min_slot, c_b.min_slot) - 1, 0), MapSet.new([p_a, p_b])}
        end
    end
  end
end
