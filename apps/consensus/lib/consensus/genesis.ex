defmodule Consensus.Genesis do
  alias Consensus.SlotClock

  @default_caught_up_margin_slots 1_000
  @default_fall_behind_margin_slots 3_000
  @default_lop_max_tokens 1_000.0
  @default_lop_drain_per_sec 10.0
  @default_lop_token_per_header 25.0

  defstruct gsm_state: :catching_up,
            caught_up_margin_slots: @default_caught_up_margin_slots,
            fall_behind_margin_slots: @default_fall_behind_margin_slots,
            sgen_window_slots: 129_600,
            peer_tips: %{},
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
      lop_max_tokens: Keyword.get(opts, :lop_max_tokens, @default_lop_max_tokens) * 1.0,
      lop_drain_per_sec: Keyword.get(opts, :lop_drain_per_sec, @default_lop_drain_per_sec) * 1.0,
      lop_token_per_header:
        Keyword.get(opts, :lop_token_per_header, @default_lop_token_per_header) * 1.0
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

  @spec record_peer_header(t(), term(), map(), integer()) :: t()
  def record_peer_header(%__MODULE__{} = g, peer_id, %{slot: slot, block_no: bno, hash: hash}, now_ms) do
    tip_entry = %{
      slot: slot,
      block_no: bno,
      hash: hash,
      last_header_ms: now_ms
    }

    drained = drain_bucket(Map.get(g.peer_buckets, peer_id), g, now_ms)
    credited = min(drained.tokens + g.lop_token_per_header, g.lop_max_tokens)

    %{
      g
      | peer_tips: Map.put(g.peer_tips, peer_id, tip_entry),
        peer_buckets: Map.put(g.peer_buckets, peer_id, %{tokens: credited, last_ms: now_ms})
    }
  end

  @spec remove_peer(t(), term()) :: t()
  def remove_peer(%__MODULE__{} = g, peer_id) do
    %{
      g
      | peer_tips: Map.delete(g.peer_tips, peer_id),
        peer_buckets: Map.delete(g.peer_buckets, peer_id)
    }
  end

  @spec loe_anchor_slot(t()) :: non_neg_integer() | nil
  def loe_anchor_slot(%__MODULE__{gsm_state: :caught_up}), do: nil

  def loe_anchor_slot(%__MODULE__{gsm_state: :catching_up, peer_tips: tips})
      when map_size(tips) == 0,
      do: nil

  def loe_anchor_slot(%__MODULE__{gsm_state: :catching_up, peer_tips: tips}) do
    tips
    |> Map.values()
    |> Enum.map(& &1.slot)
    |> Enum.min()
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

        if drained.tokens <= 0.0 do
          {Map.put(b_acc, peer_id, %{drained | tokens: 0.0}), [peer_id | s_acc]}
        else
          {Map.put(b_acc, peer_id, drained), s_acc}
        end
      end)

    {%{g | peer_buckets: next_buckets}, Enum.reverse(stalled)}
  end

  defp drain_bucket(nil, g, now_ms) do
    %{tokens: g.lop_max_tokens, last_ms: now_ms}
  end

  defp drain_bucket(%{tokens: tokens, last_ms: last_ms}, g, now_ms) do
    elapsed_sec = max(now_ms - last_ms, 0) / 1000.0
    remaining = max(tokens - elapsed_sec * g.lop_drain_per_sec, 0.0)
    %{tokens: remaining, last_ms: now_ms}
  end
end
