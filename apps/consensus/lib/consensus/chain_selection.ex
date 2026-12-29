defmodule Consensus.ChainSelection do
  alias Consensus.Praos.{HeaderValidator, State}
  alias Consensus.SlotClock
  alias Consensus.Tpraos.HeaderValidator, as: TpraosHeaderValidator

  @enforce_keys [:clock, :tip, :praos_state, :history, :history_hashes]
  defstruct [:clock, :tip, :praos_state, :history, :history_hashes]

  @type tip_info :: %{
          slot: non_neg_integer(),
          block_no: non_neg_integer(),
          hash: <<_::256>>,
          issuer_vkey: <<_::256>> | nil,
          ocert_seq_no: non_neg_integer() | nil,
          vrf_output: <<_::512>> | nil
        }

  @type history_entry :: %{
          tip: :origin | tip_info(),
          praos_state: State.t()
        }

  @type t :: %__MODULE__{
          clock: SlotClock.t(),
          tip: :origin | tip_info(),
          praos_state: State.t(),
          history: [history_entry()],
          history_hashes: MapSet.t(:origin | <<_::256>>)
        }

  @spec prefer_candidate?(:origin | tip_info(), tip_info(), SlotClock.t()) :: boolean()
  def prefer_candidate?(:origin, %{block_no: _}, %SlotClock{}), do: true

  def prefer_candidate?(ours, cand, %SlotClock{} = clock)
      when is_map(ours) and is_map(cand) do
    cond do
      cand.block_no > ours.block_no ->
        true

      cand.block_no < ours.block_no ->
        false

      true ->
        tiebreak_equal_height?(ours, cand, clock)
    end
  end

  @spec compare_candidates(:origin | tip_info(), :origin | tip_info()) :: :gt | :lt | :eq
  def compare_candidates(:origin, :origin), do: :eq
  def compare_candidates(:origin, %{block_no: _}), do: :lt
  def compare_candidates(%{block_no: _}, :origin), do: :gt

  def compare_candidates(a, b) when is_map(a) and is_map(b) do
    cond do
      a.block_no > b.block_no -> :gt
      a.block_no < b.block_no -> :lt
      true -> compare_equal_height(a, b)
    end
  end

  @spec new(SlotClock.t(), :origin | tip_info(), State.t()) :: t()
  def new(%SlotClock{} = clock, tip, %State{} = praos_state) do
    norm_tip = normalize_tip(tip)
    entry = %{tip: norm_tip, praos_state: praos_state}

    %__MODULE__{
      clock: clock,
      tip: norm_tip,
      praos_state: praos_state,
      history: [entry],
      history_hashes: MapSet.new([tip_key(norm_tip)])
    }
  end

  @spec apply_header(
          t(),
          HeaderValidator.header(),
          HeaderValidator.pool_distr_source(),
          keyword()
        ) :: {:ok, t(), <<_::256>>} | {:error, term()}
  def apply_header(%__MODULE__{} = chain, header, pool_distr_source, opts \\ []) do
    val_opts =
      opts
      |> Keyword.put_new(:clock, chain.clock)
      |> Keyword.put(:expected_prev, expected_prev(chain.tip))

    with {:ok, next_state, hash} <-
           validate_header_for_era(header, chain.praos_state, pool_distr_source, val_opts) do
      new_tip = tip_from_header(header, hash)
      {:ok, push_tip(chain, new_tip, next_state), hash}
    end
  end

  @spec switch_fork(
          t(),
          :origin | <<_::256>>,
          [HeaderValidator.header()],
          HeaderValidator.pool_distr_source(),
          keyword()
        ) ::
          {:ok, :switched | :kept, t()}
          | {:ok, :switched_prefix, t(), term()}
          | {:error, term()}
  def switch_fork(
        %__MODULE__{} = chain,
        intersection_hash,
        candidate_headers,
        pool_distr_source,
        opts \\ []
      )
      when is_list(candidate_headers) do
    with {:ok, rollback_depth, base_entry, kept_history} <-
           locate_intersection(chain, intersection_hash),
         :ok <- check_rollback_depth(rollback_depth, chain.clock.security_param),
         :ok <- check_base_praos_present(base_entry) do
      val_opts = Keyword.put_new(opts, :clock, chain.clock)

      case validate_fork_prefix(base_entry, candidate_headers, pool_distr_source, val_opts) do
        {:ok, fork_entries} ->
          cand_entry = List.first(fork_entries) || base_entry

          if cand_entry.tip != :origin and
               prefer_candidate?(chain.tip, cand_entry.tip, chain.clock) do
            {:ok, :switched, adopt_fork(chain, fork_entries, kept_history, cand_entry)}
          else
            {:ok, :kept, chain}
          end

        {:prefix, fork_entries, reason} ->
          cand_entry = List.first(fork_entries) || base_entry

          if fork_entries != [] and cand_entry.tip != :origin and
               prefer_candidate?(chain.tip, cand_entry.tip, chain.clock) do
            {:ok, :switched_prefix, adopt_fork(chain, fork_entries, kept_history, cand_entry),
             reason}
          else
            {:error, reason}
          end
      end
    end
  end

  defp adopt_fork(%__MODULE__{} = chain, fork_entries, kept_history, cand_entry) do
    new_history = prune_history(fork_entries ++ kept_history, chain.clock.security_param)
    hashes = MapSet.new(new_history, &tip_key(&1.tip))

    %__MODULE__{
      chain
      | tip: cand_entry.tip,
        praos_state: cand_entry.praos_state,
        history: new_history,
        history_hashes: hashes
    }
  end

  defp tiebreak_equal_height?(ours, cand, clock) do
    same_slot_same_issuer =
      ours.slot == cand.slot and
        is_binary(ours.issuer_vkey) and
        ours.issuer_vkey == cand.issuer_vkey and
        is_integer(ours.ocert_seq_no) and
        is_integer(cand.ocert_seq_no)

    cond do
      same_slot_same_issuer and cand.ocert_seq_no > ours.ocert_seq_no ->
        true

      same_slot_same_issuer and cand.ocert_seq_no < ours.ocert_seq_no ->
        false

      true ->
        vrf_tiebreak?(ours, cand, clock)
    end
  end

  defp vrf_tiebreak?(
         %{slot: ours_slot, vrf_output: <<ours_vrf::binary-size(64)>>},
         %{slot: cand_slot, vrf_output: <<cand_vrf::binary-size(64)>>},
         clock
       ) do
    case SlotClock.vrf_tiebreaker_slots(clock, ours_slot) do
      :unrestricted ->
        cand_vrf < ours_vrf

      max_distance when is_integer(max_distance) ->
        abs(ours_slot - cand_slot) <= max_distance and cand_vrf < ours_vrf
    end
  end

  defp vrf_tiebreak?(_ours, _cand, _clock), do: false

  defp compare_equal_height(a, b) do
    same_slot_same_issuer =
      a.slot == b.slot and
        is_binary(Map.get(a, :issuer_vkey)) and
        Map.get(a, :issuer_vkey) == Map.get(b, :issuer_vkey) and
        is_integer(Map.get(a, :ocert_seq_no)) and
        is_integer(Map.get(b, :ocert_seq_no))

    cond do
      same_slot_same_issuer and a.ocert_seq_no > b.ocert_seq_no ->
        :gt

      same_slot_same_issuer and a.ocert_seq_no < b.ocert_seq_no ->
        :lt

      true ->
        compare_vrf_unrestricted(Map.get(a, :vrf_output), Map.get(b, :vrf_output))
    end
  end

  defp compare_vrf_unrestricted(<<v1::binary-size(64)>>, <<v2::binary-size(64)>>) do
    cond do
      v1 < v2 -> :gt
      v1 > v2 -> :lt
      true -> :eq
    end
  end

  defp compare_vrf_unrestricted(_, _), do: :eq

  defp push_tip(%__MODULE__{} = chain, new_tip, next_state) do
    entry = %{tip: new_tip, praos_state: next_state}
    max_len = chain.clock.security_param + 1
    {new_history, dropped} = Enum.split([entry | chain.history], max_len)

    hashes =
      chain.history_hashes
      |> MapSet.put(tip_key(new_tip))
      |> then(fn set ->
        Enum.reduce(dropped, set, fn d, s -> MapSet.delete(s, tip_key(d.tip)) end)
      end)

    %__MODULE__{
      chain
      | tip: new_tip,
        praos_state: next_state,
        history: new_history,
        history_hashes: hashes
    }
  end

  defp prune_history(history, k) do
    Enum.take(history, k + 1)
  end

  defp locate_intersection(
         %__MODULE__{history: history, history_hashes: hashes},
         intersection_hash
       ) do
    if MapSet.member?(hashes, intersection_hash) do
      case Enum.find_index(history, fn e -> tip_key(e.tip) == intersection_hash end) do
        nil ->
          {:error, :fork_exceeds_security_param}

        depth ->
          kept = Enum.drop(history, depth)
          {:ok, depth, hd(kept), kept}
      end
    else
      {:error, :fork_exceeds_security_param}
    end
  end

  defp check_rollback_depth(depth, k) when depth <= k, do: :ok

  defp check_rollback_depth(depth, k) do
    {:error, {:rollback_exceeds_k, depth, k}}
  end

  defp check_base_praos_present(%{praos_state: nil}),
    do: {:error, :missing_intersection_praos_state}

  defp check_base_praos_present(_), do: :ok

  defp validate_fork_prefix(base_entry, headers, pool_distr_source, opts) do
    step_fn = Keyword.get(opts, :per_header_opts_fn)

    Enum.reduce_while(headers, {:ok, [], base_entry, opts}, fn header,
                                                                {:ok, acc, prev_entry, cur_opts} ->
      {next_base_opts, header_pds} =
        if is_function(step_fn, 2) do
          step_fn.(header, cur_opts)
        else
          {cur_opts, pool_distr_source}
        end

      val_opts = Keyword.put(next_base_opts, :expected_prev, expected_prev(prev_entry.tip))

      case validate_header_for_era(
             header,
             prev_entry.praos_state,
             header_pds,
             val_opts
           ) do
        {:ok, next_state, hash} ->
          entry = %{tip: tip_from_header(header, hash), praos_state: next_state}
          {:cont, {:ok, [entry | acc], entry, next_base_opts}}

        {:error, reason} ->
          {:halt, {:prefix, acc, reason}}
      end
    end)
    |> case do
      {:ok, rev_entries, _last, _final_opts} -> {:ok, rev_entries}
      {:prefix, rev_entries, reason} -> {:prefix, rev_entries, reason}
    end
  end

  defp validate_header_for_era(header, praos_state, pool_distr_source, opts) do
    if Map.get(header, :consensus_era) == :tpraos do
      TpraosHeaderValidator.validate_header(header, praos_state, pool_distr_source, opts)
    else
      HeaderValidator.validate_header(header, praos_state, pool_distr_source, opts)
    end
  end

  defp tip_from_header(header, hash) do
    body = header.body
    {_hot_vk, seq_no, _c0, _sig} = body.operational_cert

    vrf_output =
      case body do
        %{vrf_result: {out, _proof}} -> out
        %{leader_vrf: {out, _proof}} -> out
      end

    %{
      slot: body.slot,
      block_no: body.block_number,
      hash: hash,
      issuer_vkey: body.issuer_vkey,
      ocert_seq_no: seq_no,
      vrf_output: vrf_output,
      consensus_era: Map.get(header, :consensus_era, :praos)
    }
  end

  defp normalize_tip(:origin), do: :origin

  defp normalize_tip(%{slot: slot, block_no: block_no, hash: hash} = tip) do
    %{
      slot: slot,
      block_no: block_no,
      hash: hash,
      issuer_vkey: Map.get(tip, :issuer_vkey),
      ocert_seq_no: Map.get(tip, :ocert_seq_no),
      vrf_output: Map.get(tip, :vrf_output)
    }
  end

  defp expected_prev(:origin), do: :origin

  defp expected_prev(%{slot: slot, block_no: block_no, hash: hash}) do
    %{slot: slot, block_no: block_no, hash: hash}
  end

  defp tip_key(:origin), do: :origin
  defp tip_key(%{hash: hash}), do: hash
end
