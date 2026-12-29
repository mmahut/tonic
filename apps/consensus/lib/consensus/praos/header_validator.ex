defmodule Consensus.Praos.HeaderValidator do
  alias Cbor.Annotated
  alias Codec.Conway.Block
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Codec.MultiEra.Block, as: MultiEraBlock
  alias Consensus.Praos.{LeaderThreshold, State, Vrf}
  alias Consensus.SlotClock

  @type pool_distr_source ::
          %{
            <<_::224>> => %{
              stake: non_neg_integer(),
              total_stake: pos_integer(),
              vrf_hash: <<_::256>>
            }
          }
          | %{non_neg_integer() => map()}
          | (non_neg_integer() -> {:ok, map()} | {:error, term()})

  @type ledger_view :: %{
          max_header_size: pos_integer(),
          max_body_size: pos_integer(),
          protocol_version_major: non_neg_integer()
        }

  @type header :: %{
          body: map(),
          body_signature: <<_::3584>>,
          body_raw: binary(),
          raw: binary()
        }

  @spec default_ledger_view(SlotClock.t()) :: ledger_view()
  def default_ledger_view(%SlotClock{} = clock) do
    %{
      max_header_size: clock.max_header_size,
      max_body_size: clock.max_body_size,
      protocol_version_major: clock.max_major_pv
    }
  end

  @spec decode_header(binary()) :: {:ok, header()} | {:error, term()}
  def decode_header(raw) when is_binary(raw) do
    with {:ok, ann} <- Cbor.decode(raw) do
      decode_header_annotated(ann)
    end
  end

  @spec decode_block_header(binary()) :: {:ok, map(), [Annotated.t()]} | {:error, term()}
  def decode_block_header(raw) when is_binary(raw) do
    with {:ok, ann} <-
           Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: Cbor.block_max_nodes()) do
      case unwrap_era_block(ann) do
        {:ok, era, [hdr_a | body_parts]} when era in [2, 3, 4, 5] ->
          with {:ok, header} <- MultiEraBlock.decode_tpraos_header(hdr_a) do
            {:ok, header, body_parts}
          end

        {:ok, _era, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} ->
          with {:ok, header} <- decode_conway_or_dijkstra_header(hdr_a) do
            {:ok, header, [bodies_a, wits_a, aux_a, invalid_a]}
          end

        {:ok, _era, [hdr_a, body_a]} ->
          with {:ok, header} <- DijkstraBlock.decode_header(hdr_a) do
            {:ok, header, [body_a]}
          end

        {:ok, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} ->
          with {:ok, header} <- decode_conway_or_dijkstra_header(hdr_a) do
            {:ok, header, [bodies_a, wits_a, aux_a, invalid_a]}
          end

        {:ok, [hdr_a, body_a]} ->
          with {:ok, header} <- DijkstraBlock.decode_header(hdr_a) do
            {:ok, header, [body_a]}
          end

        _ ->
          {:error, :invalid_conway_block}
      end
    end
  end

  @spec header_hash(header()) :: <<_::256>>
  def header_hash(%{body: %{has_leios_cert: _}, body_raw: body_raw, body_signature: sig})
      when is_binary(body_raw) and is_binary(sig) do
    Crypto.blake2b_256(body_raw <> sig)
  end

  def header_hash(%{raw: raw}) when is_binary(raw) do
    Crypto.blake2b_256(raw)
  end

  @spec ocert_signable(<<_::256>>, non_neg_integer(), non_neg_integer()) :: <<_::384>>
  def ocert_signable(<<hot_vk::binary-size(32)>>, seq_no, kes_period)
      when is_integer(seq_no) and seq_no >= 0 and is_integer(kes_period) and kes_period >= 0 do
    hot_vk <> <<seq_no::64-big, kes_period::64-big>>
  end

  @spec validate_header(header(), State.t(), pool_distr_source(), keyword()) ::
          {:ok, State.t(), <<_::256>>} | {:error, term()}
  def validate_header(header, %State{} = state, pool_distr_source, opts \\ [])
      when is_map(header) and is_list(opts) do
    clock = Keyword.get(opts, :clock, SlotClock.preprod())
    expected_prev = Keyword.get(opts, :expected_prev)
    now_ms = Keyword.get(opts, :now_ms)
    max_major_pv = Keyword.get(opts, :max_major_pv, clock.max_major_pv)
    expected_era = Keyword.get(opts, :expected_era)
    ledger_view = resolve_ledger_view(opts, clock)

    body = header.body
    slot = body.slot
    {hot_vk, seq_no, start_kes_period, ocert_sig} = body.operational_cert
    {vrf_output, vrf_proof} = body.vrf_result
    pool_id = Crypto.blake2b_224(body.issuer_vkey)
    epoch = SlotClock.slot_to_epoch(clock, slot)

    with :ok <- check_future_slot(clock, slot, now_ms),
         :ok <- check_continuity(body, expected_prev),
         :ok <- check_expected_era(header, expected_era),
         :ok <- check_envelope(header, ledger_view, max_major_pv),
         ticked = State.tick(state, slot, clock),
         {:ok, pool_distr} <- resolve_pool_distr(pool_distr_source, epoch),
         :ok <- check_kes_period(clock, slot, start_kes_period),
         :ok <-
           check_ocert_signature(body.issuer_vkey, hot_vk, seq_no, start_kes_period, ocert_sig),
         :ok <-
           check_kes_signature(
             hot_vk,
             SlotClock.slot_to_kes_period(clock, slot) - start_kes_period,
             header_body_signable(header),
             header.body_signature
           ),
         :ok <- check_ocert_counter(ticked.ocert_counters, pool_distr, pool_id, seq_no),
         {:ok, pool} <- lookup_pool(pool_distr, pool_id),
         :ok <- check_vrf_key(body.vrf_vkey, pool.vrf_hash),
         {:ok, verified_output} <-
           Vrf.verify_vrf(
             body.vrf_vkey,
             slot,
             ticked.epoch_nonce,
             vrf_output,
             vrf_proof
           ),
         :ok <-
           check_leader_eligibility(
             verified_output,
             pool.stake,
             pool.total_stake,
             clock.active_slot_coeff
           ) do
      next_state =
        State.update(
          ticked,
          slot,
          pool_id,
          seq_no,
          verified_output,
          body.prev_hash,
          clock
        )

      {:ok, next_state, header_hash(header)}
    end
  end

  @spec validate_block_body(map(), [Annotated.t()]) :: :ok | {:error, term()}
  def validate_block_body(
        %{body: %{block_body_size: expected_size, block_body_hash: expected_hash}},
        [%Annotated{raw: body_raw}]
      ) do
    actual_size = byte_size(body_raw)

    if actual_size != expected_size do
      {:error, {:block_body_size_mismatch, expected_size, actual_size}}
    else
      actual_hash = Crypto.blake2b_256(body_raw)

      if actual_hash == expected_hash do
        :ok
      else
        {:error, {:block_body_hash_mismatch, expected_hash, actual_hash}}
      end
    end
  end

  def validate_block_body(
        %{body: %{block_body_size: expected_size, block_body_hash: expected_hash}},
        [
          %Annotated{raw: bodies_raw},
          %Annotated{raw: wits_raw},
          %Annotated{raw: aux_raw},
          %Annotated{raw: invalid_raw}
        ]
      ) do
    validate_body_sections(expected_size, expected_hash, [
      bodies_raw,
      wits_raw,
      aux_raw,
      invalid_raw
    ])
  end

  def validate_block_body(
        %{body: %{block_body_size: expected_size, block_body_hash: expected_hash}},
        [
          %Annotated{raw: bodies_raw},
          %Annotated{raw: wits_raw},
          %Annotated{raw: aux_raw}
        ]
      ) do
    validate_body_sections(expected_size, expected_hash, [bodies_raw, wits_raw, aux_raw])
  end

  def validate_block_body(_header, _body_parts), do: {:error, :invalid_block_body_parts}

  defp validate_body_sections(expected_size, expected_hash, sections) do
    actual_size = Enum.reduce(sections, 0, fn raw, acc -> acc + byte_size(raw) end)

    if actual_size != expected_size do
      {:error, {:block_body_size_mismatch, expected_size, actual_size}}
    else
      actual_hash =
        sections
        |> Enum.map(&Crypto.blake2b_256/1)
        |> IO.iodata_to_binary()
        |> Crypto.blake2b_256()

      if actual_hash == expected_hash do
        :ok
      else
        {:error, {:block_body_hash_mismatch, expected_hash, actual_hash}}
      end
    end
  end

  @doc false
  def resolve_ledger_view(opts, clock) do
    base =
      case Keyword.get(opts, :ledger_view) do
        %{
          max_header_size: mhs,
          max_body_size: mbs,
          protocol_version_major: pv
        }
        when is_integer(mhs) and is_integer(mbs) and is_integer(pv) ->
          %{max_header_size: mhs, max_body_size: mbs, protocol_version_major: pv}

        _ ->
          default_ledger_view(clock)
      end

    %{
      max_header_size: Keyword.get(opts, :max_header_size, base.max_header_size),
      max_body_size: Keyword.get(opts, :max_body_size, base.max_body_size),
      protocol_version_major: Keyword.get(opts, :ledger_pv_major, base.protocol_version_major)
    }
  end

  defp decode_header_annotated(%Annotated{
         term: {:array, [%Annotated{term: {:uint, era}}, inner_a]}
       }) do
    case inner_a do
      %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, hdr_bytes}}}}
      when era in [1, 2, 3, 4] ->
        with {:ok, hdr_ann} <- Cbor.decode(hdr_bytes) do
          MultiEraBlock.decode_tpraos_header(hdr_ann)
        end

      %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, hdr_bytes}}}} when era in [5, 6] ->
        decode_header(hdr_bytes)

      %Annotated{term: {:array, [hdr_a | rest]}}
      when era in [2, 3, 4, 5] and length(rest) in [3, 4] ->
        MultiEraBlock.decode_tpraos_header(hdr_a)

      %Annotated{term: {:array, [hdr_a, _b, _w, _a, _i]}} when era in [6, 7] ->
        decode_conway_or_dijkstra_header(hdr_a)

      %Annotated{term: {:array, [_, _]}} when era in [1, 2, 3, 4] ->
        MultiEraBlock.decode_tpraos_header(inner_a)

      %Annotated{term: {:array, [_, _]}} when era in [5, 6] ->
        decode_conway_or_dijkstra_header(inner_a)

      %Annotated{term: {:array, [hdr_a, _body_a]}} when era == 8 ->
        DijkstraBlock.decode_header(hdr_a)

      _ ->
        {:error, :invalid_header}
    end
  end

  defp decode_header_annotated(%Annotated{
         term: {:tag, 24, %Annotated{term: {:bytes, hdr_bytes}}}
       }) do
    decode_header(hdr_bytes)
  end

  defp decode_header_annotated(%Annotated{term: {:array, [hdr_a, _b, _w, _a, _i]}}) do
    decode_conway_or_dijkstra_header(hdr_a)
  end

  defp decode_header_annotated(%Annotated{} = ann) do
    decode_conway_or_dijkstra_header(ann)
  end

  defp decode_conway_or_dijkstra_header(
         %Annotated{term: {:array, [%Annotated{term: {:array, hb}}, _sig]}} = ann
       )
       when length(hb) == 12 do
    DijkstraBlock.decode_header(ann)
  end

  defp decode_conway_or_dijkstra_header(%Annotated{} = ann) do
    Block.decode_header(ann)
  end

  defp unwrap_era_block(%Annotated{
         term: {:array, [%Annotated{term: {:uint, era}}, %Annotated{term: {:array, items}}]}
       })
       when (era in [2, 3, 4] and length(items) == 4) or (era in [5, 6, 7] and length(items) == 5) do
    {:ok, era, items}
  end

  defp unwrap_era_block(%Annotated{
         term:
           {:array, [%Annotated{term: {:uint, 8}}, %Annotated{term: {:array, [_, _] = items}}]}
       }) do
    {:ok, items}
  end

  defp unwrap_era_block(%Annotated{term: {:array, items}}) when length(items) == 5 do
    {:ok, 7, items}
  end

  defp unwrap_era_block(%Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:array, [%Annotated{term: {:array, hb}}, _]}},
              %Annotated{term: {:array, [_, _, _]}}
            ] = items}
       })
       when length(hb) == 12 do
    {:ok, items}
  end

  defp unwrap_era_block(_), do: {:error, :not_a_conway_block}

  @doc false
  def check_future_slot(_clock, _slot, nil), do: :ok

  def check_future_slot(clock, slot, now_ms) when is_integer(now_ms) do
    case SlotClock.check_future_slot(clock, slot, now_ms) do
      :ok -> :ok
      {:delay, delay_ms} -> {:error, {:slot_from_near_future, delay_ms}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc false
  def check_continuity(_body, nil), do: :ok

  def check_continuity(body, :origin) do
    cond do
      body.prev_hash != nil -> {:error, {:unexpected_prev_hash, body.prev_hash}}
      body.block_number != 0 -> {:error, {:invalid_block_number, 0, body.block_number}}
      true -> :ok
    end
  end

  def check_continuity(body, %{slot: prev_slot, block_no: prev_bno, hash: prev_hash}) do
    cond do
      body.slot <= prev_slot ->
        {:error, {:slot_not_increasing, prev_slot, body.slot}}

      body.block_number != prev_bno + 1 ->
        {:error, {:invalid_block_number, prev_bno + 1, body.block_number}}

      body.prev_hash != prev_hash ->
        {:error, {:prev_hash_mismatch, prev_hash, body.prev_hash}}

      true ->
        :ok
    end
  end

  @doc false
  def check_expected_era(%{block_era: block_era}, expected_era)
      when is_atom(block_era) and is_atom(expected_era) and not is_nil(expected_era) do
    if block_era == expected_era do
      :ok
    else
      {:error, {:wrong_block_era, block_era, expected_era}}
    end
  end

  def check_expected_era(_header, _expected_era), do: :ok

  def header_size(%{body: %{has_leios_cert: _}, body_raw: body_raw, body_signature: sig})
      when is_binary(body_raw) and is_binary(sig),
      do: byte_size(body_raw) + byte_size(sig)

  def header_size(%{raw: raw}) when is_binary(raw), do: byte_size(raw)

  @doc false
  def check_envelope(
        header,
        %{
          max_header_size: max_header_size,
          max_body_size: max_body_size,
          protocol_version_major: ledger_pv_major
        } = ledger_view,
        max_major_pv
      ) do
    hdr_size = header_size(header)
    body_size = header.body.block_body_size
    max_eb_size = Map.get(ledger_view, :max_eb_size)
    eb_ann = Map.get(header.body, :eb_announcement)

    cond do
      ledger_pv_major > max_major_pv ->
        {:error, {:unsupported_protocol_version, ledger_pv_major, max_major_pv}}

      hdr_size > max_header_size ->
        {:error, {:header_too_large, hdr_size, max_header_size}}

      body_size > max_body_size ->
        {:error, {:body_too_large, body_size, max_body_size}}

      is_integer(max_eb_size) and
          match?({_h, sz} when is_integer(sz) and sz > max_eb_size, eb_ann) ->
        {_h, eb_sz} = eb_ann
        {:error, {:leios_eb_too_big, eb_sz, max_eb_size}}

      true ->
        :ok
    end
  end

  @doc false
  def resolve_pool_distr(fun, epoch) when is_function(fun, 1) do
    fun.(epoch)
  end

  def resolve_pool_distr(map, epoch) when is_map(map) do
    case Map.fetch(map, epoch) do
      {:ok, distr} when is_map(distr) ->
        {:ok, distr}

      :error ->
        if Enum.all?(Map.keys(map), &(is_binary(&1) and byte_size(&1) == 28)) do
          {:ok, map}
        else
          {:error, {:missing_pool_distr_for_epoch, epoch}}
        end
    end
  end

  @doc false
  def check_ocert_counter(counters, pool_distr, pool_id, seq_no) do
    current =
      case Map.fetch(counters, pool_id) do
        {:ok, m} -> {:ok, m}
        :error -> if Map.has_key?(pool_distr, pool_id), do: {:ok, 0}, else: :missing
      end

    case current do
      :missing ->
        {:error, {:no_counter_for_key_hash, pool_id}}

      {:ok, m} when seq_no < m ->
        {:error, {:counter_too_small, m, seq_no}}

      {:ok, m} when seq_no > m + 1 ->
        {:error, {:counter_over_incremented, m, seq_no}}

      {:ok, _m} ->
        :ok
    end
  end

  @doc false
  def check_kes_period(%SlotClock{max_kes_evolutions: max_evo} = clock, slot, c0) do
    kp = SlotClock.slot_to_kes_period(clock, slot)

    cond do
      kp < c0 -> {:error, {:kes_before_start, c0, kp}}
      kp >= c0 + max_evo -> {:error, {:kes_after_end, c0, kp, max_evo}}
      true -> :ok
    end
  end

  @doc false
  def check_ocert_signature(issuer_vkey, hot_vk, seq_no, c0, ocert_sig) do
    msg = ocert_signable(hot_vk, seq_no, c0)

    if Crypto.ed25519_verify(issuer_vkey, msg, ocert_sig) do
      :ok
    else
      {:error, :invalid_ocert_signature}
    end
  end

  @doc false
  def header_body_signable(%{body_signable: bin}) when is_binary(bin), do: bin
  def header_body_signable(%{body_raw: bin}) when is_binary(bin), do: bin

  @doc false
  def check_kes_signature(hot_vk, kes_t, body_raw, kes_sig) do
    if Crypto.kes_verify(hot_vk, kes_t, body_raw, kes_sig) do
      :ok
    else
      {:error, :invalid_kes_signature}
    end
  end

  @doc false
  def lookup_pool(pool_distr, pool_id) do
    case Map.fetch(pool_distr, pool_id) do
      {:ok, pool} -> {:ok, pool}
      :error -> {:error, {:unknown_vrf_key, pool_id}}
    end
  end

  @doc false
  def check_vrf_key(vrf_vkey, expected_vrf_hash) do
    actual_hash = Crypto.blake2b_256(vrf_vkey)

    if actual_hash == expected_vrf_hash do
      :ok
    else
      {:error, {:wrong_vrf_key, expected_vrf_hash, actual_hash}}
    end
  end

  defp check_leader_eligibility(_vrf_output, _stake, total_stake, {f_num, f_den})
       when f_num >= f_den and total_stake >= 0 do
    :ok
  end

  defp check_leader_eligibility(_vrf_output, stake, total_stake, _f)
       when stake <= 0 or total_stake <= 0 do
    {:error, :vrf_leader_value_too_big}
  end

  defp check_leader_eligibility(vrf_output, stake, total_stake, active_slot_coeff) do
    cert_nat = Vrf.leader_value(vrf_output)

    if LeaderThreshold.check_leader_nat_value(cert_nat, {stake, total_stake}, active_slot_coeff) do
      :ok
    else
      {:error, :vrf_leader_value_too_big}
    end
  end
end
