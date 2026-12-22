defmodule Conformance.DiffFuzz.ChainForge do
  alias Codec.Conway.Block
  alias Conformance.DiffFuzz.{CborMutator, Devnet}
  alias Consensus.Praos.{HeaderValidator, LeaderSchedule, State, Vrf}
  alias Consensus.SlotClock
  alias Ledger.{EpochBoundary, Fee, ScriptIntegrity}
  alias Ledger.Rules.Bbody
  alias Plutus.{Flat, Syntax}
  alias TonicNode.{Config, DevnetGenesis, SnapshotUtil}
  alias TonicNode.Forge.Credentials

  def init!(genesis_dir) do
    {:ok, boot} = DevnetGenesis.load(genesis_dir, forging?: false)
    era_history = Config.build_era_history(boot.clock)

    pool1 = load_pool_creds!(Path.join([genesis_dir, "pools-keys", "pool1"]))
    pool2 = load_pool_creds!(Path.join([genesis_dir, "pools-keys", "pool2"]))

    utxo1_skey = Path.join([genesis_dir, "utxo-keys", "utxo1", "utxo.skey"])
    utxo1_seed = Devnet.read_skey_seed!(utxo1_skey)
    utxo1_vkey = CborMutator.pub_key!(utxo1_seed)
    utxo1_vkh = Crypto.blake2b_224(utxo1_vkey)
    utxo1_addr = <<0x60>> <> utxo1_vkh

    utxo2_skey = Path.join([genesis_dir, "utxo-keys", "utxo2", "utxo.skey"])
    utxo2_seed = Devnet.read_skey_seed!(utxo2_skey)
    utxo2_vkey = CborMutator.pub_key!(utxo2_seed)
    utxo2_vkh = Crypto.blake2b_224(utxo2_vkey)
    utxo2_addr = <<0x60>> <> utxo2_vkh

    {init_txin, init_coin} = find_addr_utxo!(boot.utxos, utxo1_vkh)
    ledger_state = %{boot.ledger_state | utxo: boot.utxos}

    %{
      clock: boot.clock,
      era_history: era_history,
      network_id: boot.network_id,
      tip: :origin,
      praos_state: boot.praos_state,
      ledger_state: ledger_state,
      pool_distrs: boot.pool_distrs,
      pools: %{pool1: pool1, pool2: pool2},
      ocert_counters: %{pool1: 0, pool2: 0},
      utxo1_seed: utxo1_seed,
      utxo1_vkey: utxo1_vkey,
      utxo1_vkh: utxo1_vkh,
      utxo1_addr: utxo1_addr,
      utxo2_seed: utxo2_seed,
      utxo2_vkey: utxo2_vkey,
      utxo2_vkh: utxo2_vkh,
      utxo2_addr: utxo2_addr,
      utxo1_lane: {init_txin, init_coin}
    }
  end

  def forge_next(state, opts \\ []) do
    pool_opt = Keyword.get(opts, :pool, :any)
    next_default = default_next_slot(state.tip)
    min_slot = max(Keyword.get(opts, :min_slot, next_default), next_default)
    max_search = Keyword.get(opts, :max_search, 2_000)
    txs = Keyword.get(opts, :txs, [])

    case find_next_winner(state, pool_opt, min_slot, max_search) do
      {:ok, pool_key, slot, vrf_result, ticked_ps, synced_ls, synced_pds} ->
        forge_at_slot(
          state,
          pool_key,
          slot,
          vrf_result,
          ticked_ps,
          synced_ls,
          synced_pds,
          txs,
          opts
        )

      {:error, _} = err ->
        err
    end
  end

  def forge_at_slot(
        state,
        pool_key,
        slot,
        vrf_result,
        _ticked_ps,
        synced_ls,
        synced_pds,
        txs,
        opts
      ) do
    pool_entry = Map.get(state.pools, pool_key)
    mutate_only? = Keyword.get(opts, :mutate_only, false)

    abs_kes_period =
      SlotClock.slot_to_kes_period(state.clock, Keyword.get(opts, :sign_kes_slot, slot))

    {pool_creds, cold_seed, rotated_creds} =
      prepare_forge_creds(pool_entry, abs_kes_period, mutate_only?, opts)

    seq_no = Keyword.get(opts, :ocert_seq_no, pool_creds.ocert_seq_no)
    start_kp = Keyword.get(opts, :override_start_kes_period, pool_creds.start_kes_period)

    {block_no, prev_hash} =
      case state.tip do
        :origin -> {0, nil}
        %{block_no: bno, hash: h} -> {bno + 1, h}
      end

    {bodies_raw, wits_raw, aux_raw, invalid_raw} = encode_body_parts(txs, opts)

    body_size =
      Keyword.get(
        opts,
        :override_body_size,
        byte_size(bodies_raw) + byte_size(wits_raw) + byte_size(aux_raw) + byte_size(invalid_raw)
      )

    computed_hash =
      Crypto.blake2b_256(
        Crypto.blake2b_256(bodies_raw) <>
          Crypto.blake2b_256(wits_raw) <>
          Crypto.blake2b_256(aux_raw) <>
          Crypto.blake2b_256(invalid_raw)
      )

    body_hash = Keyword.get(opts, :override_body_hash, computed_hash)
    {pv_major, pv_minor} = synced_ls.pparams.protocol_version
    pv = Keyword.get(opts, :override_pv, {pv_major, pv_minor})
    ocert = resign_ocert(pool_creds, cold_seed, seq_no, start_kp)

    final_vrf_result =
      case Keyword.get(opts, :override_vrf_output_bytes) do
        nil ->
          vrf_result

        custom_out when is_binary(custom_out) ->
          {_old_out, proof} = vrf_result
          {custom_out, proof}
      end

    header_body = %{
      block_number: Keyword.get(opts, :override_block_no, block_no),
      slot: Keyword.get(opts, :override_slot, slot),
      prev_hash: Keyword.get(opts, :override_prev_hash, prev_hash),
      issuer_vkey: Keyword.get(opts, :override_issuer_vkey, pool_creds.cold_vkey),
      vrf_vkey: Keyword.get(opts, :override_vrf_vkey, pool_creds.vrf_vkey),
      vrf_result: final_vrf_result,
      block_body_size: body_size,
      block_body_hash: body_hash,
      operational_cert: ocert,
      protocol_version: pv
    }

    header_body_raw = header_body |> Block.encode_header_body() |> Cbor.encode()
    kes_t = max(abs_kes_period - start_kp, 0)
    {:ok, kes_sig} = sign_with_kes_t(pool_creds, header_body_raw, kes_t)
    final_sig = Keyword.get(opts, :override_kes_sig, kes_sig)
    header_raw = Cbor.encode({:array, [{:raw, header_body_raw}, {:bytes, final_sig}]})
    trailing_body = Keyword.get(opts, :trailing_bytes, <<>>)

    {final_b, final_w, final_a, final_i} =
      Keyword.get(opts, :override_body_parts, {bodies_raw, wits_raw, aux_raw, invalid_raw})

    raw_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [
              {:raw, header_raw},
              {:raw, final_b},
              {:raw, final_w},
              {:raw, final_a},
              {:raw, final_i}
            ]}
         ]}
      ) <> trailing_body

    header_hash = Crypto.blake2b_256(header_raw)

    entry = %{
      slot: header_body.slot,
      hash: header_hash,
      block_no: header_body.block_number,
      prev_hash: header_body.prev_hash,
      pool_key: pool_key,
      ocert_seq_no: seq_no,
      raw_header: header_raw,
      raw_wrapped: raw_wrapped,
      era_tag: 6,
      header_body: header_body,
      kes_sig: final_sig,
      body_parts: {final_b, final_w, final_a, final_i},
      txs: txs
    }

    if mutate_only? do
      {:ok, entry, state}
    else
      validate_and_advance_state(
        state,
        entry,
        pool_key,
        rotated_creds,
        seq_no,
        synced_ls,
        synced_pds
      )
    end
  end

  def forge_chain(state, count, opts \\ []) when count >= 0 do
    Enum.reduce(1..max(count, 0)//1, {[], state}, fn
      _ix, {acc, st} when count == 0 ->
        {acc, st}

      _ix, {acc, st} ->
        {:ok, blk, next_st} = forge_next(st, opts)
        {acc ++ [blk], next_st}
    end)
  end

  def find_non_leader_slot(state, pool_key, min_slot) do
    pool_entry = Map.fetch!(state.pools, pool_key)

    {synced_ls, synced_pds} =
      sync_epochs(state.ledger_state, state.pool_distrs, min_slot, state.clock)

    epoch = SlotClock.slot_to_epoch(state.clock, min_slot)
    ticked_ps = State.tick(state.praos_state, min_slot, state.clock)
    epoch_pd = Map.get(synced_pds, epoch, %{})
    pool_info = Map.fetch!(epoch_pd, pool_entry.base_creds.pool_id)

    Enum.find_value(min_slot..(min_slot + 500), fn s ->
      if SlotClock.slot_to_epoch(state.clock, s) != epoch do
        nil
      else
        case LeaderSchedule.check_slot(
               pool_entry.base_creds.vrf_skey,
               s,
               ticked_ps.epoch_nonce,
               {pool_info.stake, pool_info.total_stake},
               state.clock.active_slot_coeff
             ) do
          {:ok, :not_leader} ->
            {:ok, vrf_res} =
              Vrf.prove_vrf(pool_entry.base_creds.vrf_skey, s, ticked_ps.epoch_nonce)

            {s, vrf_res, synced_ls, synced_pds}

          _ ->
            nil
        end
      end
    end)
  end

  def find_same_slot_pair(state, min_slot) do
    Enum.find_value(min_slot..(min_slot + 2_000), fn s ->
      with {:ok, :pool1, s, vrf1, t1, ls1, pd1} <- find_next_winner_exact(state, :pool1, s),
           {:ok, :pool2, s, vrf2, _t2, _ls2, _pd2} <- find_next_winner_exact(state, :pool2, s) do
        {:ok, s, vrf1, vrf2, t1, ls1, pd1}
      else
        _ -> nil
      end
    end)
  end

  def find_same_slot_pair(state_a, state_b, min_slot) do
    Enum.find_value(min_slot..(min_slot + 2_000), fn s ->
      with {:ok, :pool1, s, vrf1, t1, ls1, pd1} <- find_next_winner_exact(state_a, :pool1, s),
           {:ok, :pool2, s, vrf2, t2, ls2, pd2} <- find_next_winner_exact(state_b, :pool2, s) do
        {:ok, s, {vrf1, t1, ls1, pd1}, {vrf2, t2, ls2, pd2}}
      else
        _ -> nil
      end
    end)
  end

  def build_signed_tx(state, opts \\ []) do
    {in_tuple, in_coin} = Keyword.get(opts, :input, state.utxo1_lane)
    {in_txid, in_ix} = in_tuple
    signer = Keyword.get(opts, :signer, :utxo1)

    {signer_seed, signer_vkey, default_change_addr, default_send_addr} =
      case signer do
        :utxo2 -> {state.utxo2_seed, state.utxo2_vkey, state.utxo2_addr, state.utxo1_addr}
        _ -> {state.utxo1_seed, state.utxo1_vkey, state.utxo1_addr, state.utxo2_addr}
      end

    send_addr = Keyword.get(opts, :send_addr, default_send_addr)
    change_addr = Keyword.get(opts, :change_addr, default_change_addr)
    fee_delta = Keyword.get(opts, :fee_delta, 0)
    out_delta = Keyword.get(opts, :out_delta, 0)
    base_fee = Keyword.get(opts, :fee, 175_000)
    fee = max(base_fee + fee_delta, 0)
    send_coin = Keyword.get(opts, :send_coin, 2_000_000)
    deposit = Keyword.get(opts, :deposit, 0)
    extra_outputs = Keyword.get(opts, :extra_outputs, [])
    extra_sum = Enum.reduce(extra_outputs, 0, fn {_a, c}, acc -> acc + c end)
    change_coin = max(in_coin - send_coin - fee - deposit - extra_sum + out_delta, 0)
    ttl = Keyword.get(opts, :ttl)
    validity_start = Keyword.get(opts, :validity_interval_start)
    certs = Keyword.get(opts, :certs)
    pad_aux_bytes = Keyword.get(opts, :pad_aux_bytes)

    aux_term =
      case Keyword.get(opts, :aux_data) do
        nil when is_integer(pad_aux_bytes) and pad_aux_bytes >= 0 ->
          {:map, [{{:uint, 674}, {:array, chunk_bytes_64(pad_aux_bytes)}}]}

        other ->
          other
      end

    omit_aux? = Keyword.get(opts, :omit_aux_when_hash_present, false)
    sign? = Keyword.get(opts, :sign, true)
    bad_sig? = Keyword.get(opts, :bad_sig, false)
    is_valid? = Keyword.get(opts, :is_valid, true)
    extra_signers = Keyword.get(opts, :extra_signers, [])

    extra_out_terms =
      Enum.map(extra_outputs, fn {a, c} ->
        {:map, [{{:uint, 0}, {:bytes, a}}, {{:uint, 1}, {:uint, c}}]}
      end)

    outputs =
      [
        {:map, [{{:uint, 0}, {:bytes, send_addr}}, {{:uint, 1}, {:uint, send_coin}}]},
        {:map, [{{:uint, 0}, {:bytes, change_addr}}, {{:uint, 1}, {:uint, change_coin}}]}
      ] ++ extra_out_terms

    {aux_raw, aux_hash_entries} =
      case aux_term do
        nil ->
          {nil, []}

        term ->
          raw = Cbor.encode(term)
          hash = Crypto.blake2b_256(raw)
          {if(omit_aux?, do: nil, else: raw), [{{:uint, 7}, {:bytes, hash}}]}
      end

    ttl_entries = if is_integer(ttl), do: [{{:uint, 3}, {:uint, ttl}}], else: []

    cert_entries =
      if is_list(certs) and certs != [] do
        [{{:uint, 4}, {:tag, 258, {:array, certs}}}]
      else
        []
      end

    vstart_entries =
      if is_integer(validity_start), do: [{{:uint, 8}, {:uint, validity_start}}], else: []

    body_entries =
      [
        {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
        {{:uint, 1}, {:array, outputs}},
        {{:uint, 2}, {:uint, fee}}
      ] ++ ttl_entries ++ cert_entries ++ aux_hash_entries ++ vstart_entries

    body_raw = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_raw)

    base_vkeys =
      cond do
        not sign? ->
          []

        bad_sig? ->
          {:ok, <<b0, rest::binary>>} = Crypto.ed25519_sign(signer_seed, tx_id)
          [{:array, [{:bytes, signer_vkey}, {:bytes, <<Bitwise.bxor(b0, 1)>> <> rest}]}]

        true ->
          {:ok, sig} = Crypto.ed25519_sign(signer_seed, tx_id)
          [{:array, [{:bytes, signer_vkey}, {:bytes, sig}]}]
      end

    extra_vkeys =
      Enum.map(extra_signers, fn seed ->
        vk = CborMutator.pub_key!(seed)
        {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)
        {:array, [{:bytes, vk}, {:bytes, sig}]}
      end)

    vkeys_entries = base_vkeys ++ extra_vkeys
    wits_raw = Cbor.encode({:map, [{{:uint, 0}, {:array, vkeys_entries}}]})

    %{
      tx_id: tx_id,
      body_raw: body_raw,
      wits_raw: wits_raw,
      aux_raw: aux_raw,
      is_valid: is_valid?,
      change_output: {{tx_id, 1}, change_coin},
      send_output: {{tx_id, 0}, send_coin},
      extra_outputs:
        extra_outputs
        |> Enum.with_index(2)
        |> Enum.map(fn {{_a, c}, ix} -> {{tx_id, ix}, c} end)
    }
  end

  def build_phase2_mint_tx(state, pparams, opts \\ []) do
    fail_script? = Keyword.get(opts, :fail_script?, true)
    mark_is_valid? = Keyword.get(opts, :mark_is_valid?, false)
    {eu_mem, eu_steps} = Keyword.get(opts, :ex_units, {100_000, 50_000_000})
    bad_fee? = Keyword.get(opts, :bad_fee?, false)
    omit_coll? = Keyword.get(opts, :omit_collateral?, false)

    clean_utxos =
      state.ledger_state.utxo
      |> Enum.filter(fn {_k, out} ->
        out.address_info.payment_cred == {0, state.utxo2_vkh} and out.value.multiasset == %{} and
          out.datum == nil and out.script_ref == nil and out.value.coin >= 2_000_000
      end)
      |> Enum.sort_by(fn {_k, out} -> out.value.coin end, :desc)
      |> Enum.map(fn {k, out} -> {k, out.value.coin} end)

    {{in_txid, in_ix}, in_coin} = Keyword.get_lazy(opts, :input, fn -> hd(clean_utxos) end)

    {{col_txid, col_ix}, col_coin} =
      Keyword.get_lazy(opts, :collateral, fn ->
        Enum.find(clean_utxos, fn {k, _c} -> k != {in_txid, in_ix} end)
      end)

    src =
      if fail_script?,
        do: "(program 1.1.0 (lam ctx (error)))",
        else: "(program 1.1.0 (lam ctx (con unit ())))"

    {:ok, prog} = Syntax.parse(src, plutus_version: :v3, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    script_bytes = Cbor.encode({:bytes, flat})
    pid = Crypto.blake2b_224(<<3>> <> script_bytes)

    coll_pct = Map.get(pparams, :collateral_percentage) || 150
    send_coin = 1_500_000

    redeemers_term =
      {:map,
       [
         {{:array, [{:uint, 1}, {:uint, 0}]},
          {:array, [{:uint, 0}, {:array, [{:uint, eu_mem}, {:uint, eu_steps}]}]}}
       ]}

    {:ok, sdh} = ScriptIntegrity.compute(Cbor.encode(redeemers_term), nil, [:v3], pparams)

    build_with_fee = fn fee ->
      total_coll = div(fee * coll_pct + 99, 100)
      coll_return_coin = col_coin - total_coll
      change_coin = in_coin - send_coin - fee

      outputs = [
        {:map,
         [
           {{:uint, 0}, {:bytes, state.utxo2_addr}},
           {{:uint, 1},
            {:array,
             [
               {:uint, send_coin},
               {:map, [{{:bytes, pid}, {:map, [{{:bytes, "p2"}, {:uint, 100}}]}}]}
             ]}}
         ]},
        {:map, [{{:uint, 0}, {:bytes, state.utxo2_addr}}, {{:uint, 1}, {:uint, change_coin}}]}
      ]

      coll_entries =
        if omit_coll? do
          []
        else
          [
            {{:uint, 13},
             {:tag, 258, {:array, [{:array, [{:bytes, col_txid}, {:uint, col_ix}]}]}}}
          ]
        end

      body_entries =
        [
          {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
          {{:uint, 1}, {:array, outputs}},
          {{:uint, 2}, {:uint, fee}},
          {{:uint, 9}, {:map, [{{:bytes, pid}, {:map, [{{:bytes, "p2"}, {:uint, 100}}]}}]}},
          {{:uint, 11}, {:bytes, sdh}}
        ] ++
          coll_entries ++
          [
            {{:uint, 16},
             {:map,
              [{{:uint, 0}, {:bytes, state.utxo2_addr}}, {{:uint, 1}, {:uint, coll_return_coin}}]}},
            {{:uint, 17}, {:uint, total_coll}}
          ]

      body_raw = Cbor.encode({:map, body_entries})
      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, sig} = Crypto.ed25519_sign(state.utxo2_seed, tx_id)

      wits_entries = [
        {{:uint, 0}, {:array, [{:array, [{:bytes, state.utxo2_vkey}, {:bytes, sig}]}]}},
        {{:uint, 5}, redeemers_term},
        {{:uint, 7}, {:tag, 258, {:array, [{:bytes, script_bytes}]}}}
      ]

      wits_raw = Cbor.encode({:map, wits_entries})
      {tx_id, body_raw, wits_raw, change_coin, coll_return_coin}
    end

    {_tid0, b0, w0, _, _} = build_with_fee.(2_000_000)
    est_size = Fee.size_tx_for_fee(b0, w0, nil) + 4
    exact_fee = Fee.min_fee(est_size, %{mem: eu_mem, steps: eu_steps}, 0, pparams)
    chosen_fee = if bad_fee?, do: max(exact_fee - 5_000, 0), else: exact_fee + 25_000
    {tx_id, body_raw, wits_raw, change_coin, coll_return_coin} = build_with_fee.(chosen_fee)

    %{
      tx_id: tx_id,
      body_raw: body_raw,
      wits_raw: wits_raw,
      aux_raw: nil,
      is_valid: mark_is_valid?,
      send_output: {{tx_id, 0}, send_coin},
      change_output: {{tx_id, 1}, change_coin},
      coll_return_output: {{tx_id, 2}, coll_return_coin}
    }
  end

  defp validate_and_advance_state(
         state,
         entry,
         pool_key,
         rotated_creds,
         seq_no,
         synced_ls,
         synced_pds
       ) do
    pp = synced_ls.pparams
    {pv_major, _} = pp.protocol_version

    ledger_view = %{
      max_header_size: pp.max_block_header_size,
      max_body_size: pp.max_block_body_size,
      protocol_version_major: pv_major
    }

    expected_prev =
      case state.tip do
        :origin -> :origin
        %{slot: s, hash: h, block_no: bno} -> %{slot: s, hash: h, block_no: bno}
      end

    ctx = %{
      slot: entry.slot,
      forecast_slot: entry.slot,
      epoch: synced_ls.epoch,
      network_id: state.network_id,
      era_history: state.era_history
    }

    with {:ok, hdr, body_parts} <- Consensus.decode_block_header(entry.raw_wrapped),
         :ok <- Consensus.validate_block_body(hdr, body_parts),
         {:ok, next_ps, hdr_hash} <-
           HeaderValidator.validate_header(hdr, state.praos_state, synced_pds,
             clock: state.clock,
             now_ms: nil,
             expected_prev: expected_prev,
             ledger_view: ledger_view,
             max_major_pv: state.clock.max_major_pv
           ),
         {:ok, bbody_decoded} <- Bbody.decode_block_raw(entry.raw_wrapped),
         {:ok, next_ls} <- Bbody.apply_block(bbody_decoded, synced_ls, ctx) do
      next_tip = %{slot: entry.slot, hash: hdr_hash, block_no: entry.block_no}
      next_lane = pick_latest_lane(state.utxo1_lane, next_ls.utxo, state.utxo1_vkh)
      next_counters = Map.put(state.ocert_counters, pool_key, seq_no)

      updated_pools =
        Map.update!(state.pools, pool_key, fn p ->
          base = rotated_creds || p.base_creds

          %{
            p
            | base_creds: %{
                base
                | ocert_seq_no: seq_no,
                  ocert_sig: elem(entry.header_body.operational_cert, 3)
              }
          }
        end)

      next_state = %{
        state
        | tip: next_tip,
          praos_state: next_ps,
          ledger_state: next_ls,
          pool_distrs: synced_pds,
          pools: updated_pools,
          ocert_counters: next_counters,
          utxo1_lane: next_lane
      }

      {:ok, entry, next_state}
    end
  end

  defp pick_latest_lane({cur_in, cur_coin}, utxo, vkh) do
    if Map.has_key?(utxo, cur_in) do
      {cur_in, cur_coin}
    else
      find_addr_utxo!(utxo, vkh)
    end
  end

  defp find_addr_utxo!(utxo, target_vkh) do
    utxo
    |> Enum.filter(fn {_k, out} -> out.address_info.payment_cred == {0, target_vkh} end)
    |> Enum.max_by(fn {_k, out} -> out.value.coin end)
    |> then(fn {k, out} -> {k, out.value.coin} end)
  end

  defp encode_body_parts(txs, opts) do
    {bodies, wits, aux_pairs, invalids} =
      txs
      |> Enum.with_index()
      |> Enum.reduce({[], [], [], []}, fn {tx, idx}, {bs, ws, ax, inv} ->
        next_bs = bs ++ [{:raw, tx.body_raw}]
        next_ws = ws ++ [{:raw, tx.wits_raw}]
        next_ax = if tx.aux_raw == nil, do: ax, else: ax ++ [{{:uint, idx}, {:raw, tx.aux_raw}}]
        next_inv = if Map.get(tx, :is_valid, true), do: inv, else: inv ++ [{:uint, idx}]
        {next_bs, next_ws, next_ax, next_inv}
      end)

    final_wits =
      if Keyword.get(opts, :drop_last_wit, false) and wits != [] do
        Enum.drop(wits, -1)
      else
        wits
      end

    final_invalids = Keyword.get(opts, :override_invalids, invalids)
    final_aux_pairs = aux_pairs ++ Keyword.get(opts, :extra_aux_pairs, [])
    bodies_raw = Cbor.encode({:array, bodies})
    wits_raw = Cbor.encode({:array, final_wits})
    aux_raw = Cbor.encode({:map, final_aux_pairs})
    invalid_raw = Cbor.encode({:array, final_invalids})
    {bodies_raw, wits_raw, aux_raw, invalid_raw}
  end

  defp find_next_winner(state, pool_opt, start_slot, max_search) do
    candidates =
      case pool_opt do
        :any -> [:pool1, :pool2]
        p when p in [:pool1, :pool2] -> [p]
      end

    Enum.find_value(start_slot..(start_slot + max_search), fn s ->
      Enum.find_value(candidates, fn pkey ->
        case find_next_winner_exact(state, pkey, s) do
          {:ok, ^pkey, ^s, vrf_res, ticked_ps, synced_ls, synced_pds} ->
            {:ok, pkey, s, vrf_res, ticked_ps, synced_ls, synced_pds}

          _ ->
            nil
        end
      end)
    end) || {:error, :no_leader_slot_found}
  end

  defp find_next_winner_exact(state, pool_key, slot) do
    pool_entry = Map.fetch!(state.pools, pool_key)

    {synced_ls, synced_pds} =
      sync_epochs(state.ledger_state, state.pool_distrs, slot, state.clock)

    epoch = SlotClock.slot_to_epoch(state.clock, slot)
    ticked_ps = State.tick(state.praos_state, slot, state.clock)
    epoch_pd = Map.get(synced_pds, epoch, %{})

    case Map.get(epoch_pd, pool_entry.base_creds.pool_id) do
      nil ->
        :not_leader

      pool_info ->
        case LeaderSchedule.check_slot(
               pool_entry.base_creds.vrf_skey,
               slot,
               ticked_ps.epoch_nonce,
               {pool_info.stake, pool_info.total_stake},
               state.clock.active_slot_coeff
             ) do
          {:ok, :leader, vrf_res} ->
            {:ok, pool_key, slot, vrf_res, ticked_ps, synced_ls, synced_pds}

          _ ->
            :not_leader
        end
    end
  end

  defp sync_epochs(ls, pds, slot, clock) do
    slot_epoch = SlotClock.slot_to_epoch(clock, slot)

    if slot_epoch <= ls.epoch do
      {ls, pds}
    else
      Enum.reduce((ls.epoch + 1)..slot_epoch, {ls, pds}, fn next_ep, {cur_ls, cur_pds} ->
        next_ls = EpochBoundary.apply_new_epoch(cur_ls, next_ep)
        next_pds = Map.merge(cur_pds, SnapshotUtil.pool_distrs_from_ledger_state(next_ls))
        {next_ls, next_pds}
      end)
    end
  end

  defp load_pool_creds!(pool_dir) do
    kes_path = Path.join(pool_dir, "kes.skey")
    vrf_path = Path.join(pool_dir, "vrf.skey")
    ocert_path = Path.join(pool_dir, "opcert.cert")
    cold_path = Path.join(pool_dir, "cold.skey")

    {:ok, creds} =
      Credentials.load(
        kes_path: kes_path,
        vrf_path: vrf_path,
        ocert_path: ocert_path,
        max_kes_evolutions: 62
      )

    cold_seed = Devnet.read_skey_seed!(cold_path)
    %{base_creds: creds, cold_seed: cold_seed}
  end

  defp prepare_forge_creds(pool_entry, abs_kes_period, mutate_only?, opts) do
    base_creds = if pool_entry, do: pool_entry.base_creds, else: nil
    base_cold = if pool_entry, do: pool_entry.cold_seed, else: nil
    cold_seed = Keyword.get(opts, :override_cold_seed, base_cold)

    {kes_sk_ov, kes_vk_ov} =
      case Keyword.get(opts, :override_kes_pair) do
        {sk, vk} -> {sk, vk}
        nil -> {nil, nil}
      end

    need_auto_rotate? =
      not mutate_only? and base_creds != nil and
        (Keyword.get(opts, :force_rotate, false) or
           abs_kes_period >= base_creds.start_kes_period + 58) and
        not Keyword.has_key?(opts, :override_start_kes_period) and
        not Keyword.has_key?(opts, :sign_kes_slot) and
        kes_sk_ov == nil

    cond do
      kes_sk_ov != nil ->
        cold_vk = CborMutator.pub_key!(cold_seed)
        vrf_vk = Keyword.get(opts, :override_vrf_vkey, :binary.copy(<<0>>, 32))

        creds = %Credentials{
          pool_id: Crypto.blake2b_224(cold_vk),
          cold_vkey: cold_vk,
          vrf_vkey: vrf_vk,
          kes_skey: kes_sk_ov,
          kes_vkey: kes_vk_ov,
          kes_period: 0,
          start_kes_period: Keyword.get(opts, :override_start_kes_period, abs_kes_period),
          ocert_seq_no: Keyword.get(opts, :ocert_seq_no, 0),
          max_kes_evolutions: 62
        }

        {creds, cold_seed, nil}

      need_auto_rotate? ->
        {:ok, {new_kes_sk, new_hot_vk}} = Crypto.kes_keygen(:crypto.strong_rand_bytes(32))
        next_seq = base_creds.ocert_seq_no + 1
        msg = HeaderValidator.ocert_signable(new_hot_vk, next_seq, abs_kes_period)
        {:ok, new_ocert_sig} = Crypto.ed25519_sign(cold_seed, msg)

        rotated = %{
          base_creds
          | kes_skey: new_kes_sk,
            kes_vkey: new_hot_vk,
            kes_period: 0,
            start_kes_period: abs_kes_period,
            ocert_seq_no: next_seq,
            ocert_sig: new_ocert_sig
        }

        {rotated, cold_seed, rotated}

      true ->
        {base_creds, cold_seed, nil}
    end
  end

  defp resign_ocert(creds, cold_seed, seq_no, start_kp) do
    if seq_no == creds.ocert_seq_no and start_kp == creds.start_kes_period and
         creds.ocert_sig != nil do
      Credentials.operational_cert(creds)
    else
      msg = HeaderValidator.ocert_signable(creds.kes_vkey, seq_no, start_kp)
      {:ok, sig} = Crypto.ed25519_sign(cold_seed, msg)
      {creds.kes_vkey, seq_no, start_kp, sig}
    end
  end

  defp sign_with_kes_t(creds, header_body_raw, target_t) when target_t <= creds.kes_period do
    Crypto.kes_sign(creds.kes_skey, header_body_raw)
  end

  defp sign_with_kes_t(creds, header_body_raw, target_t) do
    steps = target_t - creds.kes_period

    evolved =
      Enum.reduce(1..steps, creds.kes_skey, fn _, sk ->
        {:ok, next_sk} = Crypto.kes_update(sk)
        next_sk
      end)

    Crypto.kes_sign(evolved, header_body_raw)
  end

  defp default_next_slot(:origin), do: 1
  defp default_next_slot(%{slot: s}), do: s + 1

  defp chunk_bytes_64(0), do: []

  defp chunk_bytes_64(n) when n >= 64 do
    [{:bytes, :binary.copy(<<0x61>>, 64)} | chunk_bytes_64(n - 64)]
  end

  defp chunk_bytes_64(n) do
    [{:bytes, :binary.copy(<<0x61>>, n)}]
  end
end
