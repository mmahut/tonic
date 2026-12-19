defmodule TonicNode.Forge.BlockBuilderTest do
  use ExUnit.Case, async: true

  alias Consensus.Praos.HeaderValidator
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.Bbody
  alias TonicNode.Config
  alias TonicNode.Forge.{BlockBuilder, Cip0203, Credentials}
  alias TonicNode.TestChainHelper

  defp make_credentials(opts \\ []) do
    cold_seed = Keyword.get(opts, :cold_seed, :binary.copy(<<11>>, 32))
    vrf_seed = Keyword.get(opts, :vrf_seed, :binary.copy(<<12>>, 32))
    kes_seed = Keyword.get(opts, :kes_seed, :binary.copy(<<13>>, 32))
    seq_no = Keyword.get(opts, :seq_no, 0)
    start_kes_period = Keyword.get(opts, :start_kes_period, 0)

    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {_vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(kes_seed)

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(
        cold_seed,
        HeaderValidator.ocert_signable(hot_vk, seq_no, start_kes_period)
      )

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, seq_no, start_kes_period, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 64
      )

    creds
  end

  defp find_winning_slot(creds, epoch_nonce, stake_ratio, coeff, start_slot) do
    Enum.find_value(start_slot..(start_slot + 500), fn s ->
      case Consensus.check_leader(creds.vrf_skey, s, epoch_nonce, stake_ratio, coeff) do
        {:ok, :leader, res} -> {s, res}
        {:ok, :not_leader} -> nil
      end
    end)
  end

  test "forges valid Conway blocks with mempool txs, drops failing txs, and encodes producer_id" do
    creds = make_credentials()

    clock =
      SlotClock.devnet(
        epoch_size: 40,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 10
      )

    era_history = Config.build_era_history(clock)

    epoch_nonce = {:nonce, Crypto.blake2b_256("devnet_genesis")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    pool_distrs = %{0 => pool_distr, 1 => pool_distr}

    ledger_state =
      State.new(
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {10, 0}},
        prev_pparams: %PParams{protocol_version: {10, 0}},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 40
      )

    spend_seed = :binary.copy(<<21>>, 32)
    {_pk1, _pkh1, addr1} = TestChainHelper.key_addr(spend_seed, 0)
    {_pk2, _pkh2, addr2} = TestChainHelper.key_addr(:binary.copy(<<22>>, 32), 0)
    tx_in = {:binary.copy(<<55>>, 32), 0}
    utxo_map = %{tx_in => TestChainHelper.make_utxo_out(addr1, 10_000_000)}

    utxo_lookup = fn ref ->
      Map.fetch(utxo_map, ref)
      |> then(fn
        {:ok, v} -> {:ok, v}
        :error -> :not_found
      end)
    end

    {valid_id, valid_raw, _, _} =
      TestChainHelper.build_signed_tx([tx_in], [{addr2, 9_500_000}], 500_000, [spend_seed])

    {bad_id, bad_raw, _, _} =
      TestChainHelper.build_signed_tx(
        [{:binary.copy(<<99>>, 32), 0}],
        [{addr2, 1_000_000}],
        500_000,
        [spend_seed]
      )

    entries = [
      %{raw_tx: bad_raw},
      %{raw_tx: valid_raw}
    ]

    {slot0, vrf_res0} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 0)

    assert {:ok, built0, creds1} =
             BlockBuilder.build_block(%{
               credentials: creds,
               slot: slot0,
               tip: :origin,
               vrf_result: vrf_res0,
               raw_praos_state: raw_praos_state,
               ledger_state: ledger_state,
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: utxo_lookup,
               mempool_entries: entries,
               producer_id: 66
             })

    assert built0.block_no == 0
    assert built0.slot == slot0
    assert built0.tx_ids == [valid_id]
    assert built0.dropped_tx_ids == [bad_id]

    {:ok, hdr0, body_parts0} = Consensus.decode_block_header(built0.raw_wrapped)
    assert hdr0.body.protocol_version == {10, 66}
    assert hdr0.body.prev_hash == nil
    assert :ok == Consensus.validate_block_body(hdr0, body_parts0)

    {:ok, next_ps, _hdr0_hash} =
      Consensus.validate_header(hdr0, raw_praos_state, pool_distrs,
        clock: clock,
        expected_prev: :origin
      )

    {:ok, decoded0} = Bbody.decode_block_raw(built0.raw_wrapped)

    {:ok, next_ls} =
      Bbody.apply_block(decoded0, %{ledger_state | utxo: utxo_map}, %{
        slot: slot0,
        forecast_slot: slot0,
        epoch: 0,
        network_id: 0,
        era_history: era_history
      })

    assert [decoded_tx] = decoded0.txs
    assert decoded_tx.tx_id == valid_id
    assert Map.has_key?(next_ls.utxo, {valid_id, 0})

    tip1 = %{slot: slot0, block_no: 0, hash: built0.header_hash}

    {slot1, vrf_res1} =
      find_winning_slot(creds1, next_ps.epoch_nonce, {1, 1}, clock.active_slot_coeff, slot0 + 1)

    assert {:ok, built1, _creds2} =
             BlockBuilder.build_block(%{
               credentials: creds1,
               slot: slot1,
               tip: tip1,
               vrf_result: vrf_res1,
               raw_praos_state: next_ps,
               ledger_state: %{next_ls | utxo: %{}},
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: fn _ -> :not_found end,
               mempool_entries: []
             })

    assert built1.block_no == 1
    assert built1.tx_count == 0
    {:ok, hdr1, _} = Consensus.decode_block_header(built1.raw_wrapped)
    assert hdr1.body.prev_hash == built0.header_hash
    {:ok, tx_decoded} = TxDecoder.decode_tx(valid_raw)
    assert tx_decoded.tx_id == valid_id

    assert {:ok, built_payload, _} =
             BlockBuilder.build_block(%{
               credentials: creds1,
               slot: slot1,
               tip: tip1,
               vrf_result: vrf_res1,
               raw_praos_state: next_ps,
               ledger_state: %{next_ls | utxo: %{}},
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: fn _ -> :not_found end,
               mempool_entries: [],
               producer_id: 66,
               cip0203_payload: [
                 version: {0, 8, 0},
                 crypto_backend: "pure_elixir",
                 storage_backend: "lmdb"
               ]
             })

    {:ok, hdr_payload, _} = Consensus.decode_block_header(built_payload.raw_wrapped)
    {10, minor_payload} = hdr_payload.body.protocol_version
    assert minor_payload == 2_099_778

    assert {:ok,
            %{
              scheme: 0,
              id: 66,
              payload: 0x00200A,
              decoded_payload: %{
                version: {0, 8, 0},
                crypto_backend: "pure_elixir",
                storage_backend: "lmdb"
              }
            }} = Cip0203.decode_minor(minor_payload)

    assert {:error, {:invalid_cip0203_id, 420}} =
             BlockBuilder.build_block(%{
               credentials: creds1,
               slot: slot1,
               tip: tip1,
               vrf_result: vrf_res1,
               raw_praos_state: next_ps,
               ledger_state: %{next_ls | utxo: %{}},
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: fn _ -> :not_found end,
               mempool_entries: [],
               producer_id: 420
             })
  end

  test "includes valid 3-element wire transactions without explicit is_valid flag" do
    creds = make_credentials()

    clock =
      SlotClock.devnet(
        epoch_size: 40,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 10
      )

    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("devnet_genesis_3elem")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    pool_distrs = %{0 => pool_distr, 1 => pool_distr}

    ledger_state =
      State.new(
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {10, 0}},
        prev_pparams: %PParams{protocol_version: {10, 0}},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 40
      )

    spend_seed = :binary.copy(<<31>>, 32)
    {_pk1, _pkh1, addr1} = TestChainHelper.key_addr(spend_seed, 0)
    {_pk2, _pkh2, addr2} = TestChainHelper.key_addr(:binary.copy(<<32>>, 32), 0)
    tx_in = {:binary.copy(<<66>>, 32), 0}
    utxo_map = %{tx_in => TestChainHelper.make_utxo_out(addr1, 10_000_000)}

    utxo_lookup = fn ref ->
      case Map.fetch(utxo_map, ref) do
        {:ok, v} -> {:ok, v}
        :error -> :not_found
      end
    end

    {valid_id, valid_raw, _, _} =
      TestChainHelper.build_signed_tx([tx_in], [{addr2, 9_500_000}], 500_000, [spend_seed])

    {:ok, %Cbor.Annotated{term: {:array, [body_a, wits_a, _valid_a, aux_a]}}} =
      Cbor.decode(valid_raw)

    raw_3elem = Cbor.encode({:array, [{:raw, body_a.raw}, {:raw, wits_a.raw}, {:raw, aux_a.raw}]})
    {slot0, vrf_res0} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 0)

    assert {:ok, built, _} =
             BlockBuilder.build_block(%{
               credentials: creds,
               slot: slot0,
               tip: :origin,
               vrf_result: vrf_res0,
               raw_praos_state: raw_praos_state,
               ledger_state: ledger_state,
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: utxo_lookup,
               mempool_entries: [%{raw_tx: raw_3elem}]
             })

    assert built.tx_count == 1
    assert built.tx_ids == [valid_id]
    assert {:ok, decoded} = Bbody.decode_block_raw(built.raw_wrapped)

    assert {:ok, next_ls} =
             Bbody.apply_block(decoded, %{ledger_state | utxo: utxo_map}, %{
               slot: slot0,
               forecast_slot: slot0,
               epoch: 0,
               network_id: 0,
               era_history: era_history
             })

    assert Map.has_key?(next_ls.utxo, {valid_id, 0})
  end

  test "forges Conway block with is_valid=false Plutus tx, populates invalid_txs, and keeps valid tx collateral unspent" do
    creds = make_credentials()

    clock =
      SlotClock.devnet(
        epoch_size: 40,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 10
      )

    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("devnet_genesis_is_valid")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    pool_distrs = %{0 => pool_distr, 1 => pool_distr}
    pp = %PParams{protocol_version: {10, 0}, cost_models: %{v3: List.duplicate(0, 297)}}

    ledger_state =
      State.new(
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: pp,
        prev_pparams: pp,
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 40
      )

    spend_seed = :binary.copy(<<41>>, 32)
    {_pk1, _pkh1, addr1} = TestChainHelper.key_addr(spend_seed, 0)
    {_pk2, _pkh2, addr2} = TestChainHelper.key_addr(:binary.copy(<<42>>, 32), 0)

    {:ok, pass_prog} =
      Plutus.Syntax.parse("(program 1.1.0 (lam _ (con unit ())))",
        plutus_version: :v3,
        protocol_version: 10
      )

    {:ok, pass_flat} = Plutus.Flat.encode(pass_prog)
    pass_cbor = Cbor.encode({:bytes, pass_flat})
    pass_addr = <<7::4, 0::4, Crypto.blake2b_224(<<3>> <> pass_cbor)::binary-size(28)>>

    {:ok, fail_prog} =
      Plutus.Syntax.parse("(program 1.1.0 (lam _ (error)))",
        plutus_version: :v3,
        protocol_version: 10
      )

    {:ok, fail_flat} = Plutus.Flat.encode(fail_prog)
    fail_cbor = Cbor.encode({:bytes, fail_flat})
    fail_addr = <<7::4, 0::4, Crypto.blake2b_224(<<3>> <> fail_cbor)::binary-size(28)>>

    in_pass = {:binary.copy(<<71>>, 32), 0}
    in_coll1 = {:binary.copy(<<72>>, 32), 0}
    in_fail = {:binary.copy(<<73>>, 32), 0}
    in_coll2 = {:binary.copy(<<74>>, 32), 0}

    utxo_map = %{
      in_pass => TestChainHelper.make_utxo_out(pass_addr, 10_000_000),
      in_coll1 => TestChainHelper.make_utxo_out(addr1, 10_000_000),
      in_fail => TestChainHelper.make_utxo_out(fail_addr, 10_000_000),
      in_coll2 => TestChainHelper.make_utxo_out(addr1, 10_000_000)
    }

    utxo_lookup = fn ref ->
      case Map.fetch(utxo_map, ref) do
        {:ok, v} -> {:ok, v}
        :error -> :not_found
      end
    end

    build_v3 = fn s_in, c_in, cbor_script, is_valid?, coll_ret? ->
      fee = 250_000

      reds_raw =
        Cbor.encode(
          {:map,
           [
             {{:array, [{:uint, 0}, {:uint, 0}]},
              {:array, [{:uint, 0}, {:array, [{:uint, 200_000}, {:uint, 50_000_000}]}]}}
           ]}
        )

      {:ok, sdh} = Ledger.ScriptIntegrity.compute(reds_raw, nil, [:v3], pp)

      base_body = [
        {{:uint, 0},
         {:tag, 258, {:array, [{:array, [{:bytes, elem(s_in, 0)}, {:uint, elem(s_in, 1)}]}]}}},
        {{:uint, 1},
         {:array,
          [{:map, [{{:uint, 0}, {:bytes, addr2}}, {{:uint, 1}, {:uint, 10_000_000 - fee}}]}]}},
        {{:uint, 2}, {:uint, fee}},
        {{:uint, 11}, {:bytes, sdh}},
        {{:uint, 13},
         {:tag, 258, {:array, [{:array, [{:bytes, elem(c_in, 0)}, {:uint, elem(c_in, 1)}]}]}}}
      ]

      body_entries =
        if coll_ret? do
          base_body ++
            [
              {{:uint, 16},
               {:map, [{{:uint, 0}, {:bytes, addr1}}, {{:uint, 1}, {:uint, 9_500_000}}]}},
              {{:uint, 17}, {:uint, 500_000}}
            ]
        else
          base_body
        end

      body_raw = Cbor.encode({:map, body_entries})
      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, pub} = Crypto.ed25519_derive_public(spend_seed)
      {:ok, sig} = Crypto.ed25519_sign(spend_seed, tx_id)

      wits_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}},
             {{:uint, 5}, {:raw, reds_raw}},
             {{:uint, 7}, {:tag, 258, {:array, [{:bytes, cbor_script}]}}}
           ]}
        )

      {tx_id, Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, is_valid?, nil]})}
    end

    {tx1_id, tx1_raw} = build_v3.(in_pass, in_coll1, pass_cbor, true, false)

    {tx2_id, tx2_raw, _, _} =
      TestChainHelper.build_signed_tx([in_coll1], [{addr2, 9_500_000}], 500_000, [spend_seed])

    {tx3_id, tx3_raw} = build_v3.(in_fail, in_coll2, fail_cbor, false, true)

    {slot0, vrf_res0} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 0)

    assert {:ok, built, _} =
             BlockBuilder.build_block(%{
               credentials: creds,
               slot: slot0,
               tip: :origin,
               vrf_result: vrf_res0,
               raw_praos_state: raw_praos_state,
               ledger_state: ledger_state,
               pool_distrs: pool_distrs,
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: utxo_lookup,
               mempool_entries: [%{raw_tx: tx1_raw}, %{raw_tx: tx2_raw}, %{raw_tx: tx3_raw}]
             })

    assert built.tx_count == 3
    assert built.tx_ids == [tx1_id, tx2_id, tx3_id]

    assert {:ok,
            %Cbor.Annotated{
              term: {:array, [_era, %Cbor.Annotated{term: {:array, [_hdr, _b, _w, _a, inv_arr]}}]}
            }} = Cbor.decode(built.raw_wrapped)

    assert %Cbor.Annotated{term: {:array, [%Cbor.Annotated{term: {:uint, 2}}]}} = inv_arr

    assert {:ok, decoded} = Bbody.decode_block_raw(built.raw_wrapped)

    assert {:ok, next_ls} =
             Bbody.apply_block(decoded, %{ledger_state | utxo: utxo_map}, %{
               slot: slot0,
               forecast_slot: slot0,
               epoch: 0,
               network_id: 0,
               era_history: era_history
             })

    assert Map.has_key?(next_ls.utxo, {tx2_id, 0})
    assert Map.has_key?(next_ls.utxo, in_fail)
    refute Map.has_key?(next_ls.utxo, in_coll2)
    assert Map.has_key?(next_ls.utxo, {tx3_id, 1})
  end
end
