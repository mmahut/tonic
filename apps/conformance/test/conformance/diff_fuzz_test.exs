defmodule Conformance.DiffFuzzTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.{CborMutator, Mutators, PlutusProbes}
  alias Ledger.PParams

  defp sample_tx_raw(seed) do
    vkey = CborMutator.pub_key!(seed)
    addr = <<0x60>> <> Crypto.blake2b_224(vkey)
    txin_id = :binary.copy(<<0x42>>, 32)

    body_term =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin_id}, {:uint, 0}]}]}}},
         {{:uint, 1},
          {:array,
           [
             {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}
           ]}},
         {{:uint, 2}, {:uint, 175_000}},
         {{:uint, 3}, {:uint, 50_000}}
       ]}

    body_raw = Cbor.encode(body_term)
    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    wits_term =
      {:map,
       [
         {{:uint, 0}, {:array, [{:array, [{:bytes, vkey}, {:bytes, sig}]}]}}
       ]}

    Cbor.encode({:array, [{:raw, body_raw}, wits_term, {:simple, 21}, {:simple, 22}]})
  end

  test "CborMutator decodes 4-elem tx and re-signs cleanly after mutation" do
    seed = :binary.copy(<<0x07>>, 32)
    vkey = CborMutator.pub_key!(seed)
    raw = sample_tx_raw(seed)

    assert {:ok, ast} = CborMutator.decode_tx_ast(raw)
    assert ast.wire_mode == :four
    assert ast.is_valid == true

    mutated = CborMutator.update_body_uint(ast, 2, fn {:uint, f} -> {:uint, f - 1} end)
    {resigned_raw, new_txid} = CborMutator.encode_and_resign(mutated, [seed])

    assert {:ok, decoded} = Ledger.TxDecoder.decode_tx(resigned_raw)
    assert decoded.tx_id == new_txid
    assert decoded.body.fee == 174_999

    [{^vkey, sig}] = Ledger.TxDecoder.unwrap_set(decoded.witness_set.vkeys)
    assert Crypto.ed25519_verify(vkey, new_txid, sig)
  end

  test "CborMutator encodes valid 3-element wire tx decoded with is_valid=true" do
    seed = :binary.copy(<<0x09>>, 32)
    raw = sample_tx_raw(seed)
    {:ok, ast} = CborMutator.decode_tx_ast(raw)

    {raw3, txid3} = CborMutator.encode_and_resign(ast, [seed], wire_mode: :three)
    assert {:ok, decoded} = Ledger.TxDecoder.decode_tx(raw3)
    assert decoded.tx_id == txid3
    assert decoded.is_valid == true
  end

  test "Mutators builds boundary cases and deterministic chaos cases" do
    seed = :binary.copy(<<0x0B>>, 32)
    raw = sample_tx_raw(seed)
    {:ok, ast} = CborMutator.decode_tx_ast(raw)

    seed_entry = %{
      name: "plain_ada",
      raw_tx: raw,
      ast: ast,
      skey_seeds: [seed],
      primary_lane: {String.duplicate("42", 32) <> "#0", 10_000_000},
      used_langs: []
    }

    devnet_stub = %{
      pparams: %PParams{},
      frozen_tip: %{"slot" => 10},
      keys: %{
        utxo1_vkh: :binary.copy(<<0x01>>, 28),
        extra_skey: %{seed: :binary.copy(<<0x0C>>, 32)}
      },
      scripts: %{native_pid: String.duplicate("aa", 28)},
      utxos: %{
        v1_utxos: [String.duplicate("11", 32) <> "#0"],
        ma_utxos: [String.duplicate("22", 32) <> "#0", String.duplicate("33", 32) <> "#0"],
        coll_utxos: [String.duplicate("44", 32) <> "#0"],
        token_name_hex: "66757a7a"
      }
    }

    seeds_map = %{spare_lanes: [], by_name: %{plain_ada: seed_entry}}
    cases = Mutators.boundary_cases(seeds_map, devnet_stub)
    assert length(cases) >= 35

    Enum.each(cases, fn c ->
      assert {:ok, bin} = Mutators.apply_case(c, seed_entry)
      assert is_binary(bin)
    end)

    r0 = :rand.seed(:exsss, {20_261_219, 17, 99})
    {chaos1, bin1, _} = Mutators.random_chaos_case(seeds_map, devnet_stub, r0)
    {chaos2, bin2, _} = Mutators.random_chaos_case(seeds_map, devnet_stub, r0)
    assert chaos1 == chaos2
    assert bin1 == bin2
  end

  test "PlutusProbes V1/V2/V3 ScriptContext parity scripts accept exact context and reject 1-bit flip" do
    tx_id = :binary.copy(<<0xAA>>, 32)
    in_txid = :binary.copy(<<0x11>>, 32)
    pkh = :binary.copy(<<0x22>>, 28)

    purpose = {:spending, {in_txid, 0}}

    tx = %{
      id: tx_id,
      protocol_version: 10,
      inputs: [
        %{
          ref: {in_txid, 0},
          output: %{
            address: {:shelley, {:key_hash, pkh}, nil},
            value: %{lovelace: 5_000_000, multi_asset: %{}},
            datum: :none,
            reference_script: nil
          }
        }
      ],
      outputs: [
        %{
          address: {:shelley, {:key_hash, pkh}, nil},
          value: %{lovelace: 4_800_000, multi_asset: %{}},
          datum: :none,
          reference_script: nil
        }
      ],
      fee: 200_000,
      valid_range: %{lower: nil, upper: nil},
      signatories: [pkh]
    }

    for version <- [:v1, :v2, :v3] do
      {:ok, probe_ctx} = Plutus.build_script_context(version, tx, purpose)
      expected_term = PlutusProbes.expected_redeemer_cbor(version, probe_ctx)

      {:ok, %Cbor.Annotated{term: redeemer_plutus_raw}} =
        case expected_term do
          {:raw, bytes} -> Cbor.decode(bytes)
          {:bytes, b} -> Cbor.decode(Cbor.encode({:bytes, b}))
        end

      _ = redeemer_plutus_raw

      redeemer_data =
        case expected_term do
          {:raw, bytes} ->
            {:ok, d} = Plutus.Data.from_cbor(bytes)
            d

          {:bytes, b} ->
            {:b, b}
        end

      {:ok, real_ctx} =
        Plutus.build_script_context(version, Map.put(tx, :redeemer, redeemer_data), purpose)

      {:program, v, term} = PlutusProbes.compile_parity_program(version)

      applied_ok =
        case version do
          :v3 ->
            {:program, v, {:apply, term, {:con, :data, real_ctx}}}

          _ ->
            {:program, v,
             {:apply,
              {:apply, {:apply, term, {:con, :data, {:i, 1}}}, {:con, :data, redeemer_data}},
              {:con, :data, real_ctx}}}
        end

      assert {:ok, {:con, :unit, :unit}, spent, _} =
               Plutus.evaluate_program_value(applied_ok, version, 10)

      assert spent.mem > 0
      assert spent.cpu > 0

      bad_redeemer =
        case redeemer_data do
          {:b, <<b0, rest::binary>>} -> {:b, <<Bitwise.bxor(b0, 1)>> <> rest}
          {:constr, 0, fields} -> {:constr, 0, [{:i, 999} | fields]}
        end

      {:ok, bad_ctx} =
        Plutus.build_script_context(version, Map.put(tx, :redeemer, bad_redeemer), purpose)

      applied_bad =
        case version do
          :v3 ->
            {:program, v, {:apply, term, {:con, :data, bad_ctx}}}

          _ ->
            {:program, v,
             {:apply,
              {:apply, {:apply, term, {:con, :data, {:i, 1}}}, {:con, :data, bad_redeemer}},
              {:con, :data, bad_ctx}}}
        end

      assert {:error, _} = Plutus.evaluate_program_value(applied_bad, version, 10)
    end
  end

  test "MarathonRunner rotates all 4 stages, writes report, and halts with repro bundle on divergence" do
    base =
      Path.join(
        System.tmp_dir!(),
        "tonic_marathon_test_#{System.unique_integer([:positive])}"
      )

    on_exit(fn -> File.rm_rf(base) end)

    pass_work = Path.join(base, "pass_work")
    pass_repros = Path.join(base, "pass_repros")

    pass_report =
      Conformance.DiffFuzz.MarathonRunner.run(
        seed: 42,
        duration_minutes: 0,
        max_rounds: 1,
        work_dir: pass_work,
        repro_bundle_dir: pass_repros,
        runners: %{
          plutus: fn _ ->
            %{total_divergences: 0, corpus_cases: 10, random_cases: 5, budget_edge_probes: 2}
          end,
          fuzz_tx: fn _ ->
            %{
              total_divergences: 0,
              suite_b_chaos: %{counts: %{"both_reject" => 5}},
              suite_e_semantic: %{counts: %{"both_accept" => 5}}
            }
          end,
          fuzz_chain: fn _ ->
            %{total_divergences: 0, suite_2a: %{divergences: 0}, suite_3a: %{divergences: 0}}
          end,
          fuzz_soak: fn _ ->
            %{
              total_divergences: 0,
              invariants_passed?: true,
              target_epochs: 12,
              tx_divergences: 0,
              state_divergences: 0,
              tonic_metrics: %{
                tonic_forge_blocks_forged_total: 10,
                tonic_blocks_rejected_total: 0
              }
            }
          end
        }
      )

    assert pass_report.status == "passed"
    assert pass_report.total_divergences == 0
    assert pass_report.rounds_completed == 1
    assert File.exists?(Path.join(pass_work, "marathon_report.json"))
    refute File.exists?(pass_repros)

    fail_work = Path.join(base, "fail_work")
    fail_repros = Path.join(base, "fail_repros")

    fail_report =
      Conformance.DiffFuzz.MarathonRunner.run(
        seed: 42,
        duration_minutes: 60,
        max_rounds: 3,
        work_dir: fail_work,
        repro_bundle_dir: fail_repros,
        runners: %{
          plutus: fn _ -> %{total_divergences: 0} end,
          fuzz_tx: fn opts ->
            File.write!(Path.join(opts[:work_dir], "fuzz_report.json"), ~s({"marker":"repro"}))
            %{total_divergences: 1}
          end,
          fuzz_chain: fn _ -> flunk("should have halted before fuzz_chain") end,
          fuzz_soak: fn _ -> flunk("should have halted before fuzz_soak") end
        }
      )

    assert fail_report.status == "halted_on_divergence"
    assert fail_report.total_divergences == 1
    assert is_binary(fail_report.repro_bundle)
    assert File.exists?(Path.join(fail_report.repro_bundle, "marathon_failure.json"))
    assert File.exists?(Path.join(fail_report.repro_bundle, "work_dir/fuzz_report.json"))
  end

  test "PlutusFuzzer deterministic corpus parses/encodes cleanly and covers all 87 PV10 builtins" do
    corpus = Conformance.DiffFuzz.PlutusFuzzer.deterministic_corpus()
    assert length(corpus) >= 160

    Enum.each(corpus, fn spec ->
      assert {:ok, _} = Conformance.DiffFuzz.PlutusFuzzer.compile_spec(spec)
    end)

    all_src = Enum.map_join(corpus, "\n", & &1.src)

    pv10_names =
      for id <- 0..86 do
        {:ok, atom} = Plutus.BuiltinInfo.from_id(id)
        Plutus.BuiltinInfo.to_name(atom)
      end

    missing = Enum.reject(pv10_names, &String.contains?(all_src, "(builtin #{&1}"))
    assert missing == []
  end

  test "MempoolMirror.build_mutations produces all 13 extended mutations for Conway and legacy redeemers" do
    vk1 = :binary.copy(<<0x01>>, 32)
    sig1 = :binary.copy(<<0xAA>>, 64)
    vk2 = :binary.copy(<<0x02>>, 32)
    sig2 = :binary.copy(<<0xBB>>, 64)
    txin0 = :binary.copy(<<0x10>>, 32)
    coll_txin = :binary.copy(<<0x11>>, 32)
    ref_txin = :binary.copy(<<0x12>>, 32)
    addr = <<0x60>> <> :binary.copy(<<0x22>>, 28)

    body =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin0}, {:uint, 0}]}]}}},
         {{:uint, 1},
          {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}]}},
         {{:uint, 2}, {:uint, 250_000}},
         {{:uint, 3}, {:uint, 200_000_000}},
         {{:uint, 13}, {:tag, 258, {:array, [{:array, [{:bytes, coll_txin}, {:uint, 1}]}]}}},
         {{:uint, 16}, {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 1_500_000}}]}},
         {{:uint, 17}, {:uint, 375_000}},
         {{:uint, 18}, {:tag, 258, {:array, [{:array, [{:bytes, ref_txin}, {:uint, 2}]}]}}}
       ]}

    conway_redeemers =
      {:map,
       [
         {{:array, [{:uint, 0}, {:uint, 0}]},
          {:array, [{:uint, 0}, {:array, [{:uint, 1200}, {:uint, 340_000}]}]}}
       ]}

    conway_wits =
      {:map,
       [
         {{:uint, 0},
          {:tag, 258,
           {:array,
            [
              {:array, [{:bytes, vk1}, {:bytes, sig1}]},
              {:array, [{:bytes, vk2}, {:bytes, sig2}]}
            ]}}},
         {{:uint, 5}, conway_redeemers}
       ]}

    conway_raw = Cbor.encode({:array, [body, conway_wits, {:simple, 21}, {:simple, 22}]})

    muts =
      Conformance.DiffFuzz.MempoolMirror.build_mutations(conway_raw, oracle_slot: 150_000_000)
      |> Map.new()

    expected_keys = [
      "trailing_byte",
      "fee_minus_1",
      "noncanonical_fee_uint64",
      "ttl_expired_zero",
      "ttl_minus_1",
      "validity_start_future",
      "drop_collateral_input",
      "drop_collateral_return",
      "total_collateral_minus_1",
      "drop_ref_input",
      "dup_first_input",
      "drop_vkey_wits",
      "drop_last_vkey_wit",
      "sig_truncated_63b",
      "sig_corrupt_1bit",
      "exunits_mem_minus_1",
      "exunits_steps_minus_1",
      "flip_is_valid"
    ]

    for key <- expected_keys do
      assert Map.has_key?(muts, key), "missing mutation #{key}"
      refute muts[key] == conway_raw
    end

    assert {:ok, %Cbor.Annotated{term: {:array, [b0, _, _, _]}}} =
             Cbor.decode(muts["ttl_minus_1"])

    assert {:map, b0_entries} = b0.term

    assert Enum.any?(b0_entries, fn {k, v} ->
             k.term == {:uint, 3} and v.term == {:uint, 149_999_999}
           end)

    assert {:ok, %Cbor.Annotated{term: {:array, [b_ttl0, _, _, _]}}} =
             Cbor.decode(muts["ttl_expired_zero"])

    assert {:map, b_ttl0_entries} = b_ttl0.term

    assert Enum.any?(b_ttl0_entries, fn {k, v} ->
             k.term == {:uint, 3} and v.term == {:uint, 0}
           end)

    assert {:ok, %Cbor.Annotated{term: {:array, [b_vs, _, _, _]}}} =
             Cbor.decode(muts["validity_start_future"])

    assert {:map, b_vs_entries} = b_vs.term

    assert Enum.any?(b_vs_entries, fn {k, v} ->
             k.term == {:uint, 8} and v.term == {:uint, 150_010_000}
           end)

    assert {:ok, %Cbor.Annotated{term: {:array, [b_nc, _, _, _]}}} =
             Cbor.decode(muts["noncanonical_fee_uint64"])

    assert {:map, b_nc_entries} = b_nc.term
    {_, fee_ann} = Enum.find(b_nc_entries, fn {k, _} -> k.term == {:uint, 2} end)
    assert fee_ann.raw == <<27, 250_000::unsigned-big-64>>

    assert {:ok, %Cbor.Annotated{term: {:array, [b_dup, _, _, _]}}} =
             Cbor.decode(muts["dup_first_input"])

    assert {:map, b_dup_entries} = b_dup.term
    {_, in_ann} = Enum.find(b_dup_entries, fn {k, _} -> k.term == {:uint, 0} end)
    assert {:tag, 258, %Cbor.Annotated{term: {:array, dup_items}}} = in_ann.term
    assert length(dup_items) == 2

    assert {:ok, %Cbor.Annotated{term: {:array, [_, w_drop, _, _]}}} =
             Cbor.decode(muts["drop_last_vkey_wit"])

    assert {:map, w_drop_entries} = w_drop.term
    {_, vk_ann} = Enum.find(w_drop_entries, fn {k, _} -> k.term == {:uint, 0} end)
    assert {:tag, 258, %Cbor.Annotated{term: {:array, [_only_vk1]}}} = vk_ann.term

    assert {:ok, %Cbor.Annotated{term: {:array, [_, _, is_valid_ann, _]}}} =
             Cbor.decode(muts["flip_is_valid"])

    assert is_valid_ann.term == {:simple, 20}

    assert {:ok, %Cbor.Annotated{term: {:array, [_, w_mem, _, _]}}} =
             Cbor.decode(muts["exunits_mem_minus_1"])

    assert {:map, w_mem_entries} = w_mem.term
    {_, r_mem_ann} = Enum.find(w_mem_entries, fn {k, _} -> k.term == {:uint, 5} end)
    assert {:map, [{_, %Cbor.Annotated{term: {:array, [_, ex_mem_ann]}}}]} = r_mem_ann.term

    assert {:array,
            [%Cbor.Annotated{term: {:uint, 1199}}, %Cbor.Annotated{term: {:uint, 340_000}}]} =
             ex_mem_ann.term

    legacy_wits =
      {:map,
       [
         {{:uint, 0}, {:array, [{:array, [{:bytes, vk1}, {:bytes, sig1}]}]}},
         {{:uint, 5},
          {:array,
           [
             {:array,
              [{:uint, 0}, {:uint, 0}, {:uint, 0}, {:array, [{:uint, 500}, {:uint, 900}]}]}
           ]}}
       ]}

    legacy_raw = Cbor.encode({:array, [body, legacy_wits, {:simple, 20}, {:simple, 22}]})
    legacy_muts = Conformance.DiffFuzz.MempoolMirror.build_mutations(legacy_raw) |> Map.new()

    assert Map.has_key?(legacy_muts, "exunits_mem_minus_1")
    assert Map.has_key?(legacy_muts, "exunits_steps_minus_1")
    refute Map.has_key?(legacy_muts, "ttl_minus_1")

    assert {:ok, %Cbor.Annotated{term: {:array, [_, w_l_steps, is_valid_l, _]}}} =
             Cbor.decode(legacy_muts["flip_is_valid"])

    assert is_valid_l.term == {:simple, 21}
    assert {:map, _} = w_l_steps.term

    assert {:ok, %Cbor.Annotated{term: {:array, [_, w_steps, _, _]}}} =
             Cbor.decode(legacy_muts["exunits_steps_minus_1"])

    assert {:map, w_steps_entries} = w_steps.term
    {_, r_steps_ann} = Enum.find(w_steps_entries, fn {k, _} -> k.term == {:uint, 5} end)

    assert {:array, [%Cbor.Annotated{term: {:array, [_, _, _, ex_steps_ann]}}]} =
             r_steps_ann.term

    assert {:array, [%Cbor.Annotated{term: {:uint, 500}}, %Cbor.Annotated{term: {:uint, 899}}]} =
             ex_steps_ann.term
  end

  test "MempoolMirror.extract_block_txs decodes concatenated era-7 Conway blocks with valid and invalid txs" do
    vk1 = :binary.copy(<<0x01>>, 32)
    sig1 = :binary.copy(<<0xAA>>, 64)
    in0 = :binary.copy(<<0x31>>, 32)
    in1 = :binary.copy(<<0x32>>, 32)
    addr = <<0x60>> <> :binary.copy(<<0x22>>, 28)

    b0 =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in0}, {:uint, 0}]}]}}},
         {{:uint, 1},
          {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}]}},
         {{:uint, 2}, {:uint, 200_000}}
       ]}

    b1 =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in1}, {:uint, 1}]}]}}},
         {{:uint, 1},
          {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 3_000_000}}]}]}},
         {{:uint, 2}, {:uint, 210_000}}
       ]}

    w0 =
      {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, vk1}, {:bytes, sig1}]}]}}}]}

    w1 =
      {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, vk1}, {:bytes, sig1}]}]}}}]}

    aux1 = {:map, [{{:uint, 0}, {:text, "meta1"}}]}

    blk =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [
              {:array, [{:array, []}, {:bytes, <<>>}]},
              {:array, [b0, b1]},
              {:array, [w0, w1]},
              {:map, [{{:uint, 1}, aux1}]},
              {:array, [{:uint, 1}]}
            ]}
         ]}
      )

    txs = Conformance.DiffFuzz.MempoolMirror.extract_block_txs(blk <> blk)
    assert length(txs) == 4
    [first, second | _] = txs
    assert first.era_idx == 6
    assert second.era_idx == 6

    assert {:ok, %Cbor.Annotated{term: {:array, [_, _, v0, a0]}}} = Cbor.decode(first.raw_tx)
    assert v0.term == {:simple, 21}
    assert a0.term == {:simple, 22}

    assert {:ok, %Cbor.Annotated{term: {:array, [_, _, v1, a1]}}} = Cbor.decode(second.raw_tx)
    assert v1.term == {:simple, 20}
    assert {:map, _} = a1.term
  end

  test "MempoolMirror CLI treats --max-txs 0 as unlimited and preserves omission or explicit integer" do
    base = ["--cnode-socket", "/tmp/c.sock", "--tonic-socket", "/tmp/t.sock"]

    zero_opts = Mix.Tasks.Conformance.MempoolMirror.parse_run_opts(base ++ ["--max-txs", "0"])
    assert Keyword.fetch!(zero_opts, :max_txs) == :infinity

    default_opts = Mix.Tasks.Conformance.MempoolMirror.parse_run_opts(base)
    refute Keyword.has_key?(default_opts, :max_txs)

    capped_opts = Mix.Tasks.Conformance.MempoolMirror.parse_run_opts(base ++ ["--max-txs", "50"])
    assert Keyword.fetch!(capped_opts, :max_txs) == 50
  end

  test "MempoolMirror.stop?/1 honors :infinity vs integer max_txs caps" do
    future_deadline = System.monotonic_time(:millisecond) + 60_000

    refute Conformance.DiffFuzz.MempoolMirror.stop?(%{
             max_txs: :infinity,
             live_seen: 1000,
             deadline_ms: future_deadline
           })

    assert Conformance.DiffFuzz.MempoolMirror.stop?(%{
             max_txs: 200,
             live_seen: 200,
             deadline_ms: future_deadline
           })

    refute Conformance.DiffFuzz.MempoolMirror.stop?(%{
             max_txs: 200,
             live_seen: 199,
             deadline_ms: future_deadline
           })
  end

  test "N2CClient.classify_pair_status/4 distinguishes oracle timeouts from protocol disconnects" do
    assert Conformance.DiffFuzz.N2CClient.classify_pair_status(
             :disconnect,
             {:recv_error, :timeout},
             :reject,
             "BadInputsUTxO"
           ) == :oracle_timeout_tonic_reject

    assert Conformance.DiffFuzz.N2CClient.classify_pair_status(
             :disconnect,
             :timeout,
             :reject,
             "already_in_mempool"
           ) == :oracle_timeout_tonic_reject

    assert Conformance.DiffFuzz.N2CClient.classify_pair_status(
             :disconnect,
             {:recv_error, :closed},
             :reject,
             "BadInputsUTxO"
           ) == :oracle_disconnect_vs_tonic_ledger_reject

    assert Conformance.DiffFuzz.N2CClient.classify_pair_status(
             :disconnect,
             {:recv_error, :closed},
             :reject,
             "DecodingFailure"
           ) == :oracle_disconnect_tonic_decode_fail

    assert Conformance.DiffFuzz.N2CClient.classify_pair_status(
             :disconnect,
             {:recv_error, :timeout},
             :accept,
             "accept"
           ) == :accept_vs_reject
  end
end
