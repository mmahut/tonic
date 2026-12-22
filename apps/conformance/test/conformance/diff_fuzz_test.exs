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
end
