defmodule Conformance.DiffFuzzTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.{CborMutator, Mutators}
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
end
