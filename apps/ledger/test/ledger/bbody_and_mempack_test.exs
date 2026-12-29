defmodule Ledger.BbodyAndMempackTest do
  use ExUnit.Case, async: true

  alias Ledger.{MemPackTxOut, PParams, State}
  alias Ledger.Rules.Bbody

  test "BBODY rejects header protocol_version major > cur_major + 1 on Mainnet Conway" do
    block = %{
      header: %{
        body: %{
          slot: 100,
          block_number: 1,
          issuer_vkey: :binary.copy(<<0x11>>, 32),
          block_body_size: 4,
          block_body_hash: Crypto.blake2b_256(:binary.copy(Crypto.blake2b_256(<<0x80>>), 4)),
          protocol_version: {12, 0}
        }
      },
      txs: [],
      computed_body_size: 4,
      computed_body_hash: Crypto.blake2b_256(:binary.copy(Crypto.blake2b_256(<<0x80>>), 4))
    }

    st_main = %State{network_id: 1, era: :conway, pparams: %PParams{protocol_version: {10, 0}}}

    assert {:error, {:header_prot_ver_too_high, 12, 11}} =
             Bbody.apply_block(block, st_main, %{})

    ok_block = put_in(block, [:header, :body, :protocol_version], {11, 0})
    assert {:ok, next_main} = Bbody.apply_block(ok_block, st_main, %{})
    assert next_main.blocks_cur[Crypto.blake2b_224(:binary.copy(<<0x11>>, 32))] == 1

    st_test = %State{network_id: 0, era: :conway, pparams: %PParams{protocol_version: {10, 0}}}
    assert {:ok, next_test} = Bbody.apply_block(block, st_test, %{})
    assert next_test.blocks_cur[Crypto.blake2b_224(:binary.copy(<<0x11>>, 32))] == 1
  end

  test "BBODY rejects wrong body size, oversized body, and wrong body hash" do
    good_hash = Crypto.blake2b_256(:binary.copy(Crypto.blake2b_256(<<0x80>>), 4))

    base_block = %{
      header: %{
        body: %{
          slot: 100,
          block_number: 1,
          issuer_vkey: :binary.copy(<<0x11>>, 32),
          block_body_size: 4,
          block_body_hash: good_hash,
          protocol_version: {10, 0}
        }
      },
      txs: [],
      computed_body_size: 4,
      computed_body_hash: good_hash
    }

    st = %State{network_id: 0, pparams: %PParams{max_block_body_size: 100}}

    assert {:error, {:wrong_block_body_size, 5, 4}} =
             Bbody.apply_block(%{base_block | computed_body_size: 5}, st, %{})

    big =
      base_block
      |> Map.put(:computed_body_size, 101)
      |> put_in([:header, :body, :block_body_size], 101)

    assert {:error, {:block_body_too_large, 101, 100}} = Bbody.apply_block(big, st, %{})

    bad_hash = %{base_block | computed_body_hash: :binary.copy(<<0>>, 32)}
    assert {:error, {:wrong_block_body_hash, _, _}} = Bbody.apply_block(bad_hash, st, %{})

    assert {:error, {:wrong_block_era, :babbage, :conway}} =
             Bbody.apply_block(Map.put(base_block, :era, :babbage), st, %{})

    assert {:ok, _} = Bbody.apply_block(Map.put(base_block, :era, :conway), st, %{})
  end

  test "M17 & Nit: MemPackTxOut roundtrips all tags, rejects trailing bytes, and preserves legacy pointers" do
    pay = :binary.copy(<<0xAB>>, 28)
    stk = :binary.copy(<<0xCD>>, 28)
    dh = :binary.copy(<<0xEF>>, 32)
    pid = :binary.copy(<<0x22>>, 28)

    base_addr = <<0x00, pay::binary, stk::binary>>
    ent_addr = <<0x60, pay::binary>>

    cases = [
      %{
        address: base_addr,
        address_info: %{type: :base, network_id: 0, payment_cred: {0, pay}, stake_cred: {0, stk}, raw: base_addr, byron_attrs_size: 0},
        value: %{coin: 2_500_000, multiasset: %{}},
        datum: nil,
        script_ref: nil
      },
      %{
        address: base_addr,
        address_info: %{type: :base, network_id: 0, payment_cred: {0, pay}, stake_cred: {0, stk}, raw: base_addr, byron_attrs_size: 0},
        value: %{coin: 3_000_000, multiasset: %{}},
        datum: {:hash, dh},
        script_ref: nil
      },
      %{
        address: base_addr,
        address_info: %{type: :base, network_id: 0, payment_cred: {0, pay}, stake_cred: {0, stk}, raw: base_addr, byron_attrs_size: 0},
        value: %{coin: 4_000_000, multiasset: %{pid => %{"tok" => 42}}},
        datum: nil,
        script_ref: nil
      },
      %{
        address: base_addr,
        address_info: %{type: :base, network_id: 0, payment_cred: {0, pay}, stake_cred: {0, stk}, raw: base_addr, byron_attrs_size: 0},
        value: %{coin: 5_000_000, multiasset: %{pid => %{"tok" => 7}}},
        datum: {:hash, dh},
        script_ref: nil
      },
      %{
        address: ent_addr,
        address_info: %{type: :enterprise, network_id: 0, payment_cred: {0, pay}, stake_cred: nil, raw: ent_addr, byron_attrs_size: 0},
        value: %{coin: 1_500_000, multiasset: %{}},
        datum: nil,
        script_ref: nil
      },
      %{
        address: ent_addr,
        address_info: %{type: :enterprise, network_id: 0, payment_cred: {0, pay}, stake_cred: nil, raw: ent_addr, byron_attrs_size: 0},
        value: %{coin: 6_000_000, multiasset: %{}},
        datum: {:inline, %{value: {:int, 99}, raw: Cbor.encode({:uint, 99})}},
        script_ref: nil
      }
    ]

    for out <- cases do
      out_full = Map.put(out, :address_raw, out.address)
      bin = MemPackTxOut.encode(out_full)
      assert {:ok, dec} = MemPackTxOut.decode(bin)
      assert dec.address_raw == out.address
      assert dec.value == out.value
      assert dec.datum == out.datum
      assert MemPackTxOut.encode(dec) == bin
    end

    tag0_bin = MemPackTxOut.encode(Map.put(Enum.at(cases, 4), :address_raw, ent_addr))
    assert {:error, :invalid_mempack_txout_0} = MemPackTxOut.decode(tag0_bin <> <<0xFF>>)

    oversize_ptr = <<0x40, pay::binary, 0x92, 0xD0, 0x95, 0xCA, 0x00, 0x00, 0x00>>
    ptr_out = %{
      address_raw: oversize_ptr,
      address_info: %{type: :pointer, network_id: 0, payment_cred: {0, pay}, stake_cred: nil, raw: oversize_ptr, byron_attrs_size: 0},
      value: %{coin: 2_000_000, multiasset: %{}},
      datum: nil,
      script_ref: nil
    }
    ptr_bin = MemPackTxOut.encode(ptr_out)
    assert {:ok, ptr_dec} = MemPackTxOut.decode(ptr_bin)
    assert ptr_dec.address_info.type == :pointer
    assert ptr_dec.address_info.payment_cred == {0, pay}
    assert ptr_dec.address_info.stake_cred == nil
  end
end
