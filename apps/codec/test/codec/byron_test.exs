defmodule Codec.ByronTest do
  use ExUnit.Case, async: true

  alias Codec.Byron
  alias Codec.Byron.{Address, Block}

  test "tx_merkle_root computes Byron empty, single, and split binary Merkle trees" do
    assert Byron.tx_merkle_root([]) == Crypto.blake2b_256("")

    a = <<1, 2, 3>>
    la = Crypto.blake2b_256(<<0>> <> a)
    assert Byron.tx_merkle_root([a]) == la

    b = <<4, 5>>
    c = <<6, 7>>
    lb = Crypto.blake2b_256(<<0>> <> b)
    lc = Crypto.blake2b_256(<<0>> <> c)
    assert Byron.tx_merkle_root([a, b]) == Crypto.blake2b_256(<<1>> <> la <> lb)

    left_ab = Crypto.blake2b_256(<<1>> <> la <> lb)
    assert Byron.tx_merkle_root([a, b, c]) == Crypto.blake2b_256(<<1>> <> left_ab <> lc)
  end

  test "Address key_hash matches Preprod heavyDelegation boot stakeholder hashes and Base58 decode roundtrips" do
    issuer_pk =
      Base.decode64!(
        "UFsjehyxQAIMxEL25RxqD0itM0RCdzWprVt1W+zopM5b7U9ru9AMr/zf9lAjWaFlNOpRgrrbz7r5tRbt8wUmSg=="
      )

    assert Base.encode16(Address.key_hash(issuer_pk), case: :lower) ==
             "05d1c10e4bf3cdd4de54712531c53be75a1609b25f396ffbbe5becf1"

    assert {:ok, addr_raw} =
             Address.base58_decode(
               "FHnt4NL7yPXuYUxBF33VX5dZMBDAab2kvSNLRzCskvuKNCSDknzrQvKeQhGUw5a"
             )

    assert {:ok, decoded} = Address.decode(addr_raw)
    assert decoded.type == 0
    assert byte_size(decoded.root) == 28
    assert Map.has_key?(decoded.attrs, {:uint, 2})

    vk = :crypto.strong_rand_bytes(32)
    redeem_raw = Address.redeem_address(vk, nil)
    assert {:ok, redeem_dec} = Address.decode(redeem_raw)
    assert redeem_dec.type == 2
    assert redeem_dec.root == Address.redeem_key_hash(vk)
    assert redeem_dec.attrs == %{}

    redeem_test_raw = Address.redeem_address(vk, 1)
    assert {:ok, redeem_test_dec} = Address.decode(redeem_test_raw)
    assert redeem_test_dec.type == 2
    assert Map.get(redeem_test_dec.attrs, {:uint, 2}) == {:bytes, <<1>>}
  end

  test "decodes synthetic Byron EBB, main block with tx and witnesses, and update payload" do
    addr_raw = Address.redeem_address(<<7::256>>, 1)
    in_inner = Cbor.encode({:array, [{:bytes, <<9::256>>}, {:uint, 1}]})
    tx_in = {:array, [{:uint, 0}, {:tag, 24, {:bytes, in_inner}}]}
    tx_out = {:array, [{:raw, addr_raw}, {:uint, 1_500_000}]}
    tx_raw = Cbor.encode({:array, [{:array, [tx_in]}, {:array, [tx_out]}, {:map, []}]})
    wit_inner = Cbor.encode({:array, [{:bytes, <<11::512>>}, {:bytes, <<12::512>>}]})
    wits_raw = Cbor.encode({:array, [{:array, [{:uint, 0}, {:tag, 24, {:bytes, wit_inner}}]}]})
    tx_aux_cbor = <<0x82>> <> tx_raw <> wits_raw
    tx_payload_raw = <<0x9F>> <> tx_aux_cbor <> <<0xFF>>
    wit_hash = Crypto.blake2b_256(<<0x9F>> <> wits_raw <> <<0xFF>>)
    merkle_root = Block.tx_merkle_root([tx_raw])

    cert =
      {:array, [{:uint, 0}, {:bytes, <<1::512>>}, {:bytes, <<2::512>>}, {:bytes, <<3::512>>}]}

    dlg_payload_raw = Cbor.encode({:array, [cert]})
    dlg_proof = Crypto.blake2b_256(dlg_payload_raw)
    upd_payload_raw = Cbor.encode({:array, [{:array, []}, {:array, []}]})
    upd_proof = Crypto.blake2b_256(upd_payload_raw)
    ssc_cbor = {:array, [{:uint, 3}, {:tag, 258, {:array, []}}]}
    extra_cbor = {:array, [{:map, []}]}
    extra_raw = Cbor.encode(extra_cbor)
    extra_proof = Crypto.blake2b_256(extra_raw)

    header =
      {:array,
       [
         {:uint, 1},
         {:bytes, <<4::256>>},
         {:array,
          [
            {:array, [{:uint, 1}, {:bytes, merkle_root}, {:bytes, wit_hash}]},
            {:array, [{:uint, 3}, {:bytes, <<5::256>>}]},
            {:bytes, dlg_proof},
            {:bytes, upd_proof}
          ]},
         {:array,
          [
            {:array, [{:uint, 2}, {:uint, 15}]},
            {:bytes, <<1::512>>},
            {:array, [{:uint, 9}]},
            {:array, [{:uint, 2}, {:array, [cert, {:bytes, <<6::512>>}]}]}
          ]},
         {:array,
          [
            {:array, [{:uint, 1}, {:uint, 0}, {:uint, 0}]},
            {:array, [{:text, "cardano-sl"}, {:uint, 1}]},
            {:map, []},
            {:bytes, extra_proof}
          ]}
       ]}

    body =
      {:array,
       [{:raw, tx_payload_raw}, ssc_cbor, {:raw, dlg_payload_raw}, {:raw, upd_payload_raw}]}

    wrapped = Cbor.encode({:array, [{:uint, 1}, {:array, [header, body, extra_cbor]}]})

    assert {:ok, blk} = Byron.decode_wrapped_block(wrapped)
    assert blk.era == :byron
    assert blk.slot == 2 * 21_600 + 15
    assert blk.block_no == 9
    assert blk.header.body_proof.tx_count == 1
    assert blk.header.body_proof.tx_merkle_root == merkle_root
    assert blk.header.body_proof.witness_hash == wit_hash
    assert length(blk.body.tx_payload.txs) == 1
    [decoded_tx] = blk.body.tx_payload.txs
    assert decoded_tx.tx.inputs == [{:utxo, <<9::256>>, 1}]
    assert [%{coin: 1_500_000}] = decoded_tx.tx.outputs
    assert [{:pk_witness, <<11::512>>, <<12::512>>}] = decoded_tx.witnesses
    assert blk.body.tx_payload.witness_hash == wit_hash
    assert length(blk.body.delegations) == 1
  end

  test "decodes all 46 real Preprod Byron blocks across chunks 0..3 with matching hashes and proofs" do
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    if File.exists?(Path.join(imm_dir, "00000.chunk")) do
      count =
        Enum.reduce(0..3, 0, fn chunk, acc ->
          chunk_bin =
            File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))

          sec_bin =
            File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

          entries =
            for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
                  _::64 <- sec_bin>> do
              {block_offset, header_hash}
            end

          offsets =
            Enum.map(entries, &elem(&1, 0))
            |> Enum.drop(1)
            |> Kernel.++([byte_size(chunk_bin)])

          Enum.zip(entries, offsets)
          |> Enum.reduce(acc, fn {{block_offset, expected_hash}, next_offset}, n ->
            raw = binary_part(chunk_bin, block_offset, next_offset - block_offset)
            assert {:ok, blk} = Byron.decode_wrapped_block(raw)
            assert blk.header_hash == expected_hash

            if blk.is_ebb do
              assert blk.header.body_proof == Crypto.blake2b_256(blk.body_raw)
            else
              bp = blk.header.body_proof
              assert bp.tx_count == length(blk.body.tx_payload.txs)
              tx_raws = Enum.map(blk.body.tx_payload.txs, & &1.tx_raw)
              assert bp.tx_merkle_root == Block.tx_merkle_root(tx_raws)
              assert bp.witness_hash == blk.body.tx_payload.witness_hash
              assert bp.dlg_proof == Crypto.blake2b_256(blk.body.dlg_raw)
              assert bp.upd_proof == Crypto.blake2b_256(blk.body.upd_raw)
              assert blk.header.extra_proof == Crypto.blake2b_256(blk.extra_raw)
            end

            n + 1
          end)
        end)

      assert count == 46
    end
  end
end
