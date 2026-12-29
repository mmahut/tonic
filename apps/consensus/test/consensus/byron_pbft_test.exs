defmodule Consensus.ByronPbftTest do
  use ExUnit.Case, async: true

  alias Codec.Byron
  alias Consensus.Byron.{Pbft, State}

  defp decode_entries_from_chunk(imm_dir, chunk) do
    chunk_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))
    sec_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

    entries =
      for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
            _::64 <- sec_bin>> do
        {block_offset, header_hash}
      end

    offsets = Enum.map(entries, &elem(&1, 0)) |> Enum.drop(1) |> Kernel.++([byte_size(chunk_bin)])

    Enum.zip(entries, offsets)
    |> Enum.map(fn {{offset, hash}, next_offset} ->
      {binary_part(chunk_bin, offset, next_offset - offset), hash}
    end)
  end

  defp make_signed_test_env(opts \\ []) do
    k = Keyword.get(opts, :k, 5)
    pm = 42
    pm_raw = Cbor.encode({:uint, pm})
    iss_seed = :crypto.strong_rand_bytes(32)
    del_seed = :crypto.strong_rand_bytes(32)
    {:ok, iss_pk32} = Crypto.ed25519_derive_public(iss_seed)
    {:ok, del_pk32} = Crypto.ed25519_derive_public(del_seed)
    iss_xpub = iss_pk32 <> :crypto.strong_rand_bytes(32)
    del_xpub = del_pk32 <> :crypto.strong_rand_bytes(32)
    iss_hash = Codec.Byron.Address.key_hash(iss_xpub)
    del_hash = Codec.Byron.Address.key_hash(del_xpub)

    omega_raw = Cbor.encode({:uint, 0})
    cert_msg = <<0x0A>> <> pm_raw <> Cbor.encode({:bytes, "00" <> del_xpub <> omega_raw})
    {:ok, cert_sig} = Crypto.ed25519_sign(iss_seed, cert_msg)

    cert_cbor =
      {:array, [{:uint, 0}, {:bytes, iss_xpub}, {:bytes, del_xpub}, {:bytes, cert_sig}]}

    genesis_hash = :crypto.strong_rand_bytes(32)

    state = %State{
      genesis_hash: genesis_hash,
      protocol_magic: pm,
      protocol_magic_raw: pm_raw,
      k: k,
      epoch_slots: k * 10,
      pbft_threshold: {1, 5},
      last_slot: :origin,
      last_hash: genesis_hash,
      chain_difficulty: 0,
      boot_stakeholders: MapSet.new([iss_hash]),
      delegations: %{iss_hash => del_hash},
      delegate_to_genesis: %{del_hash => iss_hash},
      scheduled_delegations: [],
      recent_signers: :queue.new(),
      recent_signers_len: 0,
      signer_counts: %{},
      max_header_size: 2_000_000,
      max_block_size: 2_000_000
    }

    build_block = fn prev_hash, epoch, slot_in_epoch, diff ->
      empty_merkle = Crypto.blake2b_256("")
      empty_wit = Crypto.blake2b_256(<<0x9F, 0xFF>>)
      empty_dlg_raw = Cbor.encode({:array, []})
      empty_upd_raw = Cbor.encode({:array, [{:array, []}, {:array, []}]})
      extra_cbor = {:array, [{:map, []}]}
      extra_raw = Cbor.encode(extra_cbor)
      extra_proof = Crypto.blake2b_256(extra_raw)

      proof_cbor =
        {:array,
         [
           {:array, [{:uint, 0}, {:bytes, empty_merkle}, {:bytes, empty_wit}]},
           {:array, [{:uint, 3}, {:bytes, <<0::256>>}]},
           {:bytes, Crypto.blake2b_256(empty_dlg_raw)},
           {:bytes, Crypto.blake2b_256(empty_upd_raw)}
         ]}

      slot_cbor = {:array, [{:uint, epoch}, {:uint, slot_in_epoch}]}
      diff_cbor = {:array, [{:uint, diff}]}

      exdata_cbor =
        {:array,
         [
           {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]},
           {:array, [{:text, "tonic"}, {:uint, 1}]},
           {:map, []},
           {:bytes, extra_proof}
         ]}

      to_sign =
        Cbor.encode(
          {:array,
           [
             {:bytes, prev_hash},
             proof_cbor,
             slot_cbor,
             diff_cbor,
             exdata_cbor
           ]}
        )

      {:ok, blk_sig} = Crypto.ed25519_sign(del_seed, "01" <> iss_xpub <> <<0x09>> <> pm_raw <> to_sign)

      header_cbor =
        {:array,
         [
           {:uint, pm},
           {:bytes, prev_hash},
           proof_cbor,
           {:array,
            [
              slot_cbor,
              {:bytes, iss_xpub},
              diff_cbor,
              {:array, [{:uint, 2}, {:array, [cert_cbor, {:bytes, blk_sig}]}]}
            ]},
           exdata_cbor
         ]}

      body_cbor =
        {:array,
         [
           {:array, []},
           {:array, [{:uint, 3}, {:tag, 258, {:array, []}}]},
           {:raw, empty_dlg_raw},
           {:raw, empty_upd_raw}
         ]}

      wrapped = Cbor.encode({:array, [{:uint, 1}, {:array, [header_cbor, body_cbor, extra_cbor]}]})
      {:ok, blk} = Byron.decode_wrapped_block(wrapped, epoch_slots: k * 10)
      blk
    end

    {state, build_block}
  end

  test "validates signed Byron block and enforces prev_hash, body proofs, and PBFT window" do
    {state, build_block} = make_signed_test_env(k: 5)
    blk0 = build_block.(state.genesis_hash, 0, 1, 0)
    assert {:ok, st1} = Pbft.validate_block(blk0, state)
    assert st1.last_hash == blk0.header_hash
    assert st1.last_slot == {:slot, 1}

    blk1_same_signer = build_block.(st1.last_hash, 0, 2, 1)
    assert {:error, {:pbft_threshold_exceeded, _, 2, 1}} = Pbft.validate_block(blk1_same_signer, st1)

    bad_prev = build_block.(<<9::256>>, 0, 2, 1)
    assert {:error, {:prev_hash_mismatch, _, _}} = Pbft.validate_block(bad_prev, st1)

    tampered = put_in(blk0.header.body_proof.tx_count, 99)
    assert {:error, {:byron_tx_count_mismatch, 0, 99}} = Pbft.validate_block(tampered, state)
  end

  test "rejects light delegation block signatures" do
    {state, build_block} = make_signed_test_env()
    blk = build_block.(state.genesis_hash, 0, 1, 0)
    light_blk = put_in(blk.header.block_signature, {:light, <<>>})

    assert {:error, :light_delegation_unsupported} =
             Pbft.verify_block_signature(state.protocol_magic_raw, light_blk.header)
  end

  test "accepts Byron block where headerGenesisKey differs from cert issuer_pk and rejects EBB over 2MB" do
    {state, build_block} = make_signed_test_env(k: 5)
    blk0 = build_block.(state.genesis_hash, 0, 1, 0)
    other_cert_issuer = :crypto.strong_rand_bytes(64)
    {:heavy, cert, sig} = blk0.header.block_signature
    mismatched_cert_blk = put_in(blk0.header.block_signature, {:heavy, %{cert | issuer_pk: other_cert_issuer}, sig})
    assert {:ok, _st1} = Pbft.validate_block(mismatched_cert_blk, state)

    ebb_header = %{
      protocol_magic: state.protocol_magic,
      prev_hash: state.last_hash,
      slot: 0,
      block_no: 0,
      body_proof: Crypto.blake2b_256(<<>>)
    }

    oversized_ebb = %{
      is_ebb: true,
      header: ebb_header,
      header_hash: :crypto.strong_rand_bytes(32),
      body_raw: <<>>,
      raw_block: :binary.copy(<<0>>, 2_000_001)
    }

    assert {:error, {:byron_ebb_too_large, 2_000_001, 2_000_000}} =
             Pbft.validate_block(oversized_ebb, state)
  end

  test "validates all 46 real Preprod Byron blocks across chunks 0..3 from genesis" do
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    genesis_path =
      "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node/preprod/byron-genesis.json"

    if File.exists?(Path.join(imm_dir, "00000.chunk")) and File.exists?(genesis_path) do
      raw = File.read!(genesis_path)
      j = :json.decode(raw)
      pm = j["protocolConsts"]["protocolMagic"]
      pm_raw = Cbor.encode({:uint, pm})
      k = j["protocolConsts"]["k"]

      boot =
        j["bootStakeholders"]
        |> Map.keys()
        |> Enum.map(&Base.decode16!(&1, case: :mixed))
        |> MapSet.new()

      delegations =
        Map.new(j["heavyDelegation"], fn {hex_kh, hd} ->
          kh = Base.decode16!(hex_kh, case: :mixed)
          del_pk = Base.decode64!(hd["delegatePk"])
          {kh, Codec.Byron.Address.key_hash(del_pk)}
        end)

      del_to_gen = Map.new(delegations, fn {kh, d} -> {d, kh} end)

      gen_hash =
        Base.decode16!(
          "d4b8de7a11d929a323373cbab6c1a9bdc931beffff11db111cf9d57356ee1937",
          case: :lower
        )

      init_state = %State{
        genesis_hash: gen_hash,
        protocol_magic: pm,
        protocol_magic_raw: pm_raw,
        k: k,
        epoch_slots: k * 10,
        pbft_threshold: {1, 5},
        last_slot: :origin,
        last_hash: gen_hash,
        chain_difficulty: 0,
        boot_stakeholders: boot,
        delegations: delegations,
        delegate_to_genesis: del_to_gen,
        scheduled_delegations: [],
        recent_signers: :queue.new(),
        recent_signers_len: 0,
        signer_counts: %{},
        max_header_size: 2_000_000,
        max_block_size: 2_000_000
      }

      blocks =
        Enum.flat_map(0..3, fn chunk -> decode_entries_from_chunk(imm_dir, chunk) end)

      {final_state, count} =
        Enum.reduce(blocks, {init_state, 0}, fn {raw_blk, _expected_hash}, {st, n} ->
          assert {:ok, blk} = Byron.decode_wrapped_block(raw_blk, epoch_slots: k * 10)
          assert {:ok, next_st} = Pbft.validate_block(blk, st)
          {next_st, n + 1}
        end)

      assert count == 46
      assert final_state.chain_difficulty == 45
    end
  end
end
