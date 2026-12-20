defmodule Consensus.TpraosPreprodTest do
  use ExUnit.Case, async: true

  alias Consensus.Praos.{HeaderValidator, LeaderThreshold, State}
  alias Consensus.SlotClock
  alias Consensus.Tpraos.HeaderValidator, as: TpraosValidator
  alias Consensus.Tpraos.{Overlay, Vrf}

  @preprod_imm_dir "/home/spark/code/tonic/oracle/data/preprod/db/immutable"
  @preprod_shelley_genesis "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node/preprod/shelley-genesis.json"

  defp read_chunk_blocks(imm_dir, chunk) do
    chunk_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))
    sec_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

    entries =
      for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
            _::64 <- sec_bin>> do
        {block_offset, header_hash}
      end

    offsets = Enum.map(entries, &elem(&1, 0)) |> Enum.drop(1) |> Kernel.++([byte_size(chunk_bin)])

    Enum.zip(entries, offsets)
    |> Enum.map(fn {{offset, expected_hash}, next_offset} ->
      {binary_part(chunk_bin, offset, next_offset - offset), expected_hash}
    end)
  end

  test "Overlay schedule classifies slots across d=0, d=1, and d=1/2" do
    gk1 = <<1::224>>
    gk2 = <<2::224>>
    gk3 = <<3::224>>

    gen_delegs = %{
      gk3 => %{delegate: <<30::224>>, vrf: <<31::256>>},
      gk1 => %{delegate: <<10::224>>, vrf: <<11::256>>},
      gk2 => %{delegate: <<20::224>>, vrf: <<21::256>>}
    }

    assert Overlay.is_overlay_slot?(86400, {0, 1}, 86400) == false
    assert Overlay.lookup(86400, gen_delegs, {0, 1}, {1, 20}, 86400) == :not_overlay

    assert Overlay.is_overlay_slot?(86400, {1, 1}, 86400) == true
    assert Overlay.is_overlay_slot?(86400, {1, 1}, 86401) == true
    assert {:active_slot, ^gk1, %{delegate: <<10::224>>}} =
             Overlay.lookup(86400, gen_delegs, {1, 1}, {1, 20}, 86400)
    assert Overlay.lookup(86400, gen_delegs, {1, 1}, {1, 20}, 86401) == :non_active_slot
    assert {:active_slot, ^gk2, %{delegate: <<20::224>>}} =
             Overlay.lookup(86400, gen_delegs, {1, 1}, {1, 20}, 86420)
    assert {:active_slot, ^gk3, %{delegate: <<30::224>>}} =
             Overlay.lookup(86400, gen_delegs, {1, 1}, {1, 20}, 86440)
    assert {:active_slot, ^gk1, %{delegate: <<10::224>>}} =
             Overlay.lookup(86400, gen_delegs, {1, 1}, {1, 20}, 86460)

    assert Overlay.is_overlay_slot?(100, {1, 2}, 100) == true
    assert Overlay.is_overlay_slot?(100, {1, 2}, 101) == false
    assert Overlay.is_overlay_slot?(100, {1, 2}, 102) == true
    assert {:active_slot, ^gk1, _} = Overlay.lookup(100, gen_delegs, {1, 2}, {1, 20}, 100)
    assert Overlay.lookup(100, gen_delegs, {1, 2}, {1, 20}, 101) == :not_overlay
    assert Overlay.lookup(100, gen_delegs, {1, 2}, {1, 20}, 102) == :non_active_slot
    assert {:active_slot, ^gk2, _} = Overlay.lookup(100, gen_delegs, {1, 2}, {1, 20}, 140)
  end

  test "TPraos VRF prove/verify and 512-bit leader threshold" do
    {:ok, {vkey, skey}} = Crypto.vrf_keypair_from_seed(<<42::256>>)
    eta0 = {:nonce, Crypto.blake2b_256("tpraos-test-nonce")}
    slot = 950_405

    assert {:ok, {n_out, n_proof}} = Vrf.prove_nonce_vrf(skey, slot, eta0)
    assert {:ok, ^n_out} = Vrf.verify_nonce_vrf(vkey, slot, eta0, n_out, n_proof)
    assert {:nonce, Crypto.blake2b_256(n_out)} == Vrf.nonce_value(n_out)

    assert {:ok, {l_out, l_proof}} = Vrf.prove_leader_vrf(skey, slot, eta0)
    assert {:ok, ^l_out} = Vrf.verify_leader_vrf(vkey, slot, eta0, l_out, l_proof)
    assert Vrf.leader_value_512(l_out) == :binary.decode_unsigned(l_out, :big)

    assert {:error, :vrf_output_mismatch} =
             Vrf.verify_leader_vrf(vkey, slot, eta0, n_out, l_proof)

    cert_max_512 = LeaderThreshold.cert_max_512()
    assert LeaderThreshold.check_leader_nat_value_512(0, {1, 100}, {1, 20}) == true
    assert LeaderThreshold.check_leader_nat_value_512(cert_max_512 - 1, {1, 2}, {1, 20}) == false
  end

  @tag :slow
  @tag timeout: 300_000
  test "replays Preprod chunks 4..24 across Shelley epoch 4 and Allegra epoch 5 boundary" do
    if File.exists?(Path.join(@preprod_imm_dir, "00004.chunk")) and
         File.exists?(@preprod_shelley_genesis) do
      genesis_raw = File.read!(@preprod_shelley_genesis)
      genesis = JSON.decode!(genesis_raw)

      gen_delegs =
        Map.new(genesis["genDelegs"], fn {k, v} ->
          {Base.decode16!(k, case: :lower),
           %{
             delegate: Base.decode16!(v["delegate"], case: :lower),
             vrf: Base.decode16!(v["vrf"], case: :lower)
           }}
        end)

      init_nonce = {:nonce, Crypto.blake2b_256(genesis_raw)}

      init_state = %State{
        last_slot: :origin,
        ocert_counters: %{},
        evolving_nonce: init_nonce,
        candidate_nonce: init_nonce,
        epoch_nonce: init_nonce,
        previous_epoch_nonce: :neutral,
        lab_nonce: :neutral,
        last_epoch_block_nonce: :neutral
      }

      clock = SlotClock.preprod()
      blocks = Enum.flat_map(4..24, &read_chunk_blocks(@preprod_imm_dir, &1))
      assert length(blocks) == 22_679

      {final_state, prev_info} =
        Enum.reduce(blocks, {init_state, nil}, fn {block_raw, expected_hash}, {st, expected_prev} ->
          assert {:ok, header, body_parts} = HeaderValidator.decode_block_header(block_raw)
          assert :ok = HeaderValidator.validate_block_body(header, body_parts)

          assert {:ok, next_st, hash} =
                   TpraosValidator.validate_header(header, st, %{},
                     clock: clock,
                     gen_delegs: gen_delegs,
                     d: {1, 1},
                     expected_prev: expected_prev
                   )

          assert hash == expected_hash

          next_prev = %{
            slot: header.body.slot,
            block_no: header.body.block_number,
            hash: hash
          }

          {next_st, next_prev}
        end)

      assert prev_info.slot > 518_400
      assert final_state.last_slot == {:at, prev_info.slot}
      assert map_size(final_state.ocert_counters) == 7
      assert final_state.previous_epoch_nonce == init_nonce
    end
  end
end
