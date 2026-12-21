defmodule Consensus.GenesisTest do
  use ExUnit.Case, async: true

  alias Consensus.{Genesis, SlotClock}

  test "GSM transitions between :catching_up and :caught_up with hysteresis" do
    clock = SlotClock.preprod()
    g = Genesis.new(clock, caught_up_margin_slots: 100, fall_behind_margin_slots: 300)
    assert g.gsm_state == :catching_up

    {g1, :unchanged} = Genesis.update_gsm(g, 800, 1_000)
    assert g1.gsm_state == :catching_up

    {g2, {:transition, :caught_up}} = Genesis.update_gsm(g1, 950, 1_000)
    assert g2.gsm_state == :caught_up

    {g3, :unchanged} = Genesis.update_gsm(g2, 950, 1_200)
    assert g3.gsm_state == :caught_up

    {g4, {:transition, :catching_up}} = Genesis.update_gsm(g3, 950, 1_300)
    assert g4.gsm_state == :catching_up
  end

  test "LoE anchor tracks minimum peer tip while catching up and returns nil when caught up" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock)
    assert Genesis.loe_anchor_slot(g0) == nil

    g1 =
      g0
      |> Genesis.record_peer_header(:p1, %{slot: 10_000, block_no: 500, hash: <<1::256>>}, 1_000)
      |> Genesis.record_peer_header(:p2, %{slot: 5_000, block_no: 250, hash: <<2::256>>}, 1_000)

    assert Genesis.loe_anchor_slot(g1) == 5_000

    g2 = Genesis.remove_peer(g1, :p2)
    assert Genesis.loe_anchor_slot(g2) == 10_000

    {g3, {:transition, :caught_up}} = Genesis.update_gsm(g2, 10_000, 10_000)
    assert Genesis.loe_anchor_slot(g3) == nil
  end

  test "GDD disconnects strictly less dense candidate peers" do
    clock = SlotClock.preprod()
    g = Genesis.new(clock)

    assert :ok =
             Genesis.evaluate_gdd(g, %{
               p1: %{fork_slot: 100, blocks_in_window: 400},
               p2: %{fork_slot: 100, blocks_in_window: 400}
             })

    assert {:disconnect, [:p2]} =
             Genesis.evaluate_gdd(g, %{
               p1: %{fork_slot: 100, blocks_in_window: 500},
               p2: %{fork_slot: 100, blocks_in_window: 200},
               p3: %{fork_slot: 100, blocks_in_window: 500}
             })
  end

  test "LoP drains bucket over time and flags exhausted peers while catching up" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, lop_max_tokens: 100, lop_drain_per_sec: 10, lop_token_per_header: 20)

    g1 = Genesis.record_peer_header(g0, :fast, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)
    g2 = Genesis.record_peer_header(g1, :slow, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)

    g3 = Genesis.record_peer_header(g2, :fast, %{slot: 20, block_no: 2, hash: <<2::256>>}, 6_000)
    assert {g4, [:slow]} = Genesis.evaluate_lop(g3, 12_000)
    assert {g5, []} = Genesis.evaluate_lop(%{g4 | gsm_state: :caught_up}, 50_000)
    assert g5.peer_buckets.fast.tokens == 10
  end

  test "tracks peer header forks, locks LoE at fork slot, handles rollbacks, and evicts sparser long-range fork via GDD" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    h1 = <<1::256>>
    h2 = <<2::256>>

    g1 =
      g0
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 10, block_no: 1, hash: h1, prev_hash: nil},
        1_000
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_100
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 10, block_no: 1, hash: h1, prev_hash: nil},
        1_000
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_100
      )

    refute Genesis.diverged?(g1)
    assert Genesis.loe_anchor_slot(g1) == 20
    assert Genesis.evaluate_gdd(g1) == :ok

    ha3 = <<103::256>>
    hb3 = <<203::256>>

    g2 =
      g1
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 50, block_no: 3, hash: hb3, prev_hash: h2},
        1_200
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 120, block_no: 4, hash: <<204::256>>, prev_hash: hb3},
        1_300
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 30, block_no: 3, hash: ha3, prev_hash: h2},
        1_400
      )

    assert Genesis.diverged?(g2)
    assert Genesis.loe_anchor_slot(g2) == 20
    assert Genesis.evaluate_gdd(g2) == :ok

    g3 =
      g2
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 60, block_no: 4, hash: <<104::256>>, prev_hash: ha3},
        1_500
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 90, block_no: 5, hash: <<105::256>>, prev_hash: <<104::256>>},
        1_600
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 120, block_no: 6, hash: <<106::256>>, prev_hash: <<105::256>>},
        1_700
      )

    assert Genesis.evaluate_gdd(g3) == {:disconnect, [:adv]}

    g_rb = Genesis.record_peer_rollback(g3, :adv, {20, h2})
    refute Genesis.diverged?(g_rb)
    assert Genesis.loe_anchor_slot(g_rb) == 20
    assert Genesis.evaluate_gdd(g_rb) == :ok
  end

  test "honest peers with staggered or disjoint windows do not trigger false fork or GDD" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    h1 = <<11::256>>
    h2 = <<12::256>>
    h3 = <<13::256>>
    h4 = <<14::256>>
    h5 = <<15::256>>
    h6 = <<16::256>>

    g1 =
      g0
      |> Genesis.record_peer_header(
        :p_old,
        %{slot: 10, block_no: 1, hash: h1, prev_hash: nil},
        1_000
      )
      |> Genesis.record_peer_header(
        :p_old,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_100
      )
      |> Genesis.record_peer_header(
        :p_new,
        %{slot: 40, block_no: 4, hash: h4, prev_hash: h3},
        1_200
      )
      |> Genesis.record_peer_header(
        :p_new,
        %{slot: 150, block_no: 5, hash: h5, prev_hash: h4},
        1_300
      )

    refute Genesis.diverged?(g1)
    assert Genesis.loe_anchor_slot(g1) == 20
    assert Genesis.evaluate_gdd(g1) == :ok

    g2 =
      g1
      |> Genesis.record_peer_header(
        :p_mid,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_400
      )
      |> Genesis.record_peer_header(
        :p_mid,
        %{slot: 30, block_no: 3, hash: h3, prev_hash: h2},
        1_450
      )
      |> Genesis.record_peer_header(
        :p_mid,
        %{slot: 40, block_no: 4, hash: h4, prev_hash: h3},
        1_500
      )
      |> Genesis.record_peer_header(
        :p_mid,
        %{slot: 150, block_no: 5, hash: h5, prev_hash: h4},
        1_550
      )
      |> Genesis.record_peer_header(
        :p_mid,
        %{slot: 160, block_no: 6, hash: h6, prev_hash: h5},
        1_600
      )

    refute Genesis.diverged?(g2)
    assert Genesis.loe_anchor_slot(g2) == 20
    assert Genesis.evaluate_gdd(g2) == :ok
  end

  test "fast honest peer trimming old headers does not falsely diverge from slower peer" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 10)

    g1 =
      g0
      |> Genesis.record_peer_header(
        :slow,
        %{slot: 10, block_no: 1, hash: <<1::256>>, prev_hash: nil},
        1_000
      )
      |> Genesis.record_peer_header(
        :slow,
        %{slot: 20, block_no: 2, hash: <<2::256>>, prev_hash: <<1::256>>},
        1_100
      )

    g2 =
      Enum.reduce(1..16_390, g1, fn i, acc ->
        hash = <<i::256>>
        prev = if i == 1, do: nil, else: <<i - 1::256>>

        Genesis.record_peer_header(
          acc,
          :fast,
          %{slot: i * 10, block_no: i, hash: hash, prev_hash: prev},
          2_000 + i
        )
      end)

    refute Genesis.diverged?(g2)
    assert Genesis.evaluate_gdd(g2) == :ok
  end

  test "genuine fork immediately after shared prev_hash and late third honest peer avoid false eviction" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    h2 = <<22::256>>
    ha3 = <<123::256>>
    hb3 = <<223::256>>

    g1 =
      g0
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 30, block_no: 3, hash: ha3, prev_hash: h2},
        1_000
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 60, block_no: 4, hash: <<124::256>>, prev_hash: ha3},
        1_100
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 90, block_no: 5, hash: <<125::256>>, prev_hash: <<124::256>>},
        1_200
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 140, block_no: 6, hash: <<126::256>>, prev_hash: <<125::256>>},
        1_300
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 50, block_no: 3, hash: hb3, prev_hash: h2},
        1_400
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 140, block_no: 4, hash: <<224::256>>, prev_hash: hb3},
        1_500
      )

    assert Genesis.diverged?(g1)
    assert Genesis.loe_anchor_slot(g1) == 29
    assert Genesis.evaluate_gdd(g1) == {:disconnect, [:adv]}

    g2 =
      g1
      |> Genesis.record_peer_header(
        :late_honest,
        %{slot: 90, block_no: 5, hash: <<125::256>>, prev_hash: <<124::256>>},
        1_600
      )
      |> Genesis.record_peer_header(
        :late_honest,
        %{slot: 140, block_no: 6, hash: <<126::256>>, prev_hash: <<125::256>>},
        1_700
      )

    assert Genesis.diverged?(g2)
    assert Genesis.evaluate_gdd(g2) == {:disconnect, [:adv]}
  end

  test "pause_peer_lop preserves tokens while paused and reset_peers clears Genesis peer tracking" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, lop_max_tokens: 100, lop_drain_per_sec: 10, lop_token_per_header: 20)

    g1 =
      Genesis.record_peer_header(g0, :paused, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)

    g2 = Genesis.pause_peer_lop(g1, :paused, 20_000)
    assert {g3, []} = Genesis.evaluate_lop(g2, 20_000)
    assert g3.peer_buckets.paused.tokens == 100

    g4 = Genesis.reset_peers(g3)
    assert g4.peer_tips == %{}
    assert g4.peer_chains == %{}
    assert g4.peer_buckets == %{}
    assert g4.gdd_cache_fork == nil
    assert g4.gdd_window_counts == %{}
  end

  test "evaluate_gdd_cached and incremental pair_forks handle rollback, append, and 32-peer diverged catchup fast" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    h1 = <<10::256>>
    h2 = <<20::256>>
    ha3 = <<103::256>>
    hb3 = <<203::256>>

    g1 =
      g0
      |> Genesis.record_peer_header(:honest, %{slot: 10, block_no: 1, hash: h1}, 1_000)
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_010
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 30, block_no: 3, hash: ha3, prev_hash: h2},
        1_020
      )
      |> Genesis.record_peer_header(:adv, %{slot: 10, block_no: 1, hash: h1}, 1_030)
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 20, block_no: 2, hash: h2, prev_hash: h1},
        1_040
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 50, block_no: 3, hash: hb3, prev_hash: h2},
        1_050
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 60, block_no: 4, hash: <<104::256>>, prev_hash: ha3},
        1_060
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 125, block_no: 5, hash: <<105::256>>, prev_hash: <<104::256>>},
        1_070
      )
      |> Genesis.record_peer_header(
        :adv,
        %{slot: 130, block_no: 4, hash: <<204::256>>, prev_hash: hb3},
        1_080
      )

    {g2, res1} = Genesis.evaluate_gdd_cached(g1)
    assert res1 == {:disconnect, [:adv]}
    assert g2.gdd_cache_fork == {20, 120}
    assert g2.gdd_window_counts == %{honest: 2, adv: 1}

    g3 =
      g2
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 90, block_no: 6, hash: <<106::256>>, prev_hash: <<105::256>>},
        1_090
      )
      |> Genesis.record_peer_header(
        :honest,
        %{slot: 135, block_no: 7, hash: <<107::256>>, prev_hash: <<106::256>>},
        1_095
      )

    {g4, res2} = Genesis.evaluate_gdd_cached(g3)
    assert res2 == {:disconnect, [:adv]}
    assert g4.gdd_window_counts[:honest] == 3

    g5 = Genesis.record_peer_rollback(g4, :adv, {20, h2})
    refute Genesis.diverged?(g5)
    assert {g6, :ok} = Genesis.evaluate_gdd_cached(g5)
    assert g6.gdd_cache_fork == nil

    peers = Enum.map(1..32, &:"peer_#{&1}")

    t0 = System.monotonic_time(:millisecond)

    {final_g, _res} =
      Enum.reduce(1..400, {Genesis.new(clock, sgen_window_slots: 129_600), :ok}, fn step,
                                                                                    {acc, _} ->
        slot = step * 20
        prev_h = if step == 1, do: nil, else: <<step - 1::256>>

        next_acc =
          Enum.reduce(peers, acc, fn peer, g_acc ->
            h =
              if peer == :peer_32 and step >= 10, do: <<10_000 + step::256>>, else: <<step::256>>

            hdr = %{slot: slot, block_no: step, hash: h, prev_hash: prev_h}

            g_acc
            |> Genesis.record_peer_header(peer, hdr, 10_000 + step)
            |> Genesis.evaluate_gdd_cached()
            |> elem(0)
          end)

        {next_acc, :ok}
      end)

    elapsed_ms = System.monotonic_time(:millisecond) - t0
    assert elapsed_ms < 2_000
    assert map_size(final_g.peer_chains) == 32
  end

  test "GDD does not evict late-joining honest peer when sparse attacker shares an older boundary" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    honest_headers =
      for slot <- 100..200//10 do
        idx = div(slot - 100, 10)
        prev = if idx == 0, do: <<99::256>>, else: <<1000 + idx - 1::256>>
        %{slot: slot, block_no: idx + 1, hash: <<1000 + idx::256>>, prev_hash: prev}
      end

    g1 =
      Enum.reduce(honest_headers, g0, fn hdr, acc ->
        Genesis.record_peer_header(acc, :honest_a, hdr, 1_000 + hdr.slot)
      end)

    adv_headers = [
      %{slot: 100, block_no: 1, hash: <<1000::256>>, prev_hash: <<99::256>>},
      %{slot: 120, block_no: 2, hash: <<2001::256>>, prev_hash: <<1000::256>>},
      %{slot: 160, block_no: 3, hash: <<2002::256>>, prev_hash: <<2001::256>>},
      %{slot: 200, block_no: 4, hash: <<2003::256>>, prev_hash: <<2002::256>>}
    ]

    g2 =
      Enum.reduce(adv_headers, g1, fn hdr, acc ->
        Genesis.record_peer_header(acc, :adv_b, hdr, 2_000 + hdr.slot)
      end)

    late_honest =
      Enum.filter(honest_headers, fn hdr -> hdr.slot >= 190 end)

    g3 =
      Enum.reduce(late_honest, g2, fn hdr, acc ->
        Genesis.record_peer_header(acc, :honest_c, hdr, 3_000 + hdr.slot)
      end)

    {_g4, res} = Genesis.evaluate_gdd_cached(g3)
    assert res == {:disconnect, [:adv_b]}
  end

  test "incremental pair_forks handles disjoint reconnect, non-monotonic slot, and duplicate min_slot trim" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 10)

    g1 =
      g0
      |> Genesis.record_peer_header(:p1, %{slot: 10, block_no: 1, hash: <<10::256>>}, 1_000)
      |> Genesis.record_peer_header(
        :p2,
        %{slot: 20, block_no: 2, hash: <<20::256>>, prev_hash: <<10::256>>},
        1_010
      )
      |> Genesis.record_peer_header(
        :p2,
        %{slot: 30, block_no: 3, hash: <<30::256>>, prev_hash: <<20::256>>},
        1_020
      )
      |> Genesis.record_peer_header(
        :p1,
        %{slot: 25, block_no: 3, hash: <<125::256>>, prev_hash: <<20::256>>},
        1_030
      )

    assert Genesis.loe_anchor_slot(g1) == 9

    g2 =
      g1
      |> Genesis.record_peer_header(
        :p1,
        %{slot: 50, block_no: 4, hash: <<150::256>>, prev_hash: <<125::256>>},
        1_040
      )
      |> Genesis.record_peer_header(
        :p1,
        %{slot: 40, block_no: 4, hash: <<140::256>>, prev_hash: <<20::256>>},
        1_050
      )

    assert Genesis.loe_anchor_slot(g2) == 9

    g3 =
      Genesis.new(clock, sgen_window_slots: 5)
      |> Genesis.record_peer_header(:a, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)
      |> Genesis.record_peer_header(
        :a,
        %{slot: 10, block_no: 2, hash: <<2::256>>, prev_hash: <<1::256>>},
        1_001
      )

    g3 =
      Enum.reduce(3..16_384, g3, fn i, acc ->
        Genesis.record_peer_header(
          acc,
          :a,
          %{slot: 10 + i, block_no: i, hash: <<i::256>>, prev_hash: <<i - 1::256>>},
          1_000 + i
        )
      end)

    g4 =
      g3
      |> Genesis.record_peer_header(:b, %{slot: 10, block_no: 1, hash: <<1::256>>}, 4_000)
      |> Genesis.record_peer_header(
        :b,
        %{slot: 15, block_no: 2, hash: <<99_999::256>>, prev_hash: <<1::256>>},
        4_001
      )

    assert Genesis.diverged?(g4)
    assert Genesis.loe_anchor_slot(g4) == 10

    g5 =
      Genesis.record_peer_header(
        g4,
        :a,
        %{slot: 10 + 16_385, block_no: 16_385, hash: <<16_385::256>>, prev_hash: <<16_384::256>>},
        1_000 + 16_385
      )

    assert Genesis.diverged?(g5)
    assert Genesis.loe_anchor_slot(g5) == 9
  end
end
