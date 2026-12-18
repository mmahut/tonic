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
    g0 = Genesis.new(clock, lop_max_tokens: 100.0, lop_drain_per_sec: 10.0, lop_token_per_header: 20.0)

    g1 = Genesis.record_peer_header(g0, :fast, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)
    g2 = Genesis.record_peer_header(g1, :slow, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)

    g3 = Genesis.record_peer_header(g2, :fast, %{slot: 20, block_no: 2, hash: <<2::256>>}, 6_000)
    assert {g4, [:slow]} = Genesis.evaluate_lop(g3, 12_000)
    assert {g5, []} = Genesis.evaluate_lop(%{g4 | gsm_state: :caught_up}, 50_000)
    assert g5.peer_buckets.fast.tokens == 10.0
  end

  test "tracks peer header forks, locks LoE at fork slot, handles rollbacks, and evicts sparser long-range fork via GDD" do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, sgen_window_slots: 100)

    h1 = <<1::256>>
    h2 = <<2::256>>

    g1 =
      g0
      |> Genesis.record_peer_header(:honest, %{slot: 10, block_no: 1, hash: h1, prev_hash: nil}, 1_000)
      |> Genesis.record_peer_header(:honest, %{slot: 20, block_no: 2, hash: h2, prev_hash: h1}, 1_100)
      |> Genesis.record_peer_header(:adv, %{slot: 10, block_no: 1, hash: h1, prev_hash: nil}, 1_000)
      |> Genesis.record_peer_header(:adv, %{slot: 20, block_no: 2, hash: h2, prev_hash: h1}, 1_100)

    refute Genesis.diverged?(g1)
    assert Genesis.loe_anchor_slot(g1) == 20
    assert Genesis.evaluate_gdd(g1) == :ok

    ha3 = <<103::256>>
    hb3 = <<203::256>>

    g2 =
      g1
      |> Genesis.record_peer_header(:adv, %{slot: 50, block_no: 3, hash: hb3, prev_hash: h2}, 1_200)
      |> Genesis.record_peer_header(:adv, %{slot: 120, block_no: 4, hash: <<204::256>>, prev_hash: hb3}, 1_300)
      |> Genesis.record_peer_header(:honest, %{slot: 30, block_no: 3, hash: ha3, prev_hash: h2}, 1_400)

    assert Genesis.diverged?(g2)
    assert Genesis.loe_anchor_slot(g2) == 20
    assert Genesis.evaluate_gdd(g2) == :ok

    g3 =
      g2
      |> Genesis.record_peer_header(:honest, %{slot: 60, block_no: 4, hash: <<104::256>>, prev_hash: ha3}, 1_500)
      |> Genesis.record_peer_header(:honest, %{slot: 90, block_no: 5, hash: <<105::256>>, prev_hash: <<104::256>>}, 1_600)
      |> Genesis.record_peer_header(:honest, %{slot: 120, block_no: 6, hash: <<106::256>>, prev_hash: <<105::256>>}, 1_700)

    assert Genesis.evaluate_gdd(g3) == {:disconnect, [:adv]}

    g_rb = Genesis.record_peer_rollback(g3, :adv, {20, h2})
    refute Genesis.diverged?(g_rb)
    assert Genesis.loe_anchor_slot(g_rb) == 20
    assert Genesis.evaluate_gdd(g_rb) == :ok
  end
end
