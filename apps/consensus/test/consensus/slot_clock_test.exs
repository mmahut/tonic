defmodule Consensus.SlotClockTest do
  use ExUnit.Case, async: true

  alias Consensus.SlotClock

  test "preprod HardFork era transitions match live oracle bounds" do
    clock = SlotClock.preprod()

    assert SlotClock.slot_to_epoch(clock, 0) == 0
    assert SlotClock.slot_to_epoch(clock, 86_399) == 3
    assert SlotClock.slot_to_epoch(clock, 86_400) == 4
    assert SlotClock.slot_to_epoch(clock, 518_400) == 5
    assert SlotClock.slot_to_epoch(clock, 68_774_400) == 163
    assert SlotClock.slot_to_epoch(clock, 140_140_795) == 328
    assert SlotClock.slot_to_epoch(clock, 141_131_685) == 330

    assert SlotClock.epoch_first_slot(clock, 0) == 0
    assert SlotClock.epoch_first_slot(clock, 4) == 86_400
    assert SlotClock.epoch_first_slot(clock, 163) == 68_774_400
    assert SlotClock.epoch_first_slot(clock, 328) == 140_054_400
    assert SlotClock.epoch_first_slot(clock, 329) == 140_486_400
    assert SlotClock.epoch_first_slot(clock, 330) == 140_918_400

    assert SlotClock.slot_in_epoch(clock, 141_131_685) == 213_285
    assert SlotClock.stability_window(clock) == 129_600
    assert SlotClock.randomness_stabilisation_window(clock, 140_140_795) == 172_800
    assert SlotClock.randomness_stabilisation_window(clock, 68_774_399) == 129_600
    assert SlotClock.vrf_tiebreaker_slots(clock, 140_140_795) == 5
    assert SlotClock.vrf_tiebreaker_slots(clock, 68_774_399) == :unrestricted
  end

  test "preview HardFork era transitions match Amaru era_history.rs with Conway at epoch 646" do
    clock = SlotClock.preview()

    assert SlotClock.era_for_slot(clock, 0).name == :alonzo
    assert SlotClock.era_for_slot(clock, 259_199).name == :alonzo
    assert SlotClock.era_for_slot(clock, 259_200).name == :babbage
    assert SlotClock.era_for_slot(clock, 48_556_800).name == :babbage
    assert SlotClock.era_for_slot(clock, 55_814_399).name == :babbage
    assert SlotClock.era_for_slot(clock, 55_814_400).name == :conway

    assert SlotClock.slot_to_epoch(clock, 55_728_000) == 645
    assert SlotClock.slot_to_epoch(clock, 55_814_400) == 646
    assert SlotClock.epoch_first_slot(clock, 646) == 55_814_400

    assert SlotClock.randomness_stabilisation_window(clock, 51_896_400) == 25_920
    assert SlotClock.vrf_tiebreaker_slots(clock, 51_896_400) == :unrestricted
    assert SlotClock.randomness_stabilisation_window(clock, 55_814_400) == 34_560
    assert SlotClock.vrf_tiebreaker_slots(clock, 55_814_400) == 5

    assert clock.max_major_pv == 12
    assert length(clock.eras) == 8

    clock2 = SlotClock.transition_era(clock, :dijkstra, 1525)
    assert SlotClock.era_for_slot(clock2, 131_759_999).name == :conway
    assert SlotClock.era_for_slot(clock2, 131_760_000).name == :dijkstra

    seven_era_bounds = Enum.take(SlotClock.era_bounds(clock), 7)
    assert {:ok, restored} = SlotClock.with_era_bounds(clock, seven_era_bounds)
    assert length(restored.eras) == 8
    assert List.last(restored.eras).name == :dijkstra
    assert List.last(restored.eras).start_epoch == nil
    assert {:error, :era_bounds_length_mismatch} = SlotClock.with_era_bounds(clock, [])

    too_many_bounds = SlotClock.era_bounds(clock) ++ [hd(SlotClock.era_bounds(clock))]
    assert {:error, :era_bounds_length_mismatch} = SlotClock.with_era_bounds(clock, too_many_bounds)
  end

  test "slot <-> unix_ms round-trips across Byron and Shelley+ eras" do
    clock = SlotClock.preprod()

    for slot <- [0, 1, 21_599, 86_399, 86_400, 518_400, 68_774_400, 140_140_795, 141_131_685] do
      ms = SlotClock.slot_to_unix_ms(clock, slot)
      assert {:ok, ^slot} = SlotClock.unix_ms_to_slot(clock, ms)
    end

    assert SlotClock.slot_to_unix_ms(clock, 0) == 1_654_041_600_000
    assert SlotClock.slot_to_unix_ms(clock, 86_400) == 1_655_769_600_000
    assert {:error, :before_system_start} = SlotClock.unix_ms_to_slot(clock, 1_654_041_599_999)
  end

  test "future slot clock skew check enforces 2s limit" do
    clock = SlotClock.preprod()
    slot = 140_140_795
    onset = SlotClock.slot_to_unix_ms(clock, slot)

    assert :ok == SlotClock.check_future_slot(clock, slot, onset)
    assert :ok == SlotClock.check_future_slot(clock, slot, onset + 5_000)
    assert {:delay, 1} == SlotClock.check_future_slot(clock, slot, onset - 1)
    assert {:delay, 2_000} == SlotClock.check_future_slot(clock, slot, onset - 2_000)

    assert {:error, {:slot_from_far_future, 2_001}} ==
             SlotClock.check_future_slot(clock, slot, onset - 2_001)
  end

  test "mainnet HardFork era transitions and time conversions match Cardano mainnet bounds" do
    clock = SlotClock.mainnet()

    assert SlotClock.slot_to_epoch(clock, 0) == 0
    assert SlotClock.slot_to_epoch(clock, 4_492_799) == 207
    assert SlotClock.slot_to_epoch(clock, 4_492_800) == 208
    assert SlotClock.slot_to_epoch(clock, 133_660_799) == 506
    assert SlotClock.slot_to_epoch(clock, 133_660_800) == 507

    assert SlotClock.epoch_first_slot(clock, 0) == 0
    assert SlotClock.epoch_first_slot(clock, 208) == 4_492_800
    assert SlotClock.epoch_first_slot(clock, 507) == 133_660_800

    assert SlotClock.randomness_stabilisation_window(clock, 133_660_799) == 129_600
    assert SlotClock.vrf_tiebreaker_slots(clock, 133_660_799) == :unrestricted
    assert SlotClock.randomness_stabilisation_window(clock, 133_660_800) == 172_800
    assert SlotClock.vrf_tiebreaker_slots(clock, 133_660_800) == 5

    for slot <- [0, 4_492_799, 4_492_800, 72_316_800, 133_660_800] do
      ms = SlotClock.slot_to_unix_ms(clock, slot)
      assert {:ok, ^slot} = SlotClock.unix_ms_to_slot(clock, ms)
    end

    assert SlotClock.slot_to_unix_ms(clock, 0) == 1_506_203_091_000
    assert SlotClock.slot_to_unix_ms(clock, 4_492_800) == 1_596_059_091_000
    assert SlotClock.slot_to_unix_ms(clock, 133_660_800) == 1_725_227_091_000
  end

  test "sanchonet starts in alonzo at epoch 0 and supports dynamic era transitions" do
    clock = SlotClock.sanchonet()
    assert clock.network_magic == 4
    assert clock.system_start_ms == 1_686_789_000_000
    assert SlotClock.era_for_slot(clock, 0).name == :alonzo
    assert SlotClock.era_for_slot(clock, 1_000_000).name == :alonzo
    assert SlotClock.era_for_epoch(clock, 5).name == :alonzo
    assert {:ok, 86_400} = SlotClock.unix_ms_to_slot(clock, 1_686_789_000_000 + 86_400_000)

    clock2 = SlotClock.transition_era(clock, :babbage, 2)
    assert SlotClock.era_for_slot(clock2, 172_799).name == :alonzo
    assert SlotClock.era_for_slot(clock2, 172_800).name == :babbage

    clock3 = SlotClock.transition_era(clock2, :conway, 10)
    assert SlotClock.era_for_slot(clock3, 863_999).name == :babbage
    assert SlotClock.era_for_slot(clock3, 864_000).name == :conway
    assert SlotClock.vrf_tiebreaker_slots(clock3, 864_000) == 5

    bounds = SlotClock.era_bounds(clock3)
    assert {:ok, restored} = SlotClock.with_era_bounds(SlotClock.sanchonet(), bounds)
    assert SlotClock.era_for_slot(restored, 864_000).name == :conway
  end

  test "musashi HardFork era transitions match live Dijkstra testnet bounds" do
    clock = SlotClock.musashi()

    assert clock.network_magic == 164
    assert clock.max_major_pv == 12
    assert clock.system_start_ms == 1_797_552_000_000
    assert SlotClock.era_for_slot(clock, 0).name == :dijkstra
    assert SlotClock.slot_to_epoch(clock, 151_200) == 7
    assert SlotClock.epoch_first_slot(clock, 7) == 151_200

    for slot <- [0, 21_600, 151_200] do
      ms = SlotClock.slot_to_unix_ms(clock, slot)
      assert {:ok, ^slot} = SlotClock.unix_ms_to_slot(clock, ms)
    end
  end

  test "dijkstra starts in conway at epoch 0 and supports dynamic transition to dijkstra" do
    clock = SlotClock.dijkstra()
    assert clock.network_magic == 6
    assert clock.max_major_pv == 12
    assert clock.system_start_ms == 1_792_281_600_000
    assert SlotClock.era_for_slot(clock, 0).name == :conway
    assert SlotClock.era_for_epoch(clock, 2).name == :conway
    assert {:ok, 86_400} = SlotClock.unix_ms_to_slot(clock, 1_792_281_600_000 + 86_400_000)

    clock2 = SlotClock.transition_era(clock, :dijkstra, 3)
    assert SlotClock.era_for_slot(clock2, 259_199).name == :conway
    assert SlotClock.era_for_slot(clock2, 259_200).name == :dijkstra

    bounds = SlotClock.era_bounds(clock2)
    assert {:ok, restored} = SlotClock.with_era_bounds(SlotClock.dijkstra(), bounds)
    assert SlotClock.era_for_slot(restored, 259_200).name == :dijkstra
  end
end
