defmodule Consensus.LeiosCertTimingTest do
  use ExUnit.Case, async: true

  alias Consensus.Leios.CertTiming
  alias Consensus.SlotClock

  defp musashi_test_clock do
    SlotClock.devnet(
      epoch_size: 21_600,
      slot_length_ms: 1_000,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600
    )
  end

  test "min_certification_slot matches upstream Musashi 14-slot gap" do
    clock = musashi_test_clock()

    params = %{
      announcement_period_ms: 1_000,
      vote_period_ms: 4_000,
      diffusion_period_ms: 7_000
    }

    assert CertTiming.min_certification_slot(clock, params, 1_316_547, 1_316_557) == 1_316_561
    assert CertTiming.min_certification_slot(clock, params, 1_316_842, 1_316_847) == 1_316_856
    assert CertTiming.min_certification_slot(clock, params, 1_315_267, 1_315_278) == 1_315_281
    assert CertTiming.min_certification_slot(clock, nil, 1_316_547, 1_316_557) == 1_316_561
  end

  test "min_certification_slot rounds up non-integer millisecond ratios" do
    clock =
      SlotClock.devnet(
        epoch_size: 400,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 100
      )

    params = %{
      announcement_period_ms: 500,
      vote_period_ms: 1_000,
      diffusion_period_ms: 1_001
    }

    assert CertTiming.min_certification_slot(clock, params, 100, 104) == 104
  end

  test "check_certifiable enforces gap, origin, and epoch boundaries" do
    clock =
      SlotClock.devnet(
        epoch_size: 400,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 100
      )

    params = %{
      announcement_period_ms: 1_000,
      vote_period_ms: 4_000,
      diffusion_period_ms: 7_000
    }

    assert {:error, :leios_cert_without_announcement} =
             CertTiming.check_certifiable(clock, params, :origin, 10)

    assert {:error, :leios_cert_without_announcement} =
             CertTiming.check_certifiable(clock, params, nil, 10)

    assert {:error, {:leios_cert_too_young, 100, 113, 114}} =
             CertTiming.check_certifiable(clock, params, 100, 113)

    assert :ok = CertTiming.check_certifiable(clock, params, 100, 114)

    assert {:error, {:leios_cert_across_epoch_boundary, 380, 400}} =
             CertTiming.check_certifiable(clock, params, 380, 400)
  end

  test "merge_params gives on-chain pparams precedence over config" do
    cfg = %{announcement_period_ms: 1_000, vote_period_ms: 4_000, diffusion_period_ms: 7_000}
    pp = %{vote_period_ms: 6_000}

    assert %{
             announcement_period_ms: 1_000,
             vote_period_ms: 6_000,
             diffusion_period_ms: 7_000
           } = CertTiming.merge_params(cfg, pp)

    assert cfg == CertTiming.merge_params(cfg, nil)
    assert pp == CertTiming.merge_params(nil, pp)
    assert %{} == CertTiming.merge_params(nil, nil)
  end
end
