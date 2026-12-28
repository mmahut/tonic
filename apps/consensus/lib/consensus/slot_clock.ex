defmodule Consensus.SlotClock do
  @enforce_keys [
    :network_magic,
    :system_start_ms,
    :security_param,
    :active_slot_coeff,
    :slots_per_kes_period,
    :max_kes_evolutions,
    :max_major_pv,
    :max_header_size,
    :max_body_size,
    :clock_skew_ms,
    :eras
  ]

  defstruct [
    :network_magic,
    :system_start_ms,
    :security_param,
    :active_slot_coeff,
    :slots_per_kes_period,
    :max_kes_evolutions,
    :max_major_pv,
    :max_header_size,
    :max_body_size,
    :clock_skew_ms,
    :eras
  ]

  @type era :: %{
          index: non_neg_integer(),
          name: atom(),
          start_epoch: non_neg_integer(),
          start_slot: non_neg_integer(),
          start_time_ms: non_neg_integer(),
          end_epoch: non_neg_integer() | nil,
          end_slot: non_neg_integer() | nil,
          end_time_ms: non_neg_integer() | nil,
          epoch_size: pos_integer(),
          slot_length_ms: pos_integer(),
          randomness_stabilisation_window: pos_integer(),
          vrf_tiebreaker_slots: non_neg_integer() | :unrestricted
        }

  @type t :: %__MODULE__{
          network_magic: non_neg_integer(),
          system_start_ms: non_neg_integer(),
          security_param: pos_integer(),
          active_slot_coeff: {pos_integer(), pos_integer()},
          slots_per_kes_period: pos_integer(),
          max_kes_evolutions: pos_integer(),
          max_major_pv: pos_integer(),
          max_header_size: pos_integer(),
          max_body_size: pos_integer(),
          clock_skew_ms: non_neg_integer(),
          eras: [era()]
        }

  @spec mainnet() :: t()
  def mainnet do
    %__MODULE__{
      network_magic: 764_824_073,
      system_start_ms: 1_506_203_091_000,
      security_param: 2_160,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 11,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        %{
          index: 0,
          name: :byron,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 208,
          end_slot: 4_492_800,
          end_time_ms: 89_856_000_000,
          epoch_size: 21_600,
          slot_length_ms: 20_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 1,
          name: :shelley,
          start_epoch: 208,
          start_slot: 4_492_800,
          start_time_ms: 89_856_000_000,
          end_epoch: 236,
          end_slot: 16_588_800,
          end_time_ms: 101_952_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 2,
          name: :allegra,
          start_epoch: 236,
          start_slot: 16_588_800,
          start_time_ms: 101_952_000_000,
          end_epoch: 251,
          end_slot: 23_068_800,
          end_time_ms: 108_432_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 3,
          name: :mary,
          start_epoch: 251,
          start_slot: 23_068_800,
          start_time_ms: 108_432_000_000,
          end_epoch: 290,
          end_slot: 39_916_800,
          end_time_ms: 125_280_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 4,
          name: :alonzo,
          start_epoch: 290,
          start_slot: 39_916_800,
          start_time_ms: 125_280_000_000,
          end_epoch: 365,
          end_slot: 72_316_800,
          end_time_ms: 157_680_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 5,
          name: :babbage,
          start_epoch: 365,
          start_slot: 72_316_800,
          start_time_ms: 157_680_000_000,
          end_epoch: 507,
          end_slot: 133_660_800,
          end_time_ms: 219_024_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 6,
          name: :conway,
          start_epoch: 507,
          start_slot: 133_660_800,
          start_time_ms: 219_024_000_000,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 172_800,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec preprod() :: t()
  def preprod do
    %__MODULE__{
      network_magic: 1,
      system_start_ms: 1_654_041_600_000,
      security_param: 2_160,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 11,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        %{
          index: 0,
          name: :byron,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 4,
          end_slot: 86_400,
          end_time_ms: 1_728_000_000,
          epoch_size: 21_600,
          slot_length_ms: 20_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 1,
          name: :shelley,
          start_epoch: 4,
          start_slot: 86_400,
          start_time_ms: 1_728_000_000,
          end_epoch: 5,
          end_slot: 518_400,
          end_time_ms: 2_160_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 2,
          name: :allegra,
          start_epoch: 5,
          start_slot: 518_400,
          start_time_ms: 2_160_000_000,
          end_epoch: 6,
          end_slot: 950_400,
          end_time_ms: 2_592_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 3,
          name: :mary,
          start_epoch: 6,
          start_slot: 950_400,
          start_time_ms: 2_592_000_000,
          end_epoch: 7,
          end_slot: 1_382_400,
          end_time_ms: 3_024_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 4,
          name: :alonzo,
          start_epoch: 7,
          start_slot: 1_382_400,
          start_time_ms: 3_024_000_000,
          end_epoch: 12,
          end_slot: 3_542_400,
          end_time_ms: 5_184_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 5,
          name: :babbage,
          start_epoch: 12,
          start_slot: 3_542_400,
          start_time_ms: 5_184_000_000,
          end_epoch: 163,
          end_slot: 68_774_400,
          end_time_ms: 70_416_000_000,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 129_600,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 6,
          name: :conway,
          start_epoch: 163,
          start_slot: 68_774_400,
          start_time_ms: 70_416_000_000,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 432_000,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 172_800,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec preview() :: t()
  def preview do
    %__MODULE__{
      network_magic: 2,
      system_start_ms: 1_666_656_000_000,
      security_param: 432,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 12,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        %{
          index: 0,
          name: :byron,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 4_320,
          slot_length_ms: 20_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 1,
          name: :shelley,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 2,
          name: :allegra,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 3,
          name: :mary,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 4,
          name: :alonzo,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 3,
          end_slot: 259_200,
          end_time_ms: 259_200_000,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 5,
          name: :babbage,
          start_epoch: 3,
          start_slot: 259_200,
          start_time_ms: 259_200_000,
          end_epoch: 646,
          end_slot: 55_814_400,
          end_time_ms: 55_814_400_000,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 6,
          name: :conway,
          start_epoch: 646,
          start_slot: 55_814_400,
          start_time_ms: 55_814_400_000,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 34_560,
          vrf_tiebreaker_slots: 5
        },
        %{
          index: 7,
          name: :dijkstra,
          start_epoch: nil,
          start_slot: nil,
          start_time_ms: nil,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 34_560,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec sanchonet() :: t()
  def sanchonet do
    %__MODULE__{
      network_magic: 4,
      system_start_ms: 1_686_789_000_000,
      security_param: 432,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 11,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        %{
          index: 0,
          name: :byron,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 4_320,
          slot_length_ms: 20_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 1,
          name: :shelley,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 2,
          name: :allegra,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 3,
          name: :mary,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: 0,
          end_slot: 0,
          end_time_ms: 0,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 4,
          name: :alonzo,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 5,
          name: :babbage,
          start_epoch: nil,
          start_slot: nil,
          start_time_ms: nil,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 25_920,
          vrf_tiebreaker_slots: :unrestricted
        },
        %{
          index: 6,
          name: :conway,
          start_epoch: nil,
          start_slot: nil,
          start_time_ms: nil,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 34_560,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec musashi() :: t()
  def musashi do
    empty_era = fn idx, name ->
      %{
        index: idx,
        name: name,
        start_epoch: 0,
        start_slot: 0,
        start_time_ms: 0,
        end_epoch: 0,
        end_slot: 0,
        end_time_ms: 0,
        epoch_size: 21_600,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 8_640,
        vrf_tiebreaker_slots: :unrestricted
      }
    end

    %__MODULE__{
      network_magic: 164,
      system_start_ms: 1_797_552_000_000,
      security_param: 108,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 12,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        empty_era.(0, :byron),
        empty_era.(1, :shelley),
        empty_era.(2, :allegra),
        empty_era.(3, :mary),
        empty_era.(4, :alonzo),
        empty_era.(5, :babbage),
        empty_era.(6, :conway),
        %{
          index: 7,
          name: :dijkstra,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 21_600,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 8_640,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec dijkstra() :: t()
  def dijkstra do
    empty_era = fn idx, name ->
      %{
        index: idx,
        name: name,
        start_epoch: 0,
        start_slot: 0,
        start_time_ms: 0,
        end_epoch: 0,
        end_slot: 0,
        end_time_ms: 0,
        epoch_size: 86_400,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 34_560,
        vrf_tiebreaker_slots: :unrestricted
      }
    end

    %__MODULE__{
      network_magic: 6,
      system_start_ms: 1_792_281_600_000,
      security_param: 432,
      active_slot_coeff: {1, 20},
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      max_major_pv: 12,
      max_header_size: 1_100,
      max_body_size: 90_112,
      clock_skew_ms: 2_000,
      eras: [
        empty_era.(0, :byron),
        empty_era.(1, :shelley),
        empty_era.(2, :allegra),
        empty_era.(3, :mary),
        empty_era.(4, :alonzo),
        empty_era.(5, :babbage),
        %{
          index: 6,
          name: :conway,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 34_560,
          vrf_tiebreaker_slots: 5
        },
        %{
          index: 7,
          name: :dijkstra,
          start_epoch: nil,
          start_slot: nil,
          start_time_ms: nil,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: 86_400,
          slot_length_ms: 1_000,
          randomness_stabilisation_window: 34_560,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec devnet(keyword()) :: t()
  def devnet(opts \\ []) do
    network_magic = Keyword.get(opts, :network_magic, 42)

    system_start_ms =
      Keyword.get_lazy(opts, :system_start_ms, fn -> System.system_time(:millisecond) end)

    security_param = Keyword.get(opts, :security_param, 5)
    {f_num, f_den} = active_slot_coeff = Keyword.get(opts, :active_slot_coeff, {1, 4})
    epoch_size = Keyword.get(opts, :epoch_size, 100)
    slot_length_ms = Keyword.get(opts, :slot_length_ms, 200)
    slots_per_kes_period = Keyword.get(opts, :slots_per_kes_period, 50)
    max_kes_evolutions = Keyword.get(opts, :max_kes_evolutions, 62)
    max_major_pv = Keyword.get(opts, :max_major_pv, 11)
    max_header_size = Keyword.get(opts, :max_header_size, 1_100)
    max_body_size = Keyword.get(opts, :max_body_size, 90_112)
    clock_skew_ms = Keyword.get(opts, :clock_skew_ms, 2_000)
    rsw = ceil_div(4 * security_param * f_den, f_num)

    empty_era = fn idx, name ->
      %{
        index: idx,
        name: name,
        start_epoch: 0,
        start_slot: 0,
        start_time_ms: 0,
        end_epoch: 0,
        end_slot: 0,
        end_time_ms: 0,
        epoch_size: epoch_size,
        slot_length_ms: slot_length_ms,
        randomness_stabilisation_window: rsw,
        vrf_tiebreaker_slots: :unrestricted
      }
    end

    %__MODULE__{
      network_magic: network_magic,
      system_start_ms: system_start_ms,
      security_param: security_param,
      active_slot_coeff: active_slot_coeff,
      slots_per_kes_period: slots_per_kes_period,
      max_kes_evolutions: max_kes_evolutions,
      max_major_pv: max_major_pv,
      max_header_size: max_header_size,
      max_body_size: max_body_size,
      clock_skew_ms: clock_skew_ms,
      eras: [
        empty_era.(0, :byron),
        empty_era.(1, :shelley),
        empty_era.(2, :allegra),
        empty_era.(3, :mary),
        empty_era.(4, :alonzo),
        empty_era.(5, :babbage),
        %{
          index: 6,
          name: :conway,
          start_epoch: 0,
          start_slot: 0,
          start_time_ms: 0,
          end_epoch: nil,
          end_slot: nil,
          end_time_ms: nil,
          epoch_size: epoch_size,
          slot_length_ms: slot_length_ms,
          randomness_stabilisation_window: rsw,
          vrf_tiebreaker_slots: 5
        }
      ]
    }
  end

  @spec with_era_bounds(t(), [map()]) :: {:ok, t()} | {:error, term()}
  def with_era_bounds(%__MODULE__{eras: base_eras} = clock, bounds)
      when is_list(bounds) and bounds != [] and length(bounds) <= length(base_eras) do
    bound_count = length(bounds)

    updated_prefix =
      base_eras
      |> Enum.take(bound_count)
      |> Enum.zip(bounds)
      |> Enum.map(fn {era, b} ->
        %{
          era
          | start_epoch: b.start_epoch,
            start_slot: b.start_slot,
            start_time_ms: b.start_time_ms,
            end_epoch: b.end_epoch,
            end_slot: b.end_slot,
            end_time_ms: b.end_time_ms
        }
      end)

    updated = updated_prefix ++ Enum.drop(base_eras, bound_count)

    {:ok, %{clock | eras: updated}}
  end

  def with_era_bounds(_clock, _bounds), do: {:error, :era_bounds_length_mismatch}

  @spec era_bounds(t()) :: [map()]
  def era_bounds(%__MODULE__{eras: eras}) do
    Enum.map(eras, fn e ->
      Map.take(e, [
        :start_epoch,
        :start_slot,
        :start_time_ms,
        :end_epoch,
        :end_slot,
        :end_time_ms
      ])
    end)
  end

  @spec transition_era(t(), atom(), non_neg_integer()) :: t()
  def transition_era(%__MODULE__{eras: eras} = clock, to_era_name, epoch)
      when is_atom(to_era_name) and is_integer(epoch) and epoch >= 0 do
    case Enum.find(eras, &(&1.name == to_era_name)) do
      %{start_epoch: nil} = target ->
        case Enum.find(eras, &(&1.start_epoch != nil and &1.end_epoch == nil)) do
          nil ->
            clock

          open_era ->
            if target.index <= open_era.index or epoch < open_era.start_epoch do
              clock
            else
              t_slot = open_era.start_slot + (epoch - open_era.start_epoch) * open_era.epoch_size

              t_time =
                open_era.start_time_ms + (t_slot - open_era.start_slot) * open_era.slot_length_ms

              updated_eras =
                Enum.map(eras, fn e ->
                  cond do
                    e.index == open_era.index ->
                      %{e | end_epoch: epoch, end_slot: t_slot, end_time_ms: t_time}

                    e.index > open_era.index and e.index < target.index and e.start_epoch == nil ->
                      %{
                        e
                        | start_epoch: epoch,
                          start_slot: t_slot,
                          start_time_ms: t_time,
                          end_epoch: epoch,
                          end_slot: t_slot,
                          end_time_ms: t_time
                      }

                    e.index == target.index ->
                      %{
                        e
                        | start_epoch: epoch,
                          start_slot: t_slot,
                          start_time_ms: t_time,
                          end_epoch: nil,
                          end_slot: nil,
                          end_time_ms: nil
                      }

                    true ->
                      e
                  end
                end)

              %{clock | eras: updated_eras}
            end
        end

      _ ->
        clock
    end
  end

  @spec stability_window(t()) :: pos_integer()
  def stability_window(%__MODULE__{security_param: k, active_slot_coeff: {num, den}}) do
    ceil_div(3 * k * den, num)
  end

  @spec randomness_stabilisation_window(t(), non_neg_integer()) :: pos_integer()
  def randomness_stabilisation_window(%__MODULE__{} = clock, slot)
      when is_integer(slot) and slot >= 0 do
    era_for_slot(clock, slot).randomness_stabilisation_window
  end

  @spec vrf_tiebreaker_slots(t(), non_neg_integer()) :: non_neg_integer() | :unrestricted
  def vrf_tiebreaker_slots(%__MODULE__{} = clock, slot)
      when is_integer(slot) and slot >= 0 do
    era_for_slot(clock, slot).vrf_tiebreaker_slots
  end

  @spec era_for_slot(t(), non_neg_integer()) :: era()
  def era_for_slot(%__MODULE__{eras: eras}, slot) when is_integer(slot) and slot >= 0 do
    started = Enum.filter(eras, &(&1.start_slot != nil))

    Enum.find(started, List.last(started), fn era ->
      slot >= era.start_slot and (era.end_slot == nil or slot < era.end_slot)
    end)
  end

  @spec era_for_epoch(t(), non_neg_integer()) :: era()
  def era_for_epoch(%__MODULE__{eras: eras}, epoch) when is_integer(epoch) and epoch >= 0 do
    started = Enum.filter(eras, &(&1.start_epoch != nil))

    Enum.find(started, List.last(started), fn era ->
      epoch >= era.start_epoch and (era.end_epoch == nil or epoch < era.end_epoch)
    end)
  end

  @spec slot_to_epoch(t(), non_neg_integer()) :: non_neg_integer()
  def slot_to_epoch(%__MODULE__{} = clock, slot) when is_integer(slot) and slot >= 0 do
    era = era_for_slot(clock, slot)
    era.start_epoch + div(slot - era.start_slot, era.epoch_size)
  end

  @spec epoch_first_slot(t(), non_neg_integer()) :: non_neg_integer()
  def epoch_first_slot(%__MODULE__{} = clock, epoch) when is_integer(epoch) and epoch >= 0 do
    era = era_for_epoch(clock, epoch)
    era.start_slot + (epoch - era.start_epoch) * era.epoch_size
  end

  @spec slot_in_epoch(t(), non_neg_integer()) :: non_neg_integer()
  def slot_in_epoch(%__MODULE__{} = clock, slot) when is_integer(slot) and slot >= 0 do
    era = era_for_slot(clock, slot)
    rem(slot - era.start_slot, era.epoch_size)
  end

  @spec slot_to_kes_period(t(), non_neg_integer()) :: non_neg_integer()
  def slot_to_kes_period(%__MODULE__{slots_per_kes_period: spkp}, slot)
      when is_integer(slot) and slot >= 0 do
    div(slot, spkp)
  end

  @spec slot_to_unix_ms(t(), non_neg_integer()) :: non_neg_integer()
  def slot_to_unix_ms(%__MODULE__{system_start_ms: start_ms} = clock, slot)
      when is_integer(slot) and slot >= 0 do
    era = era_for_slot(clock, slot)
    start_ms + era.start_time_ms + (slot - era.start_slot) * era.slot_length_ms
  end

  @spec unix_ms_to_slot(t(), non_neg_integer()) ::
          {:ok, non_neg_integer()} | {:error, :before_system_start}
  def unix_ms_to_slot(%__MODULE__{system_start_ms: start_ms}, unix_ms)
      when is_integer(unix_ms) and unix_ms < start_ms do
    {:error, :before_system_start}
  end

  def unix_ms_to_slot(%__MODULE__{system_start_ms: start_ms, eras: eras}, unix_ms)
      when is_integer(unix_ms) do
    rel_ms = unix_ms - start_ms
    started = Enum.filter(eras, &(&1.start_time_ms != nil))

    era =
      Enum.find(started, List.last(started), fn e ->
        rel_ms >= e.start_time_ms and (e.end_time_ms == nil or rel_ms < e.end_time_ms)
      end)

    {:ok, era.start_slot + div(rel_ms - era.start_time_ms, era.slot_length_ms)}
  end

  @spec check_future_slot(t(), non_neg_integer(), non_neg_integer()) ::
          :ok | {:delay, pos_integer()} | {:error, {:slot_from_far_future, pos_integer()}}
  def check_future_slot(%__MODULE__{clock_skew_ms: skew} = clock, slot, now_ms)
      when is_integer(slot) and slot >= 0 and is_integer(now_ms) do
    onset_ms = slot_to_unix_ms(clock, slot)
    early_by = onset_ms - now_ms

    cond do
      early_by <= 0 -> :ok
      early_by <= skew -> {:delay, early_by}
      true -> {:error, {:slot_from_far_future, early_by}}
    end
  end

  defp ceil_div(a, b) when a >= 0 and b > 0 do
    div(a + b - 1, b)
  end
end
