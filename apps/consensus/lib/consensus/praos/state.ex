defmodule Consensus.Praos.State do
  alias Consensus.Praos.{Nonce, Vrf}
  alias Consensus.SlotClock

  @enforce_keys [
    :last_slot,
    :ocert_counters,
    :evolving_nonce,
    :candidate_nonce,
    :epoch_nonce,
    :previous_epoch_nonce,
    :lab_nonce,
    :last_epoch_block_nonce
  ]

  defstruct [
    :last_slot,
    :ocert_counters,
    :evolving_nonce,
    :candidate_nonce,
    :epoch_nonce,
    :previous_epoch_nonce,
    :lab_nonce,
    :last_epoch_block_nonce
  ]

  @type last_slot :: :origin | {:at, non_neg_integer()}

  @type t :: %__MODULE__{
          last_slot: last_slot(),
          ocert_counters: %{<<_::224>> => non_neg_integer()},
          evolving_nonce: Nonce.t(),
          candidate_nonce: Nonce.t(),
          epoch_nonce: Nonce.t(),
          previous_epoch_nonce: Nonce.t(),
          lab_nonce: Nonce.t(),
          last_epoch_block_nonce: Nonce.t()
        }

  @spec tick(t(), non_neg_integer(), SlotClock.t()) :: t()
  def tick(%__MODULE__{} = state, slot, %SlotClock{} = clock)
      when is_integer(slot) and slot >= 0 do
    prev_epoch =
      case state.last_slot do
        :origin -> 0
        {:at, last_s} -> SlotClock.slot_to_epoch(clock, last_s)
      end

    cur_epoch = SlotClock.slot_to_epoch(clock, slot)

    if cur_epoch > prev_epoch do
      %__MODULE__{
        state
        | epoch_nonce: Nonce.combine(state.candidate_nonce, state.last_epoch_block_nonce),
          previous_epoch_nonce: state.epoch_nonce,
          last_epoch_block_nonce: state.lab_nonce
      }
    else
      state
    end
  end

  @spec update(
          t(),
          non_neg_integer(),
          <<_::224>>,
          non_neg_integer(),
          <<_::512>>,
          nil | <<_::256>>,
          SlotClock.t()
        ) :: t()
  def update(
        %__MODULE__{} = state,
        slot,
        <<pool_id::binary-size(28)>>,
        ocert_seq_no,
        <<vrf_output::binary-size(64)>>,
        prev_hash,
        %SlotClock{} = clock
      )
      when is_integer(slot) and slot >= 0 and is_integer(ocert_seq_no) and ocert_seq_no >= 0 do
    eta = Vrf.nonce_value(vrf_output)
    new_evolving = Nonce.combine(state.evolving_nonce, eta)
    cur_epoch = SlotClock.slot_to_epoch(clock, slot)
    next_epoch_first_slot = SlotClock.epoch_first_slot(clock, cur_epoch + 1)
    window = SlotClock.randomness_stabilisation_window(clock, slot)

    new_candidate =
      if slot + window < next_epoch_first_slot do
        new_evolving
      else
        state.candidate_nonce
      end

    %__MODULE__{
      state
      | last_slot: {:at, slot},
        ocert_counters: Map.put(state.ocert_counters, pool_id, ocert_seq_no),
        evolving_nonce: new_evolving,
        candidate_nonce: new_candidate,
        lab_nonce: Nonce.from_prev_hash(prev_hash)
    }
  end
end
