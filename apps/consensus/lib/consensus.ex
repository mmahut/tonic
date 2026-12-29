defmodule Consensus do
  alias Consensus.Praos.{
    HeaderValidator,
    LeaderSchedule,
    LeaderThreshold,
    Nonce,
    SnapshotExtractor,
    State,
    Vrf
  }

  alias Consensus.{ChainSelection, OracleAudit, SlotClock}
  alias Consensus.Tpraos.HeaderValidator, as: TpraosHeaderValidator

  defdelegate mainnet_clock(), to: SlotClock, as: :mainnet
  defdelegate preprod_clock(), to: SlotClock, as: :preprod
  defdelegate preview_clock(), to: SlotClock, as: :preview
  defdelegate devnet_clock(opts \\ []), to: SlotClock, as: :devnet
  defdelegate decode_header(raw), to: HeaderValidator
  defdelegate decode_block_header(raw), to: HeaderValidator
  defdelegate header_hash(header), to: HeaderValidator
  defdelegate validate_header(header, state, pool_distrs, opts \\ []), to: HeaderValidator

  defdelegate validate_tpraos_header(header, state, pool_distrs, opts \\ []),
    to: TpraosHeaderValidator,
    as: :validate_header

  defdelegate validate_block_body(header, body_parts), to: HeaderValidator
  defdelegate extract_snapshot_file(path), to: SnapshotExtractor, as: :extract_file
  defdelegate extract_snapshot_binary(bin), to: SnapshotExtractor, as: :extract_binary
  defdelegate prefer_candidate?(ours, cand, clock), to: ChainSelection
  defdelegate compare_candidates(a, b), to: ChainSelection

  defdelegate check_leader_nat_value(cert_nat, stake_ratio, active_slot_coeff),
    to: LeaderThreshold

  defdelegate input_vrf(slot, epoch_nonce), to: Vrf
  defdelegate verify_vrf(vrf_vkey, slot, epoch_nonce, output, proof), to: Vrf
  defdelegate prove_vrf(vrf_skey, slot, epoch_nonce), to: Vrf

  defdelegate check_leader(vrf_skey, slot, epoch_nonce, stake_ratio, active_slot_coeff),
    to: LeaderSchedule,
    as: :check_slot

  defdelegate epoch_schedule(vrf_skey, slot_range, epoch_nonce, stake_ratio, active_slot_coeff),
    to: LeaderSchedule

  defdelegate combine_nonces(a, b), to: Nonce, as: :combine
  defdelegate tick_state(state, slot, clock), to: State, as: :tick

  defdelegate validate_immutable_from_snapshot(state_path, immutable_dir, opts \\ []),
    to: OracleAudit
end
