defmodule Consensus.Byron.State do
  @enforce_keys [
    :genesis_hash,
    :protocol_magic,
    :protocol_magic_raw,
    :k,
    :epoch_slots,
    :pbft_threshold,
    :last_slot,
    :last_hash,
    :chain_difficulty,
    :boot_stakeholders,
    :delegations,
    :delegate_to_genesis,
    :scheduled_delegations,
    :recent_signers,
    :recent_signers_len,
    :signer_counts,
    :max_header_size,
    :max_block_size
  ]

  defstruct [
    :genesis_hash,
    :protocol_magic,
    :protocol_magic_raw,
    :k,
    :epoch_slots,
    :pbft_threshold,
    :last_slot,
    :last_hash,
    :chain_difficulty,
    :boot_stakeholders,
    :delegations,
    :delegate_to_genesis,
    :scheduled_delegations,
    :recent_signers,
    :recent_signers_len,
    :signer_counts,
    :max_header_size,
    :max_block_size,
    key_epoch_delegations: MapSet.new(),
    delegation_slots: %{}
  ]

  def from_genesis(genesis, opts \\ []) when is_map(genesis) and is_list(opts) do
    boot = MapSet.new(Map.keys(genesis.boot_stakeholders))

    delegations =
      Map.new(genesis.heavy_delegations, fn {kh, hd} -> {kh, hd.delegate_hash} end)

    delegate_to_genesis =
      Map.new(genesis.heavy_delegations, fn {kh, hd} -> {hd.delegate_hash, kh} end)

    %__MODULE__{
      genesis_hash: genesis.genesis_hash,
      protocol_magic: genesis.protocol_magic,
      protocol_magic_raw: Cbor.encode({:uint, genesis.protocol_magic}),
      k: genesis.k,
      epoch_slots: genesis.epoch_slots,
      pbft_threshold: Keyword.get(opts, :pbft_signature_threshold, {11, 50}),
      last_slot: :origin,
      last_hash: genesis.genesis_hash,
      chain_difficulty: 0,
      boot_stakeholders: boot,
      delegations: delegations,
      delegate_to_genesis: delegate_to_genesis,
      scheduled_delegations: [],
      key_epoch_delegations: MapSet.new(),
      delegation_slots: %{},
      recent_signers: :queue.new(),
      recent_signers_len: 0,
      signer_counts: %{},
      max_header_size: genesis.bvd.max_header_size,
      max_block_size: genesis.bvd.max_block_size
    }
  end
end
