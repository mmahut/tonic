defmodule Ledger.Byron.State do
  alias Codec.Byron.Address
  alias Ledger.TxDecoder

  @enforce_keys [
    :epoch,
    :slot,
    :k,
    :epoch_slots,
    :protocol_magic,
    :protocol_magic_raw,
    :boot_stakeholders,
    :delegations,
    :delegate_to_genesis,
    :scheduled_delegations,
    :utxo,
    :bvd,
    :adopted_protocol_version,
    :proposals,
    :votes,
    :confirmed_proposals,
    :endorsements,
    :candidates,
    :shelley_transition_epoch,
    :last_header_hash
  ]

  defstruct [
    :epoch,
    :slot,
    :k,
    :epoch_slots,
    :protocol_magic,
    :protocol_magic_raw,
    :boot_stakeholders,
    :delegations,
    :delegate_to_genesis,
    :scheduled_delegations,
    :utxo,
    :bvd,
    :adopted_protocol_version,
    :proposals,
    :votes,
    :confirmed_proposals,
    :endorsements,
    :candidates,
    :shelley_transition_epoch,
    :last_header_hash,
    key_epoch_delegations: MapSet.new(),
    delegation_slots: %{}
  ]

  def from_genesis(genesis) when is_map(genesis) do
    boot = MapSet.new(Map.keys(genesis.boot_stakeholders))

    delegations =
      Map.new(genesis.heavy_delegations, fn {kh, hd} -> {kh, hd.delegate_hash} end)

    delegate_to_genesis =
      Map.new(genesis.heavy_delegations, fn {kh, hd} -> {hd.delegate_hash, kh} end)

    %__MODULE__{
      epoch: 0,
      slot: 0,
      k: genesis.k,
      epoch_slots: genesis.epoch_slots,
      protocol_magic: genesis.protocol_magic,
      protocol_magic_raw: Cbor.encode({:uint, genesis.protocol_magic}),
      boot_stakeholders: boot,
      delegations: delegations,
      delegate_to_genesis: delegate_to_genesis,
      scheduled_delegations: [],
      key_epoch_delegations: MapSet.new(),
      delegation_slots: %{},
      utxo: genesis.utxo,
      bvd: genesis.bvd,
      adopted_protocol_version: {0, 0, 0},
      proposals: %{},
      votes: %{},
      confirmed_proposals: %{},
      endorsements: %{},
      candidates: [],
      shelley_transition_epoch: nil,
      last_header_hash: genesis.genesis_hash
    }
  end

  def to_shelley_handoff(%__MODULE__{shelley_transition_epoch: nil}) do
    {:error, :shelley_transition_not_reached}
  end

  def to_shelley_handoff(%__MODULE__{} = state) do
    utxo_result =
      Enum.reduce_while(state.utxo, {:ok, {%{}, 0}}, fn {tx_in, %{address_raw: addr_raw, coin: coin}},
                                                        {:ok, {acc, sum}} ->
        if coin <= 0 do
          {:cont, {:ok, {acc, sum}}}
        else
          encoded_out = Cbor.encode({:array, [{:bytes, addr_raw}, {:uint, coin}]})

          case TxDecoder.decode_utxo_output(encoded_out) do
            {:ok, out} -> {:cont, {:ok, {Map.put(acc, tx_in, out), sum + coin}}}
            {:error, _} = err -> {:halt, err}
          end
        end
      end)

    with {:ok, {shelley_utxo, total_lovelace}} <- utxo_result do
      {:ok,
       %{
         transition_epoch: state.shelley_transition_epoch,
         last_header_hash: state.last_header_hash,
         total_utxo_lovelace: total_lovelace,
         utxo: shelley_utxo
       }}
    end
  end

  def resolve_genesis_issuer(%__MODULE__{} = state, pk_64) when byte_size(pk_64) == 64 do
    kh = Address.key_hash(pk_64)

    cond do
      MapSet.member?(state.boot_stakeholders, kh) ->
        {:ok, kh}

      Map.has_key?(state.delegate_to_genesis, kh) ->
        {:ok, Map.fetch!(state.delegate_to_genesis, kh)}

      true ->
        {:error, {:unknown_byron_governance_signer, kh}}
    end
  end
end
