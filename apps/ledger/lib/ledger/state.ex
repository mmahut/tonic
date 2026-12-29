defmodule Ledger.State do
  alias Ledger.{Byron, PParams, TxDecoder}

  defstruct era: :conway,
            epoch: 0,
            network_id: 0,
            utxo: %{},
            stake_distr: %{},
            ptrs: %{},
            cred_ptrs: %{},
            ptr_stake_distr: %{},
            accounts: %{},
            pools: %{},
            future_pools: %{},
            retiring: %{},
            vrf_key_hashes: %{},
            gen_delegs: %{},
            future_gen_delegs: %{},
            inst_rewards: %{reserves: %{}, treasury: %{}, delta_reserves: 0, delta_treasury: 0},
            ppup: %{proposals: %{}, future_proposals: %{}},
            update_quorum: 5,
            alonzo_genesis: nil,
            conway_genesis: nil,
            dreps: %{},
            committee_present: true,
            committee_members: %{},
            committee_quorum: {1, 1},
            committee_state: %{},
            proposals: [],
            proposals_roots: %{
              protocol_parameters: nil,
              hard_fork: nil,
              constitutional_committee: nil,
              constitution: nil
            },
            drep_dormant_epochs: 0,
            constitution: %{anchor: nil, guardrails_script: nil},
            treasury: 0,
            reserves: 0,
            fees: 0,
            deposited: 0,
            donation: 0,
            snapshots: %{
              mark: %{stake: %{}, delegations: %{}, pools: %{}},
              set: %{stake: %{}, delegations: %{}, pools: %{}},
              go: %{stake: %{}, delegations: %{}, pools: %{}},
              fee: 0
            },
            blocks_prev: %{},
            blocks_cur: %{},
            pparams: %PParams{},
            prev_pparams: %PParams{},
            max_lovelace_supply: 45_000_000_000_000_000,
            active_slot_coeff: {1, 20},
            slots_per_epoch: 432_000,
            reward_update: nil,
            drep_pulser_ratify: nil,
            pool_bls_keys: %{},
            pool_bls_pops: %{},
            leios_set_seats: [],
            leios_seen_txs: MapSet.new(),
            leios_pending_ebs: %{},
            last_eb_announcement: nil,
            max_kes_evolutions: 62,
            slots_per_kes_period: 129_600,
            stashed_avvm_utxos: %{}

  @type t :: %__MODULE__{}

  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    struct(__MODULE__, opts)
  end

  @spec era_for_pv_major(non_neg_integer()) :: atom()
  def era_for_pv_major(maj) when maj <= 1, do: :byron
  def era_for_pv_major(2), do: :shelley
  def era_for_pv_major(3), do: :allegra
  def era_for_pv_major(4), do: :mary
  def era_for_pv_major(maj) when maj in [5, 6], do: :alonzo
  def era_for_pv_major(maj) when maj in [7, 8], do: :babbage
  def era_for_pv_major(maj) when maj in [9, 10, 11], do: :conway
  def era_for_pv_major(maj) when maj >= 12, do: :dijkstra

  @spec effective_era(t()) :: atom()
  def effective_era(%__MODULE__{era: :dijkstra}), do: :dijkstra
  def effective_era(%__MODULE__{era: :byron}), do: :byron
  def effective_era(%__MODULE__{pparams: pp}), do: era_for_pv_major(PParams.major_version(pp))

  @spec from_byron_handoff(Byron.State.t(), map(), keyword()) :: {:ok, t()} | {:error, term()}
  def from_byron_handoff(%Byron.State{} = byron_state, shelley_genesis, opts \\ [])
      when is_map(shelley_genesis) and is_list(opts) do
    with {:ok, handoff} <- Byron.State.to_shelley_handoff(byron_state) do
      stashed = collect_byron_redeem_utxos(handoff.utxo)
      base = build_shelley_base(shelley_genesis, handoff.transition_epoch, handoff.utxo, opts)
      {:ok, %{base | stashed_avvm_utxos: stashed}}
    end
  end

  @spec collect_byron_redeem_utxos(map()) :: map()
  def collect_byron_redeem_utxos(utxo) when is_map(utxo) do
    Enum.reduce(utxo, %{}, fn {tx_in, out}, acc ->
      if byron_redeem_address?(Map.get(out, :address_raw)) do
        Map.put(acc, tx_in, out.value.coin)
      else
        acc
      end
    end)
  end

  @spec byron_redeem_address?(binary() | nil) :: boolean()
  def byron_redeem_address?(<<0x82, _::binary>> = raw) do
    match?({:ok, %{type: 2}}, Codec.Byron.Address.decode(raw))
  end

  def byron_redeem_address?(_), do: false

  @spec from_shelley_genesis(map(), keyword()) :: t()
  def from_shelley_genesis(shelley_genesis, opts \\ [])
      when is_map(shelley_genesis) and is_list(opts) do
    initial_epoch = Keyword.get(opts, :epoch, 0)

    shelley_utxo =
      shelley_genesis
      |> Map.get("initialFunds", %{})
      |> Enum.reduce(%{}, fn {addr_hex, coin}, acc ->
        addr_raw = Base.decode16!(addr_hex, case: :lower)
        tx_in = pseudo_txin_from_address(addr_raw)
        encoded_out = Cbor.encode({:array, [{:bytes, addr_raw}, {:uint, coin}]})
        {:ok, out} = TxDecoder.decode_utxo_output(encoded_out)
        Map.put(acc, tx_in, out)
      end)

    extra_utxo = Keyword.get(opts, :extra_utxo, %{})
    build_shelley_base(shelley_genesis, initial_epoch, Map.merge(extra_utxo, shelley_utxo), opts)
  end

  defp build_shelley_base(shelley_genesis, epoch, utxo, opts) do
    net_id =
      case Map.get(shelley_genesis, "networkId", "Testnet") do
        "Mainnet" -> 1
        _ -> 0
      end

    max_supply = Map.get(shelley_genesis, "maxLovelaceSupply", 45_000_000_000_000_000)

    gen_delegs =
      shelley_genesis
      |> Map.get("genDelegs", %{})
      |> Map.new(fn {k, v} ->
        {Base.decode16!(k, case: :lower),
         %{
           delegate: Base.decode16!(v["delegate"], case: :lower),
           vrf: Base.decode16!(v["vrf"], case: :lower)
         }}
      end)

    asc = parse_active_slot_coeff(Map.get(shelley_genesis, "activeSlotsCoeff", {1, 20}))
    slots_per_epoch = Map.get(shelley_genesis, "epochLength", 432_000)
    max_kes_evolutions = Map.get(shelley_genesis, "maxKESEvolutions", 62)
    slots_per_kes_period = Map.get(shelley_genesis, "slotsPerKESPeriod", 129_600)
    update_quorum = Map.get(shelley_genesis, "updateQuorum", 5)
    alonzo_genesis = Keyword.get(opts, :alonzo_genesis)
    conway_genesis = Keyword.get(opts, :conway_genesis)

    utxo_lovelace =
      Enum.reduce(utxo, 0, fn {_tx_in, out}, acc -> acc + out.value.coin end)

    stake_distr =
      Enum.reduce(utxo, %{}, fn {_tx_in, out}, acc ->
        case out.address_info.stake_cred do
          nil -> acc
          cred -> Map.update(acc, cred, out.value.coin, &(&1 + out.value.coin))
        end
      end)

    ptr_stake_distr =
      Enum.reduce(utxo, %{}, fn
        {_tx_in, %{address_info: %{type: :pointer, pointer: ptr}, value: %{coin: coin}}}, acc ->
          Map.update(acc, ptr, coin, &(&1 + coin))

        _entry, acc ->
          acc
      end)

    base_pp = PParams.from_shelley_genesis(shelley_genesis)

    initial_era =
      Keyword.get(opts, :initial_era, era_for_pv_major(PParams.major_version(base_pp)))

    pp =
      case initial_era do
        :alonzo ->
          {maj, min} = base_pp.protocol_version
          pv = if maj < 5, do: {5, 0}, else: {maj, min}
          PParams.upgrade_to_alonzo(%{base_pp | protocol_version: pv}, alonzo_genesis)

        :babbage ->
          {maj, min} = base_pp.protocol_version
          pv = if maj < 7, do: {7, 0}, else: {maj, min}

          base_pp
          |> Map.put(:protocol_version, pv)
          |> PParams.upgrade_to_alonzo(alonzo_genesis)
          |> PParams.upgrade_to_babbage()

        :conway ->
          {maj, min} = base_pp.protocol_version
          pv = if maj < 9, do: {9, 0}, else: {maj, min}

          base_pp
          |> Map.put(:protocol_version, pv)
          |> PParams.upgrade_to_alonzo(alonzo_genesis)
          |> PParams.upgrade_to_babbage()
          |> PParams.upgrade_to_conway(conway_genesis)

        :dijkstra ->
          {maj, min} = base_pp.protocol_version
          pv = if maj < 12, do: {12, 0}, else: {maj, min}

          base_pp
          |> Map.put(:protocol_version, pv)
          |> PParams.upgrade_to_alonzo(alonzo_genesis)
          |> PParams.upgrade_to_babbage()
          |> PParams.upgrade_to_conway(conway_genesis)
          |> PParams.upgrade_to_dijkstra()

        _ ->
          base_pp
      end

    %__MODULE__{
      era: initial_era,
      epoch: epoch,
      network_id: net_id,
      utxo: utxo,
      stake_distr: stake_distr,
      ptr_stake_distr: ptr_stake_distr,
      gen_delegs: gen_delegs,
      update_quorum: update_quorum,
      alonzo_genesis: alonzo_genesis,
      conway_genesis: conway_genesis,
      reserves: max_supply - utxo_lovelace,
      max_lovelace_supply: max_supply,
      active_slot_coeff: asc,
      slots_per_epoch: slots_per_epoch,
      max_kes_evolutions: max_kes_evolutions,
      slots_per_kes_period: slots_per_kes_period,
      pparams: pp,
      prev_pparams: pp
    }
  end

  defp pseudo_txin_from_address(addr_raw) do
    {Crypto.blake2b_256(addr_raw), 0}
  end

  defp parse_active_slot_coeff(f) when is_float(f) do
    PParams.parse_json_rat(f, {1, 20})
  end

  defp parse_active_slot_coeff(n) when is_integer(n), do: {n, 1}
  defp parse_active_slot_coeff({_, _} = r), do: r

  @spec total_obligation(t()) :: non_neg_integer()
  def total_obligation(%__MODULE__{} = st) do
    acct_dep =
      Enum.reduce(st.accounts, 0, fn {_cred, acct}, acc -> acc + Map.get(acct, :deposit, 0) end)

    pool_dep =
      Enum.reduce(st.pools, 0, fn {_pid, pool}, acc ->
        acc + Map.get(pool, :deposit, st.pparams.pool_deposit)
      end)

    drep_dep =
      Enum.reduce(st.dreps, 0, fn {_cred, drep}, acc -> acc + Map.get(drep, :deposit, 0) end)

    prop_dep =
      Enum.reduce(st.proposals, 0, fn prop, acc -> acc + Map.get(prop, :deposit, 0) end)

    acct_dep + pool_dep + drep_dep + prop_dep
  end
end
