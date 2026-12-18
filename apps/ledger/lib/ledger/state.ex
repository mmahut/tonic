defmodule Ledger.State do
  alias Ledger.PParams

  defstruct epoch: 0,
            network_id: 0,
            utxo: %{},
            stake_distr: %{},
            accounts: %{},
            pools: %{},
            future_pools: %{},
            retiring: %{},
            vrf_key_hashes: %{},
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
            era: :conway,
            pool_bls_keys: %{},
            leios_set_seats: [],
            leios_seen_txs: MapSet.new(),
            leios_pending_ebs: %{}

  @type t :: %__MODULE__{}

  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    struct(__MODULE__, opts)
  end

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
