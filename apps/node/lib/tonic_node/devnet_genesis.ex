defmodule TonicNode.DevnetGenesis do
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Ledger.{PParams, State, TxDecoder}
  alias TonicNode.{Config, PlutusCostModelNames, SnapshotUtil}

  @spec resolve_genesis_path(String.t(), map() | nil, String.t(), String.t()) :: String.t()
  def resolve_genesis_path(genesis_dir, config_json, key, default_filename)
      when is_binary(genesis_dir) do
    case is_map(config_json) and Map.get(config_json, key) do
      rel when is_binary(rel) and byte_size(rel) > 0 ->
        Path.expand(rel, genesis_dir)

      _ ->
        Path.join(genesis_dir, default_filename)
    end
  end

  @spec load(String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def load(genesis_dir, opts \\ []) when is_binary(genesis_dir) and is_list(opts) do
    config_json = Keyword.get(opts, :config_json) || %{}

    shelley_path =
      resolve_genesis_path(genesis_dir, config_json, "ShelleyGenesisFile", "shelley-genesis.json")

    byron_path =
      resolve_genesis_path(genesis_dir, config_json, "ByronGenesisFile", "byron-genesis.json")

    alonzo_path =
      resolve_genesis_path(genesis_dir, config_json, "AlonzoGenesisFile", "alonzo-genesis.json")

    conway_path =
      resolve_genesis_path(genesis_dir, config_json, "ConwayGenesisFile", "conway-genesis.json")

    with {:ok, shelley_raw} <- File.read(shelley_path),
         {:ok, sj} <- decode_json(shelley_raw),
         {:ok, bj} <- read_optional_json(byron_path),
         {:ok, aj} <- read_optional_json(alonzo_path),
         {:ok, cj} <- read_optional_json(conway_path),
         {:ok, _sys_start_ms} <- validate_system_start(sj),
         clock = clock_from_shelley(sj, opts),
         network_id = parse_network_id(Map.get(sj, "networkId")),
         :ok <-
           Config.validate_forge_allowed(
             :devnet,
             clock.network_magic,
             network_id,
             Keyword.get(opts, :forging?, true)
           ),
         {:ok, pparams, prev_pparams} <- build_pparams(sj, aj, cj, opts),
         {:ok, {byron_utxos, byron_total}} <- parse_byron_non_avvm_balances(bj),
         {:ok, {comm_present, comm_members, comm_quorum}} <- parse_conway_committee(cj),
         {:ok, init_dreps} <- parse_initial_dreps(cj, pparams) do
      shelley_hash = Crypto.blake2b_256(shelley_raw)
      {shelley_utxos, stake_distr, shelley_funds_total} = parse_initial_funds(sj)
      utxos = Map.merge(byron_utxos, shelley_utxos)
      initial_funds_total = shelley_funds_total + byron_total
      {pools, vrf_key_hashes} = parse_pools(sj, pparams)
      {accounts, delegations} = parse_delegations(sj, pparams)
      constitution = parse_conway_constitution(cj)

      {accounts, delegations, dreps} =
        apply_conway_delegs(cj, accounts, delegations, init_dreps, pparams)

      snap_stake = Map.take(stake_distr, Map.keys(delegations))

      snap = %{
        stake: snap_stake,
        delegations: delegations,
        pools: pools
      }

      max_supply = Map.get(sj, "maxLovelaceSupply", 45_000_000_000_000_000)
      reserves = max(max_supply - initial_funds_total, 0)
      slots_per_epoch = Map.get(sj, "epochLength", 100)

      ledger_state =
        State.new(
          epoch: 0,
          network_id: network_id,
          utxo: %{},
          stake_distr: stake_distr,
          accounts: accounts,
          pools: pools,
          vrf_key_hashes: vrf_key_hashes,
          dreps: dreps,
          committee_present: comm_present,
          committee_members: comm_members,
          committee_quorum: comm_quorum,
          constitution: constitution,
          reserves: reserves,
          snapshots: %{
            mark: snap,
            set: snap,
            go: snap,
            fee: 0
          },
          pparams: pparams,
          prev_pparams: prev_pparams,
          drep_pulser_ratify: %{
            snapshot: %{proposals: [], drep_distr: %{}, drep_state: %{}, pool_distr: %{}},
            ratify_state: %{
              enact_state: %{
                committee_present: comm_present,
                committee_members: comm_members,
                committee_quorum: comm_quorum,
                constitution: constitution,
                cur_pparams: prev_pparams,
                prev_pparams: prev_pparams,
                treasury: 0,
                withdrawals: %{},
                roots: %{
                  protocol_parameters: nil,
                  hard_fork: nil,
                  constitutional_committee: nil,
                  constitution: nil
                }
              },
              enacted: [],
              expired: MapSet.new(),
              delayed: false
            }
          },
          max_lovelace_supply: max_supply,
          active_slot_coeff: clock.active_slot_coeff,
          slots_per_epoch: slots_per_epoch
        )

      init_nonce = {:nonce, shelley_hash}

      praos_state = %PraosState{
        last_slot: :origin,
        ocert_counters: %{},
        evolving_nonce: init_nonce,
        candidate_nonce: init_nonce,
        epoch_nonce: init_nonce,
        previous_epoch_nonce: :neutral,
        lab_nonce: :neutral,
        last_epoch_block_nonce: :neutral
      }

      init_pd = SnapshotUtil.pool_distr_from_snapshot(snap)
      pool_distrs = %{0 => init_pd, 1 => init_pd}

      {:ok,
       %{
         shelley_json: sj,
         shelley_hash: shelley_hash,
         clock: clock,
         network_id: network_id,
         utxos: utxos,
         ledger_state: ledger_state,
         praos_state: praos_state,
         pool_distrs: pool_distrs
       }}
    end
  end

  @spec clock_from_shelley(map(), keyword()) :: SlotClock.t()
  def clock_from_shelley(sj, opts \\ []) when is_map(sj) do
    pp = Map.get(sj, "protocolParams", %{})
    sys_start_ms = parse_system_start_ms(Map.get(sj, "systemStart"))
    slot_length_ms = parse_slot_length_ms(Map.get(sj, "slotLength", 1))
    active_slot_coeff = parse_rational(Map.get(sj, "activeSlotsCoeff"), {1, 20})
    epoch_size = Map.get(sj, "epochLength", 432_000)
    security_param = Keyword.get(opts, :k) || Map.get(sj, "securityParam", 2_160)
    network_magic = Keyword.get(opts, :network_magic) || Map.get(sj, "networkMagic", 42)
    spkp = Map.get(sj, "slotsPerKESPeriod", 129_600)
    max_kes = Map.get(sj, "maxKESEvolutions", 62)
    max_hdr = Map.get(pp, "maxBlockHeaderSize", 1_100)
    max_body = Map.get(pp, "maxBlockBodySize", 90_112)
    max_major_pv = Keyword.get(opts, :max_major_pv, 11)

    SlotClock.devnet(
      network_magic: network_magic,
      system_start_ms: sys_start_ms,
      security_param: security_param,
      active_slot_coeff: active_slot_coeff,
      epoch_size: epoch_size,
      slot_length_ms: slot_length_ms,
      slots_per_kes_period: spkp,
      max_kes_evolutions: max_kes,
      max_major_pv: max_major_pv,
      max_header_size: max_hdr,
      max_body_size: max_body
    )
  end

  @spec parse_rational(term(), {non_neg_integer(), pos_integer()}) ::
          {non_neg_integer(), pos_integer()}
  def parse_rational(nil, default), do: default
  def parse_rational(v, _default) when is_integer(v) and v >= 0, do: {v, 1}

  def parse_rational(%{"numerator" => n, "denominator" => d}, _default)
      when is_integer(n) and is_integer(d) and d > 0 do
    reduce_rational(n, d)
  end

  def parse_rational(v, default) when is_float(v) do
    parse_decimal_string(:erlang.float_to_binary(v, [:compact, decimals: 12]), default)
  end

  def parse_rational(v, default) when is_binary(v) do
    parse_decimal_string(String.trim(v), default)
  end

  def parse_rational(_, default), do: default

  defp parse_decimal_string(str, default) do
    case String.split(str, ".") do
      [int_part] ->
        case Integer.parse(int_part) do
          {n, ""} -> {n, 1}
          _ -> default
        end

      [int_part, frac_part] ->
        digits = int_part <> frac_part
        den = pow10(byte_size(frac_part))

        case Integer.parse(digits) do
          {num, ""} -> reduce_rational(num, den)
          _ -> default
        end

      _ ->
        default
    end
  end

  defp pow10(0), do: 1
  defp pow10(n) when n > 0, do: 10 * pow10(n - 1)

  defp reduce_rational(0, _d), do: {0, 1}

  defp reduce_rational(n, d) when d > 0 do
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  @spec validate_system_start(map()) ::
          {:ok, integer()} | {:error, {:invalid_system_start, term()}}
  def validate_system_start(%{"systemStart" => iso}) when is_binary(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _} -> {:ok, DateTime.to_unix(dt, :millisecond)}
      _ -> {:error, {:invalid_system_start, iso}}
    end
  end

  def validate_system_start(sj) do
    {:error, {:invalid_system_start, Map.get(sj, "systemStart")}}
  end

  defp parse_system_start_ms(iso) when is_binary(iso) do
    case DateTime.from_iso8601(iso) do
      {:ok, dt, _} -> DateTime.to_unix(dt, :millisecond)
      _ -> System.system_time(:millisecond)
    end
  end

  defp parse_system_start_ms(_), do: System.system_time(:millisecond)

  defp parse_slot_length_ms(v) do
    {num, den} = parse_rational(v, {1, 1})
    max(div(num * 1_000, den), 1)
  end

  defp parse_network_id("Mainnet"), do: 1
  defp parse_network_id(_), do: 0

  defp parse_initial_funds(sj) do
    std_funds = Map.get(sj, "initialFunds", %{})
    extra_funds = get_in(sj, ["extraConfig", "initialFunds", "data"]) || %{}
    funds = if map_size(std_funds) > 0, do: std_funds, else: extra_funds

    Enum.reduce(funds, {%{}, %{}, 0}, fn {hex_addr, coin}, {utxo_acc, sd_acc, sum_acc} ->
      if is_integer(coin) and coin > 0 do
        addr_raw = decode_hex!(hex_addr)
        tx_in = {Crypto.blake2b_256(addr_raw), 0}

        {:ok, out} =
          TxDecoder.decode_utxo_output(Cbor.encode({:array, [{:bytes, addr_raw}, {:uint, coin}]}))

        next_sd =
          case out.address_info.stake_cred do
            nil -> sd_acc
            cred -> Map.update(sd_acc, cred, coin, &(&1 + coin))
          end

        {Map.put(utxo_acc, tx_in, out), next_sd, sum_acc + coin}
      else
        {utxo_acc, sd_acc, sum_acc}
      end
    end)
  end

  defp parse_byron_non_avvm_balances(bj) when is_map(bj) do
    balances = Map.get(bj, "nonAvvmBalances") || %{}

    Enum.reduce_while(balances, {:ok, {%{}, 0}}, fn {addr_str, raw_coin},
                                                    {:ok, {utxo_acc, sum_acc}} ->
      with {:ok, addr_raw} <- decode_base58(addr_str),
           {:ok, coin} <- parse_non_neg_coin(addr_str, raw_coin) do
        if coin > 0 do
          tx_in = {Crypto.blake2b_256(addr_raw), 0}

          {:ok, out} =
            TxDecoder.decode_utxo_output(
              Cbor.encode({:array, [{:bytes, addr_raw}, {:uint, coin}]})
            )

          {:cont, {:ok, {Map.put(utxo_acc, tx_in, out), sum_acc + coin}}}
        else
          {:cont, {:ok, {utxo_acc, sum_acc}}}
        end
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp parse_non_neg_coin(_addr_str, coin) when is_integer(coin) and coin >= 0, do: {:ok, coin}

  defp parse_non_neg_coin(addr_str, coin) when is_binary(coin) do
    case Integer.parse(String.trim(coin)) do
      {n, ""} when n >= 0 -> {:ok, n}
      _ -> {:error, {:invalid_byron_balance, addr_str, coin}}
    end
  end

  defp parse_non_neg_coin(addr_str, coin), do: {:error, {:invalid_byron_balance, addr_str, coin}}

  @base58_alphabet ~c"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
  @base58_map @base58_alphabet |> Enum.with_index() |> Map.new()

  defp decode_base58(str) when is_binary(str) and byte_size(str) > 0 do
    chars = String.to_charlist(str)

    case decode_base58_chars(chars, 0) do
      {:ok, num} ->
        leading_zeros = count_leading_ones(chars, 0)
        body = if num == 0, do: <<>>, else: :binary.encode_unsigned(num, :big)
        {:ok, :binary.copy(<<0>>, leading_zeros) <> body}

      :error ->
        {:error, {:invalid_byron_address, str}}
    end
  end

  defp decode_base58(other), do: {:error, {:invalid_byron_address, other}}

  defp decode_base58_chars([], acc), do: {:ok, acc}

  defp decode_base58_chars([c | rest], acc) do
    case Map.get(@base58_map, c) do
      nil -> :error
      idx -> decode_base58_chars(rest, acc * 58 + idx)
    end
  end

  defp count_leading_ones([?1 | rest], acc), do: count_leading_ones(rest, acc + 1)
  defp count_leading_ones(_, acc), do: acc

  defp parse_pools(sj, pparams) do
    std_pools = get_in(sj, ["staking", "pools"]) || %{}
    extra_pools = get_in(sj, ["extraConfig", "stakePools", "data"]) || %{}
    raw_pools = if map_size(std_pools) > 0, do: std_pools, else: extra_pools

    pools =
      Map.new(raw_pools, fn {pool_hex, pjson} ->
        pool_id = decode_hex!(pool_hex)
        vrf = decode_hex!(Map.fetch!(pjson, "vrf"))
        reward_cred = parse_pool_reward_cred(pjson, pool_id)
        owners = pjson |> Map.get("owners", []) |> Enum.map(&decode_hex!/1) |> MapSet.new()

        {pool_id,
         %{
           id: pool_id,
           vrf: vrf,
           pledge: Map.get(pjson, "pledge", 0),
           cost: Map.get(pjson, "cost", 0),
           margin: parse_rational(Map.get(pjson, "margin"), {0, 1}),
           reward_cred: reward_cred,
           owners: owners,
           deposit: pparams.pool_deposit
         }}
      end)

    vrf_key_hashes =
      Enum.reduce(pools, %{}, fn {_pid, p}, acc ->
        Map.update(acc, p.vrf, 1, &(&1 + 1))
      end)

    {pools, vrf_key_hashes}
  end

  defp parse_delegations(sj, pparams) do
    std_stake = get_in(sj, ["staking", "stake"]) || %{}
    extra_stake = get_in(sj, ["extraConfig", "stakeCredentials", "data"]) || %{}
    raw_stake = if map_size(std_stake) > 0, do: std_stake, else: extra_stake

    Enum.reduce(raw_stake, {%{}, %{}}, fn {cred_hex, pool_hex}, {acct_acc, del_acc} ->
      cred = {0, decode_hex!(cred_hex)}
      pool_id = decode_hex!(pool_hex)

      acct = %{rewards: 0, deposit: pparams.key_deposit, pool: pool_id, drep: nil}
      {Map.put(acct_acc, cred, acct), Map.put(del_acc, cred, pool_id)}
    end)
  end

  defp build_pparams(sj, aj, cj, opts) do
    sp = Map.get(sj, "protocolParams", %{})
    base = %PParams{}
    config_json = Keyword.get(opts, :config_json) || %{}
    conway_ep0? = Map.get(config_json, "TestConwayHardForkAtEpoch") == 0
    min_pv = if conway_ep0?, do: 9, else: 10

    pv_res =
      case Keyword.get(opts, :protocol_version) do
        {maj, min} when is_integer(maj) and is_integer(min) ->
          if maj >= min_pv,
            do: {:ok, {maj, min}},
            else: {:error, {:unsupported_devnet_protocol_version, {maj, min}}}

        nil ->
          ver = Map.get(sp, "protocolVersion", %{"major" => 10, "minor" => 0})
          maj = Map.get(ver, "major", 10)
          min = Map.get(ver, "minor", 0)

          cond do
            not (is_integer(maj) and is_integer(min)) ->
              {:error, {:unsupported_devnet_protocol_version, {maj, min}}}

            conway_ep0? ->
              {:ok, if(maj < 9, do: {9, 0}, else: {maj, min})}

            maj >= 10 ->
              {:ok, {maj, min}}

            true ->
              {:error, {:unsupported_devnet_protocol_version, {maj, min}}}
          end
      end

    ex_prices = Map.get(aj, "executionPrices", %{})
    max_tx_eu = Map.get(aj, "maxTxExUnits", %{})
    max_blk_eu = Map.get(aj, "maxBlockExUnits", %{})

    coins_per_utxo_byte =
      case Map.get(aj, "lovelacePerUTxOWord") do
        w when is_integer(w) -> div(w, 8)
        _ -> base.coins_per_utxo_byte
      end

    with {:ok, pv} <- pv_res,
         {:ok, conway_cms, base_cms} <- parse_cost_models(aj, cj, base.cost_models),
         {:ok, committee_min_size} <-
           parse_optional_exact_non_neg_int(cj, "committeeMinSize", base.committee_min_size),
         {:ok, committee_max_term_length} <-
           parse_optional_exact_non_neg_int(
             cj,
             "committeeMaxTermLength",
             base.committee_max_term_length
           ),
         {:ok, gov_action_lifetime} <-
           parse_optional_exact_non_neg_int(cj, "govActionLifetime", base.gov_action_lifetime),
         {:ok, gov_action_deposit} <-
           parse_optional_exact_non_neg_int(cj, "govActionDeposit", base.gov_action_deposit),
         {:ok, drep_deposit} <-
           parse_optional_exact_non_neg_int(cj, "dRepDeposit", base.drep_deposit),
         {:ok, drep_activity} <-
           parse_optional_exact_non_neg_int(cj, "dRepActivity", base.drep_activity) do
      pparams = %PParams{
        base
        | min_fee_a: Map.get(sp, "minFeeA", base.min_fee_a),
          min_fee_b: Map.get(sp, "minFeeB", base.min_fee_b),
          coins_per_utxo_byte: coins_per_utxo_byte,
          max_block_body_size: Map.get(sp, "maxBlockBodySize", base.max_block_body_size),
          max_block_header_size: Map.get(sp, "maxBlockHeaderSize", base.max_block_header_size),
          max_tx_size: Map.get(sp, "maxTxSize", base.max_tx_size),
          max_val_size: Map.get(aj, "maxValueSize", base.max_val_size),
          key_deposit: Map.get(sp, "keyDeposit", base.key_deposit),
          pool_deposit: Map.get(sp, "poolDeposit", base.pool_deposit),
          pool_retire_max_epoch: Map.get(sp, "eMax", base.pool_retire_max_epoch),
          a0: parse_rational(Map.get(sp, "a0"), base.a0),
          min_pool_cost: Map.get(sp, "minPoolCost", base.min_pool_cost),
          n_opt: Map.get(sp, "nOpt", base.n_opt),
          rho: parse_rational(Map.get(sp, "rho"), base.rho),
          tau: parse_rational(Map.get(sp, "tau"), base.tau),
          collateral_percentage: Map.get(aj, "collateralPercentage", base.collateral_percentage),
          max_collateral_inputs: Map.get(aj, "maxCollateralInputs", base.max_collateral_inputs),
          price_mem:
            parse_unit_price(
              Map.get(ex_prices, "prMem") || Map.get(ex_prices, "priceMemory"),
              base.price_mem
            ),
          price_step:
            parse_unit_price(
              Map.get(ex_prices, "prSteps") || Map.get(ex_prices, "priceSteps"),
              base.price_step
            ),
          max_tx_ex_units: %{
            mem:
              Map.get(max_tx_eu, "exUnitsMem") ||
                Map.get(max_tx_eu, "memory", base.max_tx_ex_units.mem),
            steps:
              Map.get(max_tx_eu, "exUnitsSteps") ||
                Map.get(max_tx_eu, "steps", base.max_tx_ex_units.steps)
          },
          max_block_ex_units: %{
            mem:
              Map.get(max_blk_eu, "exUnitsMem") ||
                Map.get(max_blk_eu, "memory", base.max_block_ex_units.mem),
            steps:
              Map.get(max_blk_eu, "exUnitsSteps") ||
                Map.get(max_blk_eu, "steps", base.max_block_ex_units.steps)
          },
          pool_voting_thresholds:
            parse_pool_voting_thresholds(
              Map.get(cj, "poolVotingThresholds"),
              base.pool_voting_thresholds
            ),
          drep_voting_thresholds:
            parse_drep_voting_thresholds(
              Map.get(cj, "dRepVotingThresholds"),
              base.drep_voting_thresholds
            ),
          committee_min_size: committee_min_size,
          committee_max_term_length: committee_max_term_length,
          gov_action_lifetime: gov_action_lifetime,
          gov_action_deposit: gov_action_deposit,
          drep_deposit: drep_deposit,
          drep_activity: drep_activity,
          ref_script_base:
            parse_rational(Map.get(cj, "minFeeRefScriptCostPerByte"), base.ref_script_base),
          protocol_version: pv,
          cost_models: conway_cms
      }

      {:ok, pparams, %{pparams | cost_models: base_cms}}
    end
  end

  defp parse_pool_voting_thresholds(nil, default), do: default

  defp parse_pool_voting_thresholds(m, default) when is_map(m) do
    %{
      motion_no_confidence:
        parse_rational(Map.get(m, "motionNoConfidence"), default.motion_no_confidence),
      committee_normal: parse_rational(Map.get(m, "committeeNormal"), default.committee_normal),
      committee_no_confidence:
        parse_rational(Map.get(m, "committeeNoConfidence"), default.committee_no_confidence),
      hard_fork_initiation:
        parse_rational(Map.get(m, "hardForkInitiation"), default.hard_fork_initiation),
      security_voting_threshold:
        parse_rational(Map.get(m, "ppSecurityGroup"), default.security_voting_threshold)
    }
  end

  defp parse_drep_voting_thresholds(nil, default), do: default

  defp parse_drep_voting_thresholds(m, default) when is_map(m) do
    %{
      motion_no_confidence:
        parse_rational(Map.get(m, "motionNoConfidence"), default.motion_no_confidence),
      committee_normal: parse_rational(Map.get(m, "committeeNormal"), default.committee_normal),
      committee_no_confidence:
        parse_rational(Map.get(m, "committeeNoConfidence"), default.committee_no_confidence),
      update_constitution:
        parse_rational(
          Map.get(m, "updateToConstitution") || Map.get(m, "updateConstitution"),
          default.update_constitution
        ),
      hard_fork_initiation:
        parse_rational(Map.get(m, "hardForkInitiation"), default.hard_fork_initiation),
      pp_network_group: parse_rational(Map.get(m, "ppNetworkGroup"), default.pp_network_group),
      pp_economic_group: parse_rational(Map.get(m, "ppEconomicGroup"), default.pp_economic_group),
      pp_technical_group:
        parse_rational(Map.get(m, "ppTechnicalGroup"), default.pp_technical_group),
      pp_governance_group: parse_rational(Map.get(m, "ppGovGroup"), default.pp_governance_group),
      treasury_withdrawal:
        parse_rational(Map.get(m, "treasuryWithdrawal"), default.treasury_withdrawal)
    }
  end

  defp parse_conway_committee(cj) when is_map(cj) do
    comm = Map.get(cj, "committee") || get_in(cj, ["extraConfig", "committee"])

    case comm do
      %{"members" => members_map} = m when is_map(members_map) ->
        with {:ok, members} <- parse_committee_members(members_map) do
          quorum =
            case Map.fetch(m, "threshold") do
              {:ok, thresh} when not is_nil(thresh) -> parse_rational(thresh, {1, 1})
              _ -> {1, 1}
            end

          {:ok, {true, members, quorum}}
        end

      _ ->
        {:ok, {true, %{}, {1, 1}}}
    end
  end

  defp parse_committee_members(members_map) do
    Enum.reduce_while(members_map, {:ok, %{}}, fn {cred_str, expiry}, {:ok, acc} ->
      case parse_exact_non_neg_int(expiry, {:committee_member_expiry, cred_str}) do
        {:ok, int_expiry} -> {:cont, {:ok, Map.put(acc, parse_conway_cred(cred_str), int_expiry)}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp parse_conway_constitution(cj) when is_map(cj) do
    const = Map.get(cj, "constitution") || get_in(cj, ["extraConfig", "constitution"])

    case const do
      %{} = m ->
        anchor = parse_conway_anchor(Map.get(m, "anchor"))

        guardrails =
          case Map.get(m, "script") do
            s when is_binary(s) and s != "" -> decode_hex!(s)
            _ -> nil
          end

        %{anchor: anchor, guardrails_script: guardrails}

      _ ->
        %{anchor: nil, guardrails_script: nil}
    end
  end

  defp parse_initial_dreps(cj, pparams) when is_map(cj) do
    raw_dreps =
      Map.get(cj, "initialDReps") ||
        get_in(cj, ["extraConfig", "initialDReps", "data"]) ||
        get_in(cj, ["extraConfig", "initialDReps"]) ||
        %{}

    Enum.reduce_while(raw_dreps, {:ok, %{}}, fn {cred_str, info}, {:ok, acc} ->
      cred = parse_conway_cred(cred_str)

      with {:ok, expiry} <-
             parse_optional_exact_non_neg_int(info, "expiry", 0, {:drep_expiry, cred_str}),
           {:ok, deposit} <-
             parse_optional_exact_non_neg_int(
               info,
               "deposit",
               pparams.drep_deposit,
               {:drep_deposit, cred_str}
             ) do
        entry = %{
          expiry: expiry,
          deposit: deposit,
          anchor: parse_conway_anchor(Map.get(info, "anchor")),
          delegs: MapSet.new()
        }

        {:cont, {:ok, Map.put(acc, cred, entry)}}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp parse_optional_exact_non_neg_int(map, key, default, field_label \\ nil)

  defp parse_optional_exact_non_neg_int(map, key, default, field_label) when is_map(map) do
    case Map.get(map, key) do
      nil -> {:ok, default}
      val -> parse_exact_non_neg_int(val, field_label || key)
    end
  end

  defp parse_optional_exact_non_neg_int(_other, _key, default, _field_label), do: {:ok, default}

  defp parse_exact_non_neg_int(val, _field) when is_integer(val) and val >= 0, do: {:ok, val}
  defp parse_exact_non_neg_int(val, field), do: {:error, {:invalid_integer_field, field, val}}

  defp apply_conway_delegs(cj, accounts, delegations, dreps, pparams) do
    raw_delegs =
      Map.get(cj, "delegs") ||
        get_in(cj, ["extraConfig", "delegs", "data"]) ||
        get_in(cj, ["extraConfig", "delegs"]) ||
        %{}

    Enum.reduce(raw_delegs, {accounts, delegations, dreps}, fn {cred_str, entry},
                                                               {acct_acc, del_acc, drep_acc} ->
      cred = parse_conway_cred(cred_str)

      pool_id =
        case Map.get(entry, "poolId") do
          p when is_binary(p) and p != "" -> decode_hex!(p)
          _ -> nil
        end

      drep = parse_conway_drep(Map.get(entry, "dRep"))

      existing =
        Map.get(acct_acc, cred, %{
          rewards: 0,
          deposit: pparams.key_deposit,
          pool: nil,
          drep: nil
        })

      updated_acct = %{
        existing
        | pool: pool_id || existing.pool,
          drep: drep || existing.drep
      }

      next_acct = Map.put(acct_acc, cred, updated_acct)
      next_del = if pool_id != nil, do: Map.put(del_acc, cred, pool_id), else: del_acc

      next_drep =
        case drep do
          {:key_hash, h} -> update_drep_deleg(drep_acc, {0, h}, cred)
          {:script_hash, h} -> update_drep_deleg(drep_acc, {1, h}, cred)
          _ -> drep_acc
        end

      {next_acct, next_del, next_drep}
    end)
  end

  defp update_drep_deleg(drep_acc, drep_cred, deleg_cred) do
    case Map.get(drep_acc, drep_cred) do
      nil -> drep_acc
      info -> Map.put(drep_acc, drep_cred, %{info | delegs: MapSet.put(info.delegs, deleg_cred)})
    end
  end

  defp parse_conway_cred("keyHash-" <> hex), do: {0, decode_hex!(hex)}
  defp parse_conway_cred("scriptHash-" <> hex), do: {1, decode_hex!(hex)}
  defp parse_conway_cred(hex) when is_binary(hex), do: {0, decode_hex!(hex)}

  defp parse_conway_drep(nil), do: nil
  defp parse_conway_drep("drep-alwaysAbstain"), do: :always_abstain
  defp parse_conway_drep("drep-alwaysNoConfidence"), do: :always_no_confidence
  defp parse_conway_drep("drep-keyHash-" <> hex), do: {:key_hash, decode_hex!(hex)}
  defp parse_conway_drep("drep-scriptHash-" <> hex), do: {:script_hash, decode_hex!(hex)}

  defp parse_conway_anchor(%{"url" => u, "dataHash" => h}) when is_binary(u) and is_binary(h) do
    {u, decode_hex!(h)}
  end

  defp parse_conway_anchor(_), do: nil

  defp parse_unit_price(nil, default), do: default

  defp parse_unit_price(%{"numerator" => n, "denominator" => d}, _default),
    do: reduce_rational(n, d)

  defp parse_unit_price(other, default), do: parse_rational(other, default)

  defp parse_cost_models(aj, cj, default) do
    base_cms = Map.get(aj, "costModels", %{})
    extra_cms = get_in(aj, ["extraConfig", "costModels"]) || %{}

    base_candidates = [
      {:v1, Map.get(base_cms, "PlutusV1")},
      {:v2, Map.get(base_cms, "PlutusV2")},
      {:v3, Map.get(cj, "plutusV3CostModel")}
    ]

    extra_candidates = [
      {:v1, Map.get(extra_cms, "PlutusV1")},
      {:v2, Map.get(extra_cms, "PlutusV2")},
      {:v3, Map.get(extra_cms, "PlutusV3")}
    ]

    with {:ok, resolved_base} <- apply_cost_model_candidates(base_candidates, default),
         {:ok, resolved_full} <- apply_cost_model_candidates(extra_candidates, resolved_base) do
      {:ok, resolved_full, resolved_base}
    end
  end

  defp apply_cost_model_candidates(candidates, init_map) do
    Enum.reduce_while(candidates, {:ok, init_map}, fn
      {_lang, nil}, {:ok, acc} ->
        {:cont, {:ok, acc}}

      {lang, val}, {:ok, acc} ->
        case decode_cost_model_entry(lang, val) do
          {:ok, params} -> {:cont, {:ok, Map.put(acc, lang, params)}}
          {:error, _} = err -> {:halt, err}
        end
    end)
  end

  defp decode_cost_model_entry(_lang, list) when is_list(list), do: {:ok, list}

  defp decode_cost_model_entry(lang, map) when is_map(map) do
    PlutusCostModelNames.param_names(lang)
    |> Enum.reduce_while({:ok, []}, fn name, {:ok, acc} ->
      case Map.fetch(map, name) do
        {:ok, v} when is_integer(v) -> {:cont, {:ok, [v | acc]}}
        _ -> {:halt, {:error, {:missing_cost_model_param, lang, name}}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp decode_cost_model_entry(lang, _other), do: {:error, {:invalid_cost_model, lang}}

  defp read_optional_json(path) do
    case File.read(path) do
      {:ok, raw} -> decode_json(raw)
      {:error, :enoent} -> {:ok, %{}}
      {:error, _} = err -> err
    end
  end

  defp decode_json(raw) do
    normalized = normalize_json_integral_exponents(raw)
    {:ok, JSON.decode!(normalized)}
  rescue
    e -> {:error, {:invalid_json, Exception.message(e)}}
  end

  defp normalize_json_integral_exponents(raw) when is_binary(raw) do
    scan_json_bytes(raw, :outside, []) |> IO.iodata_to_binary()
  end

  defp scan_json_bytes(<<>>, _mode, acc), do: Enum.reverse(acc)

  defp scan_json_bytes(<<"\\", c, rest::binary>>, :in_string, acc) do
    scan_json_bytes(rest, :in_string, [<<c>>, "\\" | acc])
  end

  defp scan_json_bytes(<<"\"", rest::binary>>, :in_string, acc) do
    scan_json_bytes(rest, :outside, ["\"" | acc])
  end

  defp scan_json_bytes(<<c, rest::binary>>, :in_string, acc) do
    scan_json_bytes(rest, :in_string, [<<c>> | acc])
  end

  defp scan_json_bytes(<<"\"", rest::binary>>, :outside, acc) do
    scan_json_bytes(rest, :in_string, ["\"" | acc])
  end

  defp scan_json_bytes(<<"-", d, _::binary>> = bin, :outside, acc) when d in ?0..?9 do
    {tok, rest} = take_number_token(bin, [])
    scan_json_bytes(rest, :outside, [expand_integral_exponent_token(tok) | acc])
  end

  defp scan_json_bytes(<<d, _::binary>> = bin, :outside, acc) when d in ?0..?9 do
    {tok, rest} = take_number_token(bin, [])
    scan_json_bytes(rest, :outside, [expand_integral_exponent_token(tok) | acc])
  end

  defp scan_json_bytes(<<c, rest::binary>>, :outside, acc) do
    scan_json_bytes(rest, :outside, [<<c>> | acc])
  end

  defp take_number_token(<<c, rest::binary>>, acc)
       when c in ?0..?9 or c in [?., ?e, ?E, ?+, ?-] do
    take_number_token(rest, [<<c>> | acc])
  end

  defp take_number_token(rest, acc) do
    {acc |> Enum.reverse() |> IO.iodata_to_binary(), rest}
  end

  defp expand_integral_exponent_token(tok) do
    case Regex.run(~r/^(-?[0-9]+)(?:\.([0-9]+))?[eE]([+-]?[0-9]+)$/, tok) do
      [_, int_str, frac_str, exp_str] ->
        {sign, int_part} =
          if String.starts_with?(int_str, "-") do
            {"-", binary_part(int_str, 1, byte_size(int_str) - 1)}
          else
            {"", int_str}
          end

        exp = String.to_integer(exp_str)
        shift = exp - byte_size(frac_str)
        digits = int_part <> frac_str

        cond do
          shift >= 0 ->
            digits
            |> Kernel.<>(String.duplicate("0", shift))
            |> format_signed_expanded_int(sign)

          true ->
            cut = -shift
            digits_len = byte_size(digits)

            if cut < digits_len do
              {head, tail} = String.split_at(digits, digits_len - cut)

              if tail == String.duplicate("0", cut) do
                format_signed_expanded_int(head, sign)
              else
                tok
              end
            else
              if digits == String.duplicate("0", digits_len), do: "0", else: tok
            end
        end

      _ ->
        tok
    end
  end

  defp format_signed_expanded_int(digits, sign) do
    trimmed =
      case String.trim_leading(digits, "0") do
        "" -> "0"
        non_zero -> non_zero
      end

    if trimmed == "0", do: "0", else: sign <> trimmed
  end

  defp decode_hex!(hex) when is_binary(hex) do
    Base.decode16!(String.trim(hex), case: :mixed)
  end

  defp parse_pool_reward_cred(pjson, pool_id) do
    acct = Map.get(pjson, "rewardAccount") || Map.get(pjson, "accountAddress") || %{}
    cred = Map.get(acct, "credential") || %{}

    cond do
      is_binary(Map.get(cred, "keyHash")) -> {0, decode_hex!(Map.get(cred, "keyHash"))}
      is_binary(Map.get(cred, "key hash")) -> {0, decode_hex!(Map.get(cred, "key hash"))}
      is_binary(Map.get(cred, "scriptHash")) -> {1, decode_hex!(Map.get(cred, "scriptHash"))}
      is_binary(Map.get(cred, "script hash")) -> {1, decode_hex!(Map.get(cred, "script hash"))}
      true -> {0, pool_id}
    end
  end
end
