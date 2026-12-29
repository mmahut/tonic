defmodule Ledger.PParams do
  alias Ledger.Rational

  @default_pool_voting_thresholds %{
    motion_no_confidence: {1, 1},
    committee_normal: {1, 1},
    committee_no_confidence: {1, 1},
    hard_fork_initiation: {1, 1},
    security_voting_threshold: {1, 1}
  }

  @default_drep_voting_thresholds %{
    motion_no_confidence: {1, 1},
    committee_normal: {1, 1},
    committee_no_confidence: {1, 1},
    update_constitution: {1, 1},
    hard_fork_initiation: {1, 1},
    pp_network_group: {1, 1},
    pp_economic_group: {1, 1},
    pp_technical_group: {1, 1},
    pp_governance_group: {1, 1},
    treasury_withdrawal: {1, 1}
  }

  defstruct min_fee_a: 44,
            min_fee_b: 155_381,
            ref_script_range: 25_600,
            ref_script_base: {15, 1},
            ref_script_multiplier: {6, 5},
            coins_per_utxo_byte: 4_310,
            coins_per_utxo_word: 0,
            min_utxo_value: 0,
            d: {0, 1},
            extra_entropy: :neutral,
            max_block_body_size: 90_112,
            max_block_header_size: 1_100,
            max_tx_size: 16_384,
            max_val_size: 5_000,
            max_ref_scripts_size_per_tx: 204_800,
            max_ref_scripts_size_per_block: 1_048_576,
            key_deposit: 2_000_000,
            pool_deposit: 500_000_000,
            pool_retire_max_epoch: 18,
            a0: {3, 10},
            min_pool_cost: 340_000_000,
            min_pool_margin: {0, 1},
            n_opt: 500,
            rho: {3, 1_000},
            tau: {2, 10},
            collateral_percentage: 150,
            max_collateral_inputs: 3,
            price_mem: {577, 10_000},
            price_step: {721, 10_000_000},
            max_tx_ex_units: %{mem: 14_000_000, steps: 10_000_000_000},
            max_block_ex_units: %{mem: 62_000_000, steps: 20_000_000_000},
            pool_voting_thresholds: @default_pool_voting_thresholds,
            drep_voting_thresholds: @default_drep_voting_thresholds,
            committee_min_size: 7,
            committee_max_term_length: 146,
            gov_action_lifetime: 6,
            gov_action_deposit: 100_000_000_000,
            drep_deposit: 500_000_000,
            drep_activity: 20,
            protocol_version: {10, 0},
            cost_models: %{},
            unknown_cost_models: %{},
            leios: nil,
            max_pledge_leverage: nil,
            peras: nil,
            ref_inputs_cost_per_multi_asset_byte: 0,
            ref_inputs_cost_per_datum_byte: 0

  @type t :: %__MODULE__{}

  @spec from_json(map()) :: t()
  def from_json(m) when is_map(m) do
    ref = Map.get(m, "min_fee_reference_scripts", %{})
    prices = Map.get(m, "script_execution_prices", %{})
    tx_ex = Map.get(m, "max_execution_units_per_transaction", %{})
    blk_ex = Map.get(m, "max_execution_units_per_block", %{})
    ver = Map.get(m, "version", %{"major" => 10, "minor" => 0})
    cms = parse_cost_models_json(Map.get(m, "plutus_cost_models", %{}))

    %__MODULE__{
      min_fee_a: Map.get(m, "min_fee_coefficient", 44),
      min_fee_b: Map.get(m, "min_fee_constant", 155_381),
      ref_script_range: Map.get(ref, "range", 25_600),
      ref_script_base: parse_rat(Map.get(ref, "base"), {15, 1}),
      ref_script_multiplier: parse_rat(Map.get(ref, "multiplier"), {6, 5}),
      coins_per_utxo_byte: Map.get(m, "min_utxo_deposit_coefficient", 4_310),
      max_block_body_size: Map.get(m, "max_block_body_size", 90_112),
      max_block_header_size: Map.get(m, "max_block_header_size", 1_100),
      max_tx_size: Map.get(m, "max_transaction_size", 16_384),
      max_val_size: Map.get(m, "max_value_size", 5_000),
      max_ref_scripts_size_per_tx: Map.get(m, "max_reference_scripts_size", 204_800),
      max_ref_scripts_size_per_block: 1_048_576,
      key_deposit: Map.get(m, "stake_credential_deposit", 2_000_000),
      pool_deposit: Map.get(m, "stake_pool_deposit", 500_000_000),
      pool_retire_max_epoch: Map.get(m, "stake_pool_retirement_epoch_bound", 18),
      a0: parse_rat(Map.get(m, "stake_pool_pledge_influence"), {3, 10}),
      min_pool_cost: Map.get(m, "min_stake_pool_cost", 340_000_000),
      min_pool_margin: parse_rat(Map.get(m, "min_pool_margin"), {0, 1}),
      n_opt: Map.get(m, "desired_number_of_stake_pools", 500),
      rho: parse_rat(Map.get(m, "monetary_expansion"), {3, 1_000}),
      tau: parse_rat(Map.get(m, "treasury_expansion"), {2, 10}),
      collateral_percentage: Map.get(m, "collateral_percentage", 150),
      max_collateral_inputs: Map.get(m, "max_collateral_inputs", 3),
      price_mem: parse_rat(Map.get(prices, "mem_price"), {577, 10_000}),
      price_step: parse_rat(Map.get(prices, "step_price"), {721, 10_000_000}),
      max_tx_ex_units: %{
        mem: Map.get(tx_ex, "mem", 14_000_000),
        steps: Map.get(tx_ex, "steps", 10_000_000_000)
      },
      max_block_ex_units: %{
        mem: Map.get(blk_ex, "mem", 62_000_000),
        steps: Map.get(blk_ex, "steps", 20_000_000_000)
      },
      pool_voting_thresholds:
        Map.merge(
          @default_pool_voting_thresholds,
          parse_thresholds(Map.get(m, "stake_pool_voting_thresholds", %{}))
        ),
      drep_voting_thresholds:
        Map.merge(
          @default_drep_voting_thresholds,
          parse_thresholds(Map.get(m, "delegate_representative_voting_thresholds", %{}))
        ),
      committee_min_size: Map.get(m, "constitutional_committee_min_size", 7),
      committee_max_term_length: Map.get(m, "constitutional_committee_max_term_length", 146),
      gov_action_lifetime: Map.get(m, "governance_action_lifetime", 6),
      gov_action_deposit: Map.get(m, "governance_action_deposit", 100_000_000_000),
      drep_deposit: Map.get(m, "delegate_representative_deposit", 500_000_000),
      drep_activity: Map.get(m, "delegate_representative_max_idle_time", 20),
      protocol_version: {Map.get(ver, "major", 10), Map.get(ver, "minor", 0)},
      cost_models: cms
    }
  end

  @spec from_cbor_list([Cbor.Annotated.t()]) :: {:ok, t()} | {:error, term()}
  def from_cbor_list(fields) when is_list(fields) and length(fields) >= 31 do
    u = &unwrap/1

    with {:uint, min_fee_a} <- u.(Enum.at(fields, 0)),
         {:uint, min_fee_b} <- u.(Enum.at(fields, 1)),
         {:uint, max_block_body_size} <- u.(Enum.at(fields, 2)),
         {:uint, max_tx_size} <- u.(Enum.at(fields, 3)),
         {:uint, max_block_header_size} <- u.(Enum.at(fields, 4)),
         {:uint, key_deposit} <- u.(Enum.at(fields, 5)),
         {:uint, pool_deposit} <- u.(Enum.at(fields, 6)),
         {:uint, e_max} <- u.(Enum.at(fields, 7)),
         {:uint, n_opt} <- u.(Enum.at(fields, 8)),
         {:ok, a0} <- decode_cbor_rat(Enum.at(fields, 9)),
         {:ok, rho} <- decode_cbor_rat(Enum.at(fields, 10)),
         {:ok, tau} <- decode_cbor_rat(Enum.at(fields, 11)),
         {:array, [pv_maj_a, pv_min_a]} <- u.(Enum.at(fields, 12)),
         {:uint, pv_maj} <- u.(pv_maj_a),
         {:uint, pv_min} <- u.(pv_min_a),
         {:uint, min_pool_cost} <- u.(Enum.at(fields, 13)),
         {:uint, coins_per_byte} <- u.(Enum.at(fields, 14)),
         {:ok, {cms, unknown_cms}} <- decode_cbor_cost_models(Enum.at(fields, 15)),
         {:ok, {pm, ps}} <- decode_cbor_prices(Enum.at(fields, 16)),
         {:ok, max_tx_ex} <- decode_cbor_ex_units(Enum.at(fields, 17)),
         {:ok, max_blk_ex} <- decode_cbor_ex_units(Enum.at(fields, 18)),
         {:uint, max_val_size} <- u.(Enum.at(fields, 19)),
         {:uint, coll_pct} <- u.(Enum.at(fields, 20)),
         {:uint, max_coll} <- u.(Enum.at(fields, 21)),
         {:ok, pool_vt} <- decode_cbor_pool_thresholds(Enum.at(fields, 22)),
         {:ok, drep_vt} <- decode_cbor_drep_thresholds(Enum.at(fields, 23)),
         {:uint, cc_min} <- u.(Enum.at(fields, 24)),
         {:uint, cc_max_term} <- u.(Enum.at(fields, 25)),
         {:uint, gov_life} <- u.(Enum.at(fields, 26)),
         {:uint, gov_dep} <- u.(Enum.at(fields, 27)),
         {:uint, drep_dep} <- u.(Enum.at(fields, 28)),
         {:uint, drep_act} <- u.(Enum.at(fields, 29)),
         {:ok, ref_base} <- decode_cbor_rat(Enum.at(fields, 30)) do
      max_ref_blk =
        case Enum.at(fields, 31) do
          nil ->
            1_048_576

          ann ->
            case u.(ann) do
              {:uint, n} -> n
              _ -> 1_048_576
            end
        end

      max_ref_tx =
        case Enum.at(fields, 32) do
          nil ->
            204_800

          ann ->
            case u.(ann) do
              {:uint, n} -> n
              _ -> 204_800
            end
        end

      min_pool_margin =
        case Enum.at(fields, 36) do
          nil ->
            {0, 1}

          ann ->
            case decode_cbor_rat(ann) do
              {:ok, r} -> r
              _ -> {0, 1}
            end
        end

      max_pledge_leverage =
        case Enum.at(fields, 35) do
          nil -> nil
          ann -> decode_cbor_strict_maybe_rat(ann)
        end

      leios_pp =
        if length(fields) >= 44 do
          with {:uint, ann_ms} <- u.(Enum.at(fields, 37)),
               {:uint, vote_ms} <- u.(Enum.at(fields, 38)),
               {:uint, diff_ms} <- u.(Enum.at(fields, 39)),
               {:uint, comm_sz} <- u.(Enum.at(fields, 40)),
               {:ok, quorum} <- decode_cbor_rat(Enum.at(fields, 41)),
               {:uint, max_eb_refs} <- u.(Enum.at(fields, 42)),
               {:uint, max_eb_txs} <- u.(Enum.at(fields, 43)) do
            base_leios = %{
              announcement_period_ms: ann_ms,
              vote_period_ms: vote_ms,
              diffusion_period_ms: diff_ms,
              committee_size: comm_sz,
              quorum_threshold: quorum,
              max_eb_refs_size: max_eb_refs,
              max_eb_txs_size: max_eb_txs
            }

            with {:ok, max_eb_ex} <- decode_cbor_ex_units(Enum.at(fields, 44)),
                 {:uint, max_ref_eb} <- u.(Enum.at(fields, 45)) do
              Map.merge(base_leios, %{
                max_eb_ex_units: max_eb_ex,
                max_ref_script_size_per_eb: max_ref_eb
              })
            else
              _ -> base_leios
            end
          else
            _ -> nil
          end
        else
          nil
        end

      peras_pp =
        if length(fields) >= 52 do
          with {:uint, min_age} <- u.(Enum.at(fields, 46)),
               {:ok, healing} <- decode_cbor_rat(Enum.at(fields, 47)),
               {:uint, cert_boost} <- u.(Enum.at(fields, 48)),
               {:uint, target_comm} <- u.(Enum.at(fields, 49)),
               {:ok, boot_round} <- decode_cbor_strict_maybe_uint(Enum.at(fields, 50)),
               {:ok, safety_margin} <- decode_cbor_rat(Enum.at(fields, 51)) do
            %{
              min_candidate_block_age: min_age,
              healing_factor: healing,
              cert_boost: cert_boost,
              target_committee_size: target_comm,
              bootstrap_round: boot_round,
              quorum_threshold_safety_margin: safety_margin
            }
          else
            _ -> nil
          end
        else
          nil
        end

      ref_ma_cost =
        case Enum.at(fields, 52) do
          nil -> 0
          ann -> case u.(ann), do: ({:uint, n} -> n; _ -> 0)
        end

      ref_datum_cost =
        case Enum.at(fields, 53) do
          nil -> 0
          ann -> case u.(ann), do: ({:uint, n} -> n; _ -> 0)
        end

      {:ok,
       %__MODULE__{
         min_fee_a: min_fee_a,
         min_fee_b: min_fee_b,
         max_block_body_size: max_block_body_size,
         max_tx_size: max_tx_size,
         max_block_header_size: max_block_header_size,
         key_deposit: key_deposit,
         pool_deposit: pool_deposit,
         pool_retire_max_epoch: e_max,
         n_opt: n_opt,
         a0: a0,
         rho: rho,
         tau: tau,
         protocol_version: {pv_maj, pv_min},
         min_pool_cost: min_pool_cost,
         min_pool_margin: min_pool_margin,
         coins_per_utxo_byte: coins_per_byte,
         cost_models: cms,
         unknown_cost_models: unknown_cms,
         price_mem: pm,
         price_step: ps,
         max_tx_ex_units: max_tx_ex,
         max_block_ex_units: max_blk_ex,
         max_val_size: max_val_size,
         collateral_percentage: coll_pct,
         max_collateral_inputs: max_coll,
         pool_voting_thresholds: pool_vt,
         drep_voting_thresholds: drep_vt,
         committee_min_size: cc_min,
         committee_max_term_length: cc_max_term,
         gov_action_lifetime: gov_life,
         gov_action_deposit: gov_dep,
         drep_deposit: drep_dep,
         drep_activity: drep_act,
         ref_script_base: ref_base,
         max_ref_scripts_size_per_block: max_ref_blk,
         max_ref_scripts_size_per_tx: max_ref_tx,
         leios: leios_pp,
         max_pledge_leverage: max_pledge_leverage,
         peras: peras_pp,
         ref_inputs_cost_per_multi_asset_byte: ref_ma_cost,
         ref_inputs_cost_per_datum_byte: ref_datum_cost
       }}
    else
      _ -> {:error, :invalid_pparams_cbor}
    end
  end

  def from_cbor_list(_), do: {:error, :invalid_pparams_cbor}

  @spec major_version(t()) :: non_neg_integer()
  def major_version(%__MODULE__{protocol_version: {maj, _min}}), do: maj

  @spec apply_update(t(), map()) :: t()
  def apply_update(%__MODULE__{} = pp, update) when is_map(update) do
    Enum.reduce(update, pp, fn {k, v}, acc ->
      case k do
        0 ->
          %{acc | min_fee_a: v}

        1 ->
          %{acc | min_fee_b: v}

        2 ->
          %{acc | max_block_body_size: v}

        3 ->
          %{acc | max_tx_size: v}

        4 ->
          %{acc | max_block_header_size: v}

        5 ->
          %{acc | key_deposit: v}

        6 ->
          %{acc | pool_deposit: v}

        7 ->
          %{acc | pool_retire_max_epoch: v}

        8 ->
          %{acc | n_opt: v}

        9 ->
          %{acc | a0: to_rat(v)}

        10 ->
          %{acc | rho: to_rat(v)}

        11 ->
          %{acc | tau: to_rat(v)}

        16 ->
          %{acc | min_pool_cost: v}

        17 ->
          %{acc | coins_per_utxo_byte: v}

        18 ->
          {known_cms, unknown_cms} = split_update_cms(v, acc.protocol_version)
          new_cost_models = Map.merge(acc.cost_models, known_cms)

          new_unknown_cost_models =
            acc.unknown_cost_models
            |> Map.merge(unknown_cms)
            |> drop_known_cost_model_keys(new_cost_models)

          %{
            acc
            | cost_models: new_cost_models,
              unknown_cost_models: new_unknown_cost_models
          }

        19 ->
          update_prices(acc, v)

        20 ->
          %{acc | max_tx_ex_units: normalize_ex_units(v)}

        21 ->
          %{acc | max_block_ex_units: normalize_ex_units(v)}

        22 ->
          %{acc | max_val_size: v}

        23 ->
          %{acc | collateral_percentage: v}

        24 ->
          %{acc | max_collateral_inputs: v}

        25 ->
          %{acc | pool_voting_thresholds: map_pool_vt(v)}

        26 ->
          %{acc | drep_voting_thresholds: map_drep_vt(v)}

        27 ->
          %{acc | committee_min_size: v}

        28 ->
          %{acc | committee_max_term_length: v}

        29 ->
          %{acc | gov_action_lifetime: v}

        30 ->
          %{acc | gov_action_deposit: v}

        31 ->
          %{acc | drep_deposit: v}

        32 ->
          %{acc | drep_activity: v}

        33 ->
          %{acc | ref_script_base: to_rat(v)}

        34 ->
          %{acc | max_ref_scripts_size_per_block: v}

        35 ->
          %{acc | max_ref_scripts_size_per_tx: v}

        36 ->
          %{acc | ref_script_range: v}

        37 ->
          %{acc | ref_script_multiplier: to_rat(v)}

        38 ->
          %{acc | max_pledge_leverage: if(v == nil, do: nil, else: to_rat(v))}

        39 ->
          %{acc | min_pool_margin: to_rat(v)}

        40 ->
          %{acc | leios: Map.put(acc.leios || %{}, :announcement_period_ms, v)}

        41 ->
          %{acc | leios: Map.put(acc.leios || %{}, :vote_period_ms, v)}

        42 ->
          %{acc | leios: Map.put(acc.leios || %{}, :diffusion_period_ms, v)}

        43 ->
          %{acc | leios: Map.put(acc.leios || %{}, :committee_size, v)}

        44 ->
          %{acc | leios: Map.put(acc.leios || %{}, :quorum_threshold, to_rat(v))}

        45 ->
          %{acc | leios: Map.put(acc.leios || %{}, :max_eb_refs_size, v)}

        46 ->
          %{acc | leios: Map.put(acc.leios || %{}, :max_eb_txs_size, v)}

        47 ->
          %{acc | leios: Map.put(acc.leios || %{}, :max_eb_ex_units, normalize_ex_units(v))}

        48 ->
          %{acc | leios: Map.put(acc.leios || %{}, :max_ref_script_size_per_eb, v)}

        49 ->
          %{acc | peras: Map.put(acc.peras || %{}, :min_candidate_block_age, v)}

        50 ->
          %{acc | peras: Map.put(acc.peras || %{}, :healing_factor, to_rat(v))}

        51 ->
          %{acc | peras: Map.put(acc.peras || %{}, :cert_boost, v)}

        52 ->
          %{acc | peras: Map.put(acc.peras || %{}, :target_committee_size, v)}

        53 ->
          %{acc | peras: Map.put(acc.peras || %{}, :bootstrap_round, v)}

        54 ->
          %{acc | peras: Map.put(acc.peras || %{}, :quorum_threshold_safety_margin, to_rat(v))}

        55 ->
          %{acc | ref_inputs_cost_per_multi_asset_byte: v}

        56 ->
          %{acc | ref_inputs_cost_per_datum_byte: v}

        _ ->
          acc
      end
    end)
  end

  @spec from_shelley_genesis(map()) :: t()
  def from_shelley_genesis(genesis) when is_map(genesis) do
    m = Map.get(genesis, "protocolParams", genesis)
    ver = Map.get(m, "protocolVersion", %{"major" => 2, "minor" => 0})

    %__MODULE__{
      min_fee_a: Map.get(m, "minFeeA", 44),
      min_fee_b: Map.get(m, "minFeeB", 155_381),
      max_block_body_size: Map.get(m, "maxBlockBodySize", 65_536),
      max_tx_size: Map.get(m, "maxTxSize", 16_384),
      max_block_header_size: Map.get(m, "maxBlockHeaderSize", 1_100),
      key_deposit: Map.get(m, "keyDeposit", 2_000_000),
      pool_deposit: Map.get(m, "poolDeposit", 500_000_000),
      pool_retire_max_epoch: Map.get(m, "eMax", 18),
      n_opt: Map.get(m, "nOpt", 150),
      a0: parse_json_rat(Map.get(m, "a0"), {3, 10}),
      rho: parse_json_rat(Map.get(m, "rho"), {3, 1_000}),
      tau: parse_json_rat(Map.get(m, "tau"), {2, 10}),
      d: parse_json_rat(Map.get(m, "decentralisationParam"), {1, 1}),
      extra_entropy: parse_extra_entropy(Map.get(m, "extraEntropy")),
      protocol_version: {Map.get(ver, "major", 2), Map.get(ver, "minor", 0)},
      min_utxo_value: Map.get(m, "minUTxOValue", 1_000_000),
      min_pool_cost: Map.get(m, "minPoolCost", 340_000_000),
      coins_per_utxo_byte: 0,
      coins_per_utxo_word: 0,
      max_val_size: 0,
      collateral_percentage: 0,
      max_collateral_inputs: 0,
      max_tx_ex_units: %{mem: 0, steps: 0},
      max_block_ex_units: %{mem: 0, steps: 0},
      ref_script_base: {0, 1},
      cost_models: %{},
      unknown_cost_models: %{}
    }
  end

  @spec apply_legacy_update(t(), map()) :: t()
  def apply_legacy_update(%__MODULE__{} = pp, update) when is_map(update) do
    pv_major = major_version(pp)

    pp_core = apply_update(pp, Map.drop(update, [12, 13, 14, 15, 17]))

    Enum.reduce(update, pp_core, fn {k, v}, acc ->
      case k do
        12 ->
          %{acc | d: to_rat(v)}

        13 ->
          %{acc | extra_entropy: normalize_extra_entropy(v)}

        14 ->
          %{acc | protocol_version: normalize_pv(v)}

        15 ->
          %{acc | min_utxo_value: v}

        17 ->
          if pv_major in [5, 6] do
            %{acc | coins_per_utxo_word: v}
          else
            %{acc | coins_per_utxo_byte: v}
          end

        _ ->
          acc
      end
    end)
  end

  @spec upgrade_to_alonzo(t(), map() | nil) :: t()
  def upgrade_to_alonzo(%__MODULE__{} = pp, nil), do: upgrade_to_alonzo(pp, %{})

  def upgrade_to_alonzo(%__MODULE__{} = pp, alonzo_genesis) when is_map(alonzo_genesis) do
    prices = Map.get(alonzo_genesis, "executionPrices", %{})
    tx_ex = Map.get(alonzo_genesis, "maxTxExUnits", %{})
    blk_ex = Map.get(alonzo_genesis, "maxBlockExUnits", %{})
    cms = parse_alonzo_cost_models(Map.get(alonzo_genesis, "costModels", %{}))

    %{
      pp
      | coins_per_utxo_word: Map.get(alonzo_genesis, "lovelacePerUTxOWord", 34_482),
        price_mem: parse_json_rat(Map.get(prices, "prMem"), pp.price_mem),
        price_step: parse_json_rat(Map.get(prices, "prSteps"), pp.price_step),
        max_tx_ex_units: %{
          mem: Map.get(tx_ex, "exUnitsMem", 10_000_000),
          steps: Map.get(tx_ex, "exUnitsSteps", 10_000_000_000)
        },
        max_block_ex_units: %{
          mem: Map.get(blk_ex, "exUnitsMem", 50_000_000),
          steps: Map.get(blk_ex, "exUnitsSteps", 40_000_000_000)
        },
        max_val_size: Map.get(alonzo_genesis, "maxValueSize", 5_000),
        collateral_percentage: Map.get(alonzo_genesis, "collateralPercentage", 150),
        max_collateral_inputs: Map.get(alonzo_genesis, "maxCollateralInputs", 3),
        cost_models: Map.merge(pp.cost_models, cms)
    }
  end

  @spec upgrade_to_babbage(t()) :: t()
  def upgrade_to_babbage(%__MODULE__{} = pp) do
    coins_per_byte =
      if pp.coins_per_utxo_byte > 0 do
        pp.coins_per_utxo_byte
      else
        div(pp.coins_per_utxo_word, 8)
      end

    %{pp | coins_per_utxo_byte: coins_per_byte, d: {0, 1}, extra_entropy: :neutral}
  end

  @spec upgrade_to_conway(t(), map() | nil) :: t()
  def upgrade_to_conway(%__MODULE__{} = pp, nil), do: upgrade_to_conway(pp, %{})

  def upgrade_to_conway(%__MODULE__{} = pp, conway_genesis) when is_map(conway_genesis) do
    cms =
      case Map.get(conway_genesis, "plutusV3CostModel") do
        vals when is_list(vals) -> Map.put(pp.cost_models, :v3, vals)
        _ -> pp.cost_models
      end

    ref_base =
      case Map.get(conway_genesis, "minFeeRefScriptCostPerByte") do
        nil -> pp.ref_script_base
        v -> parse_json_rat(v, pp.ref_script_base)
      end

    %{
      pp
      | pool_voting_thresholds:
          Map.merge(
            @default_pool_voting_thresholds,
            parse_thresholds(Map.get(conway_genesis, "poolVotingThresholds", %{}))
          ),
        drep_voting_thresholds:
          Map.merge(
            @default_drep_voting_thresholds,
            parse_thresholds(Map.get(conway_genesis, "dRepVotingThresholds", %{}))
          ),
        committee_min_size: Map.get(conway_genesis, "committeeMinSize", pp.committee_min_size),
        committee_max_term_length:
          Map.get(conway_genesis, "committeeMaxTermLength", pp.committee_max_term_length),
        gov_action_lifetime: Map.get(conway_genesis, "govActionLifetime", pp.gov_action_lifetime),
        gov_action_deposit: Map.get(conway_genesis, "govActionDeposit", pp.gov_action_deposit),
        drep_deposit: Map.get(conway_genesis, "dRepDeposit", pp.drep_deposit),
        drep_activity: Map.get(conway_genesis, "dRepActivity", pp.drep_activity),
        ref_script_base: ref_base,
        cost_models: cms
    }
  end

  @spec upgrade_to_dijkstra(t()) :: t()
  def upgrade_to_dijkstra(%__MODULE__{} = pp) do
    case Map.pop(pp.unknown_cost_models, 3) do
      {nil, _} ->
        pp

      {v4_vals, rest_unknown} ->
        cms = Map.put_new(pp.cost_models, :v4, v4_vals)
        %{pp | cost_models: cms, unknown_cost_models: rest_unknown}
    end
  end

  defp to_rat({n, d}), do: Rational.new(n, d)

  defp update_prices(acc, {pm, ps}), do: %{acc | price_mem: to_rat(pm), price_step: to_rat(ps)}
  defp update_prices(acc, [pm, ps]), do: %{acc | price_mem: to_rat(pm), price_step: to_rat(ps)}

  defp normalize_ex_units({mem, steps}), do: %{mem: mem, steps: steps}
  defp normalize_ex_units([mem, steps]), do: %{mem: mem, steps: steps}
  defp normalize_ex_units(%{mem: mem, steps: steps}), do: %{mem: mem, steps: steps}

  defp split_update_cms(cm_entries, {pv_maj, _})
       when is_list(cm_entries) or is_map(cm_entries) do
    v4_known? = pv_maj >= 12

    Enum.reduce(cm_entries, {%{}, %{}}, fn
      {0, vals}, {known, unknown} ->
        {Map.put(known, :v1, vals), unknown}

      {1, vals}, {known, unknown} ->
        {Map.put(known, :v2, vals), unknown}

      {2, vals}, {known, unknown} ->
        {Map.put(known, :v3, vals), unknown}

      {3, vals}, {known, unknown} when v4_known? ->
        {Map.put(known, :v4, vals), unknown}

      {:v1, vals}, {known, unknown} ->
        {Map.put(known, :v1, vals), unknown}

      {:v2, vals}, {known, unknown} ->
        {Map.put(known, :v2, vals), unknown}

      {:v3, vals}, {known, unknown} ->
        {Map.put(known, :v3, vals), unknown}

      {:v4, vals}, {known, unknown} when v4_known? ->
        {Map.put(known, :v4, vals), unknown}

      {k, vals}, {known, unknown} when is_integer(k) and k >= 3 and k <= 255 and is_list(vals) ->
        {known, Map.put(unknown, k, vals)}

      _, acc ->
        acc
    end)
  end

  defp drop_known_cost_model_keys(unknown, known) do
    known_int_keys =
      Enum.reduce(known, [], fn
        {:v1, _}, acc -> [0 | acc]
        {:v2, _}, acc -> [1 | acc]
        {:v3, _}, acc -> [2 | acc]
        {:v4, _}, acc -> [3 | acc]
        _, acc -> acc
      end)

    Map.drop(unknown, known_int_keys)
  end

  defp map_pool_vt([a, b, c, d, e]), do: map_pool_vt({a, b, c, d, e})

  defp map_pool_vt({a, b, c, d, e}) do
    %{
      motion_no_confidence: to_rat(a),
      committee_normal: to_rat(b),
      committee_no_confidence: to_rat(c),
      hard_fork_initiation: to_rat(d),
      security_voting_threshold: to_rat(e)
    }
  end

  defp map_pool_vt(%{} = map), do: Map.merge(@default_pool_voting_thresholds, map)

  defp map_drep_vt([a, b, c, d, e, f, g, h, i, j]),
    do: map_drep_vt({a, b, c, d, e, f, g, h, i, j})

  defp map_drep_vt({a, b, c, d, e, f, g, h, i, j}) do
    %{
      motion_no_confidence: to_rat(a),
      committee_normal: to_rat(b),
      committee_no_confidence: to_rat(c),
      update_constitution: to_rat(d),
      hard_fork_initiation: to_rat(e),
      pp_network_group: to_rat(f),
      pp_economic_group: to_rat(g),
      pp_technical_group: to_rat(h),
      pp_governance_group: to_rat(i),
      treasury_withdrawal: to_rat(j)
    }
  end

  defp map_drep_vt(%{} = map), do: Map.merge(@default_drep_voting_thresholds, map)

  defp parse_rat(nil, default), do: default
  defp parse_rat(%{"numerator" => n, "denominator" => d}, _default), do: Rational.new(n, d)

  @threshold_keys %{
    "motion_no_confidence" => :motion_no_confidence,
    "committee_normal" => :committee_normal,
    "committee_no_confidence" => :committee_no_confidence,
    "hard_fork_initiation" => :hard_fork_initiation,
    "security_voting_threshold" => :security_voting_threshold,
    "pp_security_group" => :security_voting_threshold,
    "update_constitution" => :update_constitution,
    "constitution" => :update_constitution,
    "pp_network_group" => :pp_network_group,
    "pp_economic_group" => :pp_economic_group,
    "pp_technical_group" => :pp_technical_group,
    "pp_governance_group" => :pp_governance_group,
    "treasury_withdrawal" => :treasury_withdrawal,
    "treasury_withdrawals" => :treasury_withdrawal,
    "committeeNormal" => :committee_normal,
    "committeeNoConfidence" => :committee_no_confidence,
    "hardForkInitiation" => :hard_fork_initiation,
    "motionNoConfidence" => :motion_no_confidence,
    "ppSecurityGroup" => :security_voting_threshold,
    "updateToConstitution" => :update_constitution,
    "ppNetworkGroup" => :pp_network_group,
    "ppEconomicGroup" => :pp_economic_group,
    "ppTechnicalGroup" => :pp_technical_group,
    "ppGovGroup" => :pp_governance_group,
    "treasuryWithdrawal" => :treasury_withdrawal
  }

  defp parse_thresholds(map) when is_map(map) do
    Enum.reduce(map, %{}, fn {k, v}, acc ->
      case Map.fetch(@threshold_keys, k) do
        {:ok, atom_key} ->
          Map.put(acc, atom_key, parse_json_rat(v, {1, 1}))

        :error ->
          raise ArgumentError, "unknown voting threshold key: #{inspect(k)}"
      end
    end)
  end

  @doc false
  def parse_json_rat(nil, default), do: default
  def parse_json_rat(n, _default) when is_integer(n), do: {n, 1}
  def parse_json_rat(%{"numerator" => n, "denominator" => d}, _default), do: Rational.new(n, d)

  def parse_json_rat(f, _default) when is_float(f) do
    f
    |> :erlang.float_to_binary([:short])
    |> parse_decimal_string()
  end

  defp parse_decimal_string(str) do
    {mantissa, exp} =
      case String.split(str, ~r/[eE]/, parts: 2) do
        [m] -> {m, 0}
        [m, e] -> {m, String.to_integer(e)}
      end

    {digits, frac_len} =
      case String.split(mantissa, ".", parts: 2) do
        [int_part] -> {int_part, 0}
        [int_part, frac_part] -> {int_part <> frac_part, byte_size(frac_part)}
      end

    num = String.to_integer(digits)
    shift = exp - frac_len

    if shift >= 0 do
      Rational.new(num * pow10(shift), 1)
    else
      Rational.new(num, pow10(-shift))
    end
  end

  defp pow10(0), do: 1
  defp pow10(n) when is_integer(n) and n > 0, do: Integer.pow(10, n)

  defp parse_extra_entropy(%{"tag" => "NeutralNonce"}), do: :neutral

  defp parse_extra_entropy(%{"contents" => hex}) when is_binary(hex) do
    {:nonce, Base.decode16!(hex, case: :lower)}
  end

  defp parse_extra_entropy(_), do: :neutral

  defp normalize_extra_entropy(:neutral), do: :neutral
  defp normalize_extra_entropy({:nonce, <<_::256>>} = n), do: n
  defp normalize_extra_entropy(<<_::256>> = b), do: {:nonce, b}
  defp normalize_extra_entropy(_), do: :neutral

  defp normalize_pv({maj, min}) when is_integer(maj) and is_integer(min), do: {maj, min}
  defp normalize_pv([maj, min]) when is_integer(maj) and is_integer(min), do: {maj, min}

  defp parse_alonzo_cost_models(map) when is_map(map) do
    Enum.reduce(map, %{}, fn
      {"PlutusV1", vals}, acc when is_map(vals) ->
        ordered = vals |> Enum.sort_by(&elem(&1, 0)) |> Enum.map(&elem(&1, 1))
        Map.put(acc, :v1, ordered)

      {"PlutusV1", vals}, acc when is_list(vals) ->
        Map.put(acc, :v1, vals)

      {"PlutusV2", vals}, acc when is_map(vals) ->
        ordered = vals |> Enum.sort_by(&elem(&1, 0)) |> Enum.map(&elem(&1, 1))
        Map.put(acc, :v2, ordered)

      {"PlutusV2", vals}, acc when is_list(vals) ->
        Map.put(acc, :v2, vals)

      _, acc ->
        acc
    end)
  end

  defp parse_cost_models_json(map) when is_map(map) do
    Enum.reduce(map, %{}, fn
      {"plutus_v1", vals}, acc when is_list(vals) -> Map.put(acc, :v1, vals)
      {"plutus_v2", vals}, acc when is_list(vals) -> Map.put(acc, :v2, vals)
      {"plutus_v3", vals}, acc when is_list(vals) -> Map.put(acc, :v3, vals)
      {"plutus_v4", vals}, acc when is_list(vals) -> Map.put(acc, :v4, vals)
      {"PlutusV4", vals}, acc when is_list(vals) -> Map.put(acc, :v4, vals)
      _, acc -> acc
    end)
  end

  defp decode_cbor_rat(ann) do
    case unwrap(ann) do
      {:tag, 30, inner} ->
        case unwrap(inner) do
          {:array, [n_a, d_a]} ->
            with {:uint, n} <- unwrap(n_a),
                 {:uint, d} when d > 0 <- unwrap(d_a) do
              {:ok, Rational.new(n, d)}
            else
              _ -> {:error, :invalid_rat}
            end

          _ ->
            {:error, :invalid_rat}
        end

      {:array, [n_a, d_a]} ->
        with {:uint, n} <- unwrap(n_a),
             {:uint, d} when d > 0 <- unwrap(d_a) do
          {:ok, Rational.new(n, d)}
        else
          _ -> {:error, :invalid_rat}
        end

      _ ->
        {:error, :invalid_rat}
    end
  end

  defp decode_cbor_prices(ann) do
    with {:array, [pm_a, ps_a]} <- unwrap(ann),
         {:ok, pm} <- decode_cbor_rat(pm_a),
         {:ok, ps} <- decode_cbor_rat(ps_a) do
      {:ok, {pm, ps}}
    else
      _ -> {:error, :invalid_prices}
    end
  end

  defp decode_cbor_ex_units(ann) do
    with {:array, [m_a, s_a]} <- unwrap(ann),
         {:uint, m} <- unwrap(m_a),
         {:uint, s} <- unwrap(s_a) do
      {:ok, %{mem: m, steps: s}}
    else
      _ -> {:error, :invalid_ex_units}
    end
  end

  defp decode_cbor_cost_models(ann) do
    pairs =
      case unwrap(ann) do
        {:map, p} -> p
        {:map_indef, p} -> p
        _ -> []
      end

    {cms, unknown_cms} =
      Enum.reduce(pairs, {%{}, %{}}, fn {k_a, v_a}, {known, unknown} ->
        vals =
          case unwrap(v_a) do
            {:array, items} -> Enum.map(items, &decode_int/1)
            {:array_indef, items} -> Enum.map(items, &decode_int/1)
            _ -> nil
          end

        case {unwrap(k_a), vals} do
          {{:uint, 0}, v} when is_list(v) ->
            {Map.put(known, :v1, v), unknown}

          {{:uint, 1}, v} when is_list(v) ->
            {Map.put(known, :v2, v), unknown}

          {{:uint, 2}, v} when is_list(v) ->
            {Map.put(known, :v3, v), unknown}

          {{:uint, 3}, v} when is_list(v) ->
            {Map.put(known, :v4, v), unknown}

          {{:uint, k}, v} when k >= 4 and k <= 255 and is_list(v) ->
            {known, Map.put(unknown, k, v)}

          _ ->
            {known, unknown}
        end
      end)

    {:ok, {cms, unknown_cms}}
  end

  defp decode_cbor_pool_thresholds(ann) do
    with {:array, [a, b, c, d, e]} <- unwrap(ann),
         {:ok, r1} <- decode_cbor_rat(a),
         {:ok, r2} <- decode_cbor_rat(b),
         {:ok, r3} <- decode_cbor_rat(c),
         {:ok, r4} <- decode_cbor_rat(d),
         {:ok, r5} <- decode_cbor_rat(e) do
      {:ok,
       %{
         motion_no_confidence: r1,
         committee_normal: r2,
         committee_no_confidence: r3,
         hard_fork_initiation: r4,
         security_voting_threshold: r5
       }}
    else
      _ -> {:error, :invalid_pool_thresholds}
    end
  end

  defp decode_cbor_drep_thresholds(ann) do
    with {:array, [a, b, c, d, e, f, g, h, i, j]} <- unwrap(ann),
         {:ok, r1} <- decode_cbor_rat(a),
         {:ok, r2} <- decode_cbor_rat(b),
         {:ok, r3} <- decode_cbor_rat(c),
         {:ok, r4} <- decode_cbor_rat(d),
         {:ok, r5} <- decode_cbor_rat(e),
         {:ok, r6} <- decode_cbor_rat(f),
         {:ok, r7} <- decode_cbor_rat(g),
         {:ok, r8} <- decode_cbor_rat(h),
         {:ok, r9} <- decode_cbor_rat(i),
         {:ok, r10} <- decode_cbor_rat(j) do
      {:ok,
       %{
         motion_no_confidence: r1,
         committee_normal: r2,
         committee_no_confidence: r3,
         update_constitution: r4,
         hard_fork_initiation: r5,
         pp_network_group: r6,
         pp_economic_group: r7,
         pp_technical_group: r8,
         pp_governance_group: r9,
         treasury_withdrawal: r10
       }}
    else
      _ -> {:error, :invalid_drep_thresholds}
    end
  end

  defp decode_int(ann) do
    case unwrap(ann) do
      {:uint, n} -> n
      {:nint, n} -> n
      _ -> 0
    end
  end

  @spec min_pool_margin_from_genesis(map() | nil) :: Rational.t() | nil
  def min_pool_margin_from_genesis(nil), do: nil

  def min_pool_margin_from_genesis(gen) when is_map(gen) do
    case Map.get(gen, "minPoolMargin") do
      n when is_integer(n) -> Rational.new(n, 1)
      {n, d} when is_integer(n) and is_integer(d) and d > 0 -> Rational.new(n, d)
      %{"numerator" => n, "denominator" => d} -> Rational.new(n, d)
      f when is_float(f) -> parse_decimal_rat(:erlang.float_to_binary(f, [:short]))
      _ -> nil
    end
  end

  defp parse_decimal_rat(str) do
    {mantissa, exp10} =
      case String.split(str, ["e", "E"]) do
        [m] -> {m, 0}
        [m, e] -> {m, String.to_integer(e)}
      end

    {int_part, frac_part} =
      case String.split(mantissa, ".") do
        [i] -> {i, ""}
        [i, f] -> {i, f}
      end

    num = String.to_integer(int_part <> frac_part)
    scale = exp10 - String.length(frac_part)

    if scale >= 0 do
      Rational.new(num * Integer.pow(10, scale), 1)
    else
      Rational.new(num, Integer.pow(10, -scale))
    end
  end

  defp unwrap(%Cbor.Annotated{term: t}), do: t
  defp unwrap(t), do: t

  defp decode_cbor_strict_maybe_rat(ann) do
    case unwrap(ann) do
      {:simple, 22} ->
        nil

      {:array, []} ->
        nil

      {:array, [inner]} ->
        case decode_cbor_rat(inner) do
          {:ok, r} -> r
          _ -> nil
        end

      _ ->
        case decode_cbor_rat(ann) do
          {:ok, r} -> r
          _ -> nil
        end
    end
  end

  defp decode_cbor_strict_maybe_uint(ann) do
    case unwrap(ann) do
      {:simple, 22} -> {:ok, nil}
      {:array, []} -> {:ok, nil}
      {:array, [inner]} -> case unwrap(inner), do: ({:uint, n} -> {:ok, n}; _ -> :error)
      {:uint, n} -> {:ok, n}
      _ -> :error
    end
  end
end
