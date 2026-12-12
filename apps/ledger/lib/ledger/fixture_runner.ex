defmodule Ledger.FixtureRunner do
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRule

  @spec run_all(keyword()) :: %{results: [map()], passed: non_neg_integer(), total: non_neg_integer()}
  def run_all(opts \\ []) do
    fixtures_dir = Keyword.fetch!(opts, :fixtures_dir)
    amaru_dir = Keyword.get(opts, :amaru_dir)

    scenarios_dir = Path.join(fixtures_dir, "scenarios")

    files =
      scenarios_dir
      |> File.ls!()
      |> Enum.filter(&String.ends_with?(&1, ".json"))
      |> Enum.sort()

    entries =
      Enum.map(files, fn filename ->
        path = Path.join(scenarios_dir, filename)
        run_file(path, fixtures_dir, amaru_dir)
      end)

    passed = Enum.count(entries, & &1.matched)

    %{
      results: entries,
      passed: passed,
      total: length(entries)
    }
  end

  @spec run_file(String.t(), String.t(), String.t() | nil) :: map()
  def run_file(path, fixtures_dir, amaru_dir \\ nil) do
    filename = Path.basename(path)
    id = String.slice(filename, 0, 5)
    data = path |> File.read!() |> JSON.decode!()
    expected = normalize_expected(data["expected"])

    actual = evaluate_fixture(data, fixtures_dir, amaru_dir)

    %{
      id: id,
      filename: filename,
      expected: expected,
      result: actual,
      matched: actual == expected
    }
  end

  @spec evaluate_fixture(map(), String.t(), String.t() | nil) :: String.t()
  def evaluate_fixture(data, fixtures_dir, amaru_dir) do
    tx_hex = data["transaction"]
    tx_bytes = Base.decode16!(tx_hex, case: :mixed)

    case TxDecoder.decode_tx(tx_bytes) do
      {:error, _reason} ->
        "DecodingFailure"

      {:ok, tx} ->
        pp_json = load_ref_json(data["protocol_parameters"], fixtures_dir, amaru_dir)
        era_json = load_ref_json(data["era_history"], fixtures_dir, amaru_dir)
        pparams = PParams.from_json(pp_json)
        era_history = parse_era_history(era_json)
        slot = get_in(data, ["point", "slot"]) || 0
        epoch = slot_to_epoch(slot, era_history)
        network_id = network_to_id(data["network"])
        state = build_initial_state(data["initial_state"] || %{}, pparams, epoch, network_id)

        ctx = %{
          slot: slot,
          epoch: epoch,
          network_id: network_id,
          era_history: era_history
        }

        case LedgerRule.apply_tx(tx, state, ctx) do
          {:ok, _new_state} -> "pass"
          {:error, predicate} -> normalize_conformance_predicate(predicate)
        end
    end
  end

  defp normalize_conformance_predicate("OutputBootAddrAttrsTooBig"), do: "OutputTooBigUTxO"
  defp normalize_conformance_predicate("UnelectedCommitteeVoters"), do: "VotersDoNotExist"
  defp normalize_conformance_predicate(pred), do: pred

  defp normalize_expected("Pass"), do: "pass"
  defp normalize_expected(%{"decoding_failure" => true}), do: "DecodingFailure"
  defp normalize_expected(%{"predicate" => pred}) when is_binary(pred), do: pred
  defp normalize_expected(other), do: inspect(other)

  defp load_ref_json(%{"$ref" => ref} = spec, fixtures_dir, amaru_dir) do
    base =
      ref
      |> resolve_ref_path(fixtures_dir, amaru_dir)
      |> File.read!()
      |> JSON.decode!()

    case Map.get(spec, "$override") do
      nil -> base
      override when is_map(override) -> deep_merge(base, override)
    end
  end

  defp load_ref_json(map, _fixtures_dir, _amaru_dir) when is_map(map), do: map

  defp resolve_ref_path(ref, fixtures_dir, amaru_dir) do
    stripped = String.replace_prefix(ref, "common/", "")

    candidates =
      [
        Path.join(fixtures_dir, stripped),
        Path.join(fixtures_dir, ref)
      ] ++
        if amaru_dir do
          [Path.join(amaru_dir, ref), Path.join(amaru_dir, stripped)]
        else
          []
        end

    Enum.find(candidates, &File.exists?/1) ||
      raise "Missing fixture $ref #{ref} (searched #{inspect(candidates)})"
  end

  defp deep_merge(a, b) when is_map(a) and is_map(b) do
    Map.merge(a, b, fn
      "plutus_cost_models", _v1, v2 -> v2
      _k, v1, v2 -> deep_merge(v1, v2)
    end)
  end

  defp deep_merge(_a, b), do: b

  defp parse_era_history(json) do
    eras =
      Enum.map(Map.get(json, "eras", []), fn e ->
        %{
          start_slot: get_in(e, ["start", "slot"]) || 0,
          start_epoch: get_in(e, ["start", "epoch"]) || 0,
          start_time_ms: get_in(e, ["start", "time"]) || 0,
          end_slot: get_in(e, ["end", "slot"]),
          epoch_size: get_in(e, ["params", "epoch_size_slots"]) || 432_000,
          slot_length_ms: get_in(e, ["params", "slot_length"]) || 1_000
        }
      end)

    %{
      stability_window: Map.get(json, "stability_window", 129_600),
      system_start_ms: 0,
      eras: eras
    }
  end

  defp slot_to_epoch(slot, %{eras: eras}) do
    era =
      Enum.find(eras, fn e ->
        e.end_slot == nil or slot < e.end_slot
      end) || hd(eras)

    era.start_epoch + div(max(slot - era.start_slot, 0), era.epoch_size)
  end

  defp network_to_id("mainnet"), do: 1
  defp network_to_id(_), do: 0

  defp build_initial_state(init, pparams, epoch, network_id) do
    utxo =
      (init["utxo"] || [])
      |> Map.new(fn %{"input" => in_hex, "output" => out_hex} ->
        {:ok, tx_in} = TxDecoder.decode_utxo_input(Base.decode16!(in_hex, case: :mixed))
        {:ok, tx_out} = TxDecoder.decode_utxo_output(Base.decode16!(out_hex, case: :mixed))
        {tx_in, tx_out}
      end)

    accounts =
      (init["accounts"] || [])
      |> Map.new(fn a ->
        {:ok, cred} = TxDecoder.decode_credential(Base.decode16!(a["credential"], case: :mixed))

        drep =
          case a["drep"] do
            nil ->
              nil

            %{"id" => drep_hex} ->
              {:ok, d} = TxDecoder.decode_drep(Base.decode16!(drep_hex, case: :mixed))
              d
          end

        {cred,
         %{
           rewards: a["rewards"] || 0,
           deposit: a["deposit"] || pparams.key_deposit,
           pool: nil,
           drep: drep
         }}
      end)

    pools =
      (init["pools"] || [])
      |> Map.new(fn pool_hex ->
        pool_id = Base.decode16!(pool_hex, case: :mixed)
        {pool_id, %{operator: pool_id}}
      end)

    dreps =
      (init["dreps"] || [])
      |> Map.new(fn d ->
        {:ok, cred} = TxDecoder.decode_credential(Base.decode16!(d["credential"], case: :mixed))

        {cred,
         %{
           expiry: d["valid_until"] || 0,
           deposit: d["deposit"] || pparams.drep_deposit,
           anchor: nil
         }}
      end)

    {committee_members, committee_state} = parse_committee(init["committee"] || [])

    proposals =
      (init["proposals"] || [])
      |> Enum.map(fn [id_obj, kind_str, expires_after] ->
        gov_id = {
          Base.decode16!(id_obj["transaction_id"], case: :mixed),
          id_obj["proposal_index"]
        }

        parse_proposal_entry(gov_id, kind_str, expires_after)
      end)

    roots = parse_proposals_roots(init["proposals_roots"] || %{})

    guardrail =
      case init["guardrail_script"] do
        nil -> nil
        hex when is_binary(hex) -> Base.decode16!(hex, case: :mixed)
      end

    pots = init["pots"] || %{}
    dormant = get_in(init, ["governance_activity", "consecutive_dormant_epochs"]) || 0

    %State{
      epoch: epoch,
      network_id: network_id,
      utxo: utxo,
      accounts: accounts,
      pools: pools,
      dreps: dreps,
      committee_members: committee_members,
      committee_state: committee_state,
      proposals: proposals,
      proposals_roots: roots,
      drep_dormant_epochs: dormant,
      constitution: %{anchor: nil, guardrails_script: guardrail},
      treasury: pots["treasury"] || 0,
      reserves: pots["reserves"] || 0,
      pparams: pparams,
      prev_pparams: pparams
    }
  end

  defp parse_committee(list) do
    Enum.reduce(list, {%{}, %{}}, fn item, {members, states} ->
      {:ok, cold} =
        TxDecoder.decode_credential(Base.decode16!(item["cold_credential"], case: :mixed))

      members = Map.put(members, cold, item["valid_until"])

      states =
        case item["status"] do
          nil ->
            states

          "resigned" ->
            Map.put(states, cold, {:resigned, nil})

          hot_hex when is_binary(hot_hex) ->
            {:ok, hot} = TxDecoder.decode_credential(Base.decode16!(hot_hex, case: :mixed))
            Map.put(states, cold, {:authorized, hot})
        end

      {members, states}
    end)
  end

  defp parse_proposal_entry(gov_id, kind_str, expires_after) do
    action =
      cond do
        kind_str == "Information" ->
          :info_action

        kind_str == "Orphan" ->
          :orphan

        kind_str == "Constitution" ->
          {:new_constitution, nil, {{"", <<0::256>>}, nil}}

        kind_str == "ConstitutionalCommittee" ->
          {:no_confidence, nil}

        kind_str == "TreasuryWithdrawals" ->
          {:treasury_withdrawals, [], nil}

        kind_str == "ProtocolParameters" ->
          {:parameter_change, nil, [{8, 500}], nil}

        kind_str == "ProtocolParameters(security-group)" ->
          {:parameter_change, nil, [{2, 90_112}], nil}

        String.starts_with?(kind_str, "HardFork(") ->
          ver_str =
            kind_str
            |> String.trim_leading("HardFork(")
            |> String.trim_trailing(")")

          [maj, min] = ver_str |> String.split(".") |> Enum.map(&String.to_integer/1)
          {:hard_fork, nil, {maj, min}}

        true ->
          :info_action
      end

    %{
      id: gov_id,
      action: action,
      deposit: 0,
      return_account: <<0xE0, 0::224>>,
      anchor: {"", <<0::256>>},
      expires_after: expires_after,
      proposed_in: 0,
      committee_votes: %{},
      drep_votes: %{},
      spo_votes: %{}
    }
  end

  defp parse_proposals_roots(map) do
    %{
      protocol_parameters: parse_gov_id(map["protocol_parameters"]),
      hard_fork: parse_gov_id(map["hard_fork"]),
      constitutional_committee: parse_gov_id(map["constitutional_committee"]),
      constitution: parse_gov_id(map["constitution"])
    }
  end

  defp parse_gov_id(nil), do: nil

  defp parse_gov_id(%{"transaction_id" => hex, "proposal_index" => idx}) do
    {Base.decode16!(hex, case: :mixed), idx}
  end
end
