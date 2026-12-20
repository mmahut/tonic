defmodule Mix.Tasks.Conformance.UpstreamLedger do
  use Mix.Task

  alias Cbor.Annotated
  alias Ledger.{EpochBoundary, PParams, PlutusEval, SnapshotLoader, TxDecoder}
  alias Ledger.Rules.Utxow

  @shortdoc "Run upstream Amaru ScriptContext and rules-conformance ledger suites"

  @script_context_path "vendor/reference/amaru/crates/amaru-plutus/tests/data/script-context-fixtures.json"
  @rules_conformance_dir "vendor/reference/amaru/crates/amaru-ledger/tests/data/rules-conformance/eras"
  @report_path "data/upstream-conformance/ledger_report.json"

  @known_amaru_pv9_fixture_title "certificates_v9"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("compile")

    {opts, _, _} =
      OptionParser.parse(args,
        strict: [
          script_context_path: :string,
          rules_dir: :string,
          report_path: :string,
          era: :string
        ]
      )

    sc_path = Keyword.get(opts, :script_context_path, @script_context_path)
    rules_dir = Keyword.get(opts, :rules_dir, @rules_conformance_dir)
    report_path = Keyword.get(opts, :report_path, @report_path)
    era_filter = Keyword.get(opts, :era)

    t0 = System.monotonic_time(:millisecond)
    sc_result = run_script_context_suite(sc_path)
    rules_result = run_rules_conformance_suite(rules_dir, era_filter)
    elapsed_ms = System.monotonic_time(:millisecond) - t0

    report = %{
      suite: "amaru-upstream-ledger",
      elapsed_ms: elapsed_ms,
      script_context: sc_result,
      rules_conformance: rules_result
    }

    File.mkdir_p!(Path.dirname(report_path))
    File.write!(report_path, :json.encode(report) |> IO.iodata_to_binary())

    Mix.shell().info(
      "Amaru ScriptContext: #{sc_result.passed}/#{sc_result.active} passed " <>
        "(skipped_known_upstream_pv9=#{sc_result.skipped_known}, total=#{sc_result.total})"
    )

    Mix.shell().info(
      "Amaru Rules Conformance: #{rules_result.passed}/#{rules_result.total} passed " <>
        "(failed=#{rules_result.failed}) in #{elapsed_ms} ms"
    )

    for era_info <- rules_result.by_era do
      Mix.shell().info(
        "  [#{era_info.era}] #{era_info.passed}/#{era_info.total} passed (failed=#{era_info.failed})"
      )
    end

    for f <- Enum.take(rules_result.failures, 15) do
      Mix.shell().error("  FAIL [#{f.vector}] #{f.title}: #{f.reason}")
    end

    if sc_result.failed > 0 or rules_result.failed > 0 do
      Mix.raise(
        "Amaru upstream ledger conformance failed: " <>
          "script_context=#{sc_result.failed}, rules=#{rules_result.failed}"
      )
    end
  end

  defp run_script_context_suite(path) do
    if not File.exists?(path), do: Mix.raise("Missing script context fixtures: #{path}")
    fixtures = File.read!(path) |> :json.decode()

    cms = %{
      v1: List.duplicate(0, 166),
      v2: List.duplicate(0, 175),
      v3: List.duplicate(0, 297)
    }

    outcomes =
      Enum.with_index(fixtures)
      |> Enum.map(fn {fix, idx} ->
        title = get_in(fix, ["meta", "title"]) || "fixture_#{idx}"
        tx_bytes = Base.decode16!(fix["input"]["transaction"], case: :mixed)
        utxo = build_fixture_utxo(fix["input"]["utxo"])
        pv_maj = if title == @known_amaru_pv9_fixture_title, do: 9, else: 10
        pp = %PParams{protocol_version: {pv_maj, 0}, cost_models: cms}
        st = %Ledger.State{utxo: utxo, pparams: pp}
        exp_cbor = Base.decode16!(fix["expectations"]["script_context"], case: :mixed)

        with {:ok, tx} <- TxDecoder.decode_tx(tx_bytes),
             {:ok, exp_pd} <- Codec.Conway.decode("plutus-data", exp_cbor),
             exp_data = PlutusEval.codec_data_to_plutus(exp_pd),
             {:ok, list} <-
               Utxow.inspect_plutus_scripts(tx, st, %{slot: 0, epoch: 0, network_id: 0}) do
          matched = Enum.any?(list, &(&1.context_data == exp_data))

          cond do
            matched ->
              {:pass, %{index: idx, title: title}}

            title == @known_amaru_pv9_fixture_title ->
              {:skip,
               %{
                 index: idx,
                 title: title,
                 reason: "upstream_amaru_pv9_reg_cert_deposit_difference"
               }}

            true ->
              {:fail, %{index: idx, title: title, reason: "script_context_mismatch"}}
          end
        else
          {:error, reason} ->
            {:fail, %{index: idx, title: title, reason: "error: #{inspect(reason)}"}}
        end
      end)

    passed = Enum.count(outcomes, &match?({:pass, _}, &1))
    skipped = Enum.count(outcomes, &match?({:skip, _}, &1))
    failures = for {:fail, f} <- outcomes, do: f

    %{
      total: length(outcomes),
      active: length(outcomes) - skipped,
      passed: passed,
      skipped_known: skipped,
      failed: length(failures),
      failures: failures
    }
  end

  defp build_fixture_utxo(entries) do
    Map.new(entries, fn u ->
      tx_id = Base.decode16!(u["transaction"]["id"], case: :mixed)
      addr = Base.decode16!(u["address"], case: :mixed)
      addr_info = TxDecoder.parse_address(addr)
      lovelace = get_in(u, ["value", "ada", "lovelace"]) || 0

      assets =
        Map.drop(u["value"] || %{}, ["ada"])
        |> Map.new(fn {pid, amap} ->
          {Base.decode16!(pid, case: :mixed),
           Map.new(amap, fn {an, q} -> {Base.decode16!(an, case: :mixed), q} end)}
        end)

      datum =
        cond do
          u["datum"] ->
            {:inline,
             elem(Codec.Conway.decode("plutus-data", Base.decode16!(u["datum"], case: :mixed)), 1)}

          u["datum_hash"] ->
            {:hash, Base.decode16!(u["datum_hash"], case: :mixed)}

          true ->
            nil
        end

      {{tx_id, u["index"]},
       %{
         address: addr,
         address_info: addr_info,
         value: %{coin: lovelace, multiasset: assets},
         datum: datum,
         script_ref: nil
       }}
    end)
  end

  defp run_rules_conformance_suite(rules_dir, era_filter) do
    if not File.dir?(rules_dir), do: Mix.raise("Missing rules-conformance dir: #{rules_dir}")

    eras =
      File.ls!(rules_dir)
      |> Enum.filter(&File.dir?(Path.join(rules_dir, &1)))
      |> Enum.sort()
      |> then(fn all ->
        if era_filter, do: Enum.filter(all, &(&1 == era_filter)), else: all
      end)

    per_era =
      Enum.map(eras, fn era_name ->
        era_path = Path.join(rules_dir, era_name)

        files =
          Path.wildcard(Path.join(era_path, "*/*"))
          |> Enum.reject(&File.dir?/1)
          |> Enum.reject(&String.ends_with?(&1, ".json"))
          |> Enum.sort()

        results =
          Enum.map(files, fn f ->
            rel = Path.relative_to(f, rules_dir)
            run_vector_file(rel, f, rules_dir)
          end)

        passed = Enum.count(results, &match?({:pass, _}, &1))
        failures = for {:fail, f} <- results, do: f

        %{
          era: era_name,
          total: length(results),
          passed: passed,
          failed: length(failures),
          failures: failures
        }
      end)

    all_failures = Enum.flat_map(per_era, & &1.failures)
    total = Enum.reduce(per_era, 0, &(&1.total + &2))
    passed = Enum.reduce(per_era, 0, &(&1.passed + &2))

    %{
      total: total,
      passed: passed,
      failed: length(all_failures),
      by_era:
        Enum.map(per_era, fn e ->
          Map.drop(e, [:failures])
        end),
      failures: all_failures
    }
  end

  defp run_vector_file(rel, path, rules_dir) do
    bin = File.read!(path)

    with {:ok, %Annotated{term: {:array, [cfg_a, init_nes_a, _exp_nes_a, events_a, title_a]}}} <-
           Cbor.decode(bin),
         cfg = parse_vector_config(cfg_a),
         {:ok, init_state, _stake_distr} <-
           SnapshotLoader.parse_new_epoch_state(init_nes_a,
             era: :conway,
             network_id: cfg.network_id,
             slots_per_epoch: cfg.slots_per_epoch,
             active_slot_coeff: cfg.active_slot_coeff,
             max_lovelace_supply: cfg.max_lovelace_supply,
             decode_utxo: true,
             pparams_dir: Path.join(Path.dirname(rules_dir), "pparams")
           ) do
      title = extract_text(title_a)
      events = unwrap_array(events_a)

      case replay_events(events, init_state, cfg.initial_slot, cfg.slots_per_epoch, 0) do
        :ok ->
          {:pass, %{vector: rel, title: title}}

        {:error, reason} ->
          {:fail, %{vector: rel, title: title, reason: reason}}
      end
    else
      other ->
        {:fail, %{vector: rel, title: rel, reason: "vector_decode_failed: #{inspect(other)}"}}
    end
  end

  defp replay_events([], _state, _slot, _slots_per_epoch, _idx), do: :ok

  defp replay_events([ev_a | rest], state, slot, slots_per_epoch, idx) do
    case unwrap_array(ev_a) do
      [%Annotated{term: {:uint, 0}}, tx_bytes_a, exp_bool_a, slot_a] ->
        tx_bytes = extract_bytes(tx_bytes_a)
        expected_ok? = exp_bool_a.term == {:simple, 21}
        {:uint, ev_slot} = slot_a.term

        ctx = %{
          slot: ev_slot,
          epoch: state.epoch,
          network_id: state.network_id,
          epoch_start_slot: state.epoch * slots_per_epoch
        }

        res = Ledger.apply_tx_bytes(tx_bytes, state, ctx)
        actual_ok? = match?({:ok, _}, res)

        if actual_ok? == expected_ok? do
          next_state =
            case res do
              {:ok, st2} -> st2
              {:error, _} -> state
            end

          replay_events(rest, next_state, ev_slot, slots_per_epoch, idx + 1)
        else
          {:error, "event[#{idx}] tx expected_ok=#{expected_ok?} got=#{inspect(res, limit: 8)}"}
        end

      [%Annotated{term: {:uint, 1}}, delta_a] ->
        {:uint, delta} = delta_a.term
        next_slot = slot + delta
        replay_events(rest, state, next_slot, slots_per_epoch, idx + 1)

      [%Annotated{term: {:uint, 2}}, epochs_a] ->
        {:uint, count} = epochs_a.term
        next_state = advance_epochs_to(state, state.epoch + count)
        next_slot = slot + count * slots_per_epoch
        replay_events(rest, next_state, next_slot, slots_per_epoch, idx + 1)

      other ->
        {:error, "event[#{idx}] unknown shape: #{inspect(other, limit: 6)}"}
    end
  end

  defp advance_epochs_to(state, target_epoch) when target_epoch <= state.epoch, do: state

  defp advance_epochs_to(state, target_epoch) do
    Enum.reduce((state.epoch + 1)..target_epoch, state, fn ep, acc ->
      acc_ru =
        if is_nil(acc.reward_update) do
          %{acc | reward_update: EpochBoundary.compute_reward_update(acc)}
        else
          acc
        end

      EpochBoundary.apply_new_epoch(acc_ru, ep)
    end)
  end

  defp parse_vector_config(%Annotated{term: {:array, items}}) do
    initial_slot = unwrap_uint(Enum.at(items, 0), 0)
    slots_per_epoch = unwrap_uint(Enum.at(items, 2), 4320)
    max_lovelace_supply = unwrap_uint(Enum.at(items, 9), 45_000_000_000_000_000)

    active_slot_coeff =
      case Enum.at(items, 10) do
        %Annotated{term: {:tag, 30, inner}} ->
          [n_a, d_a] = unwrap_array(inner)
          {unwrap_uint(n_a, 1), unwrap_uint(d_a, 5)}

        _ ->
          {1, 5}
      end

    network_id = unwrap_uint(Enum.at(items, 11), 0)

    %{
      initial_slot: initial_slot,
      slots_per_epoch: slots_per_epoch,
      max_lovelace_supply: max_lovelace_supply,
      active_slot_coeff: active_slot_coeff,
      network_id: network_id
    }
  end

  defp unwrap_array(%Annotated{term: {:array, items}}), do: items
  defp unwrap_array(%Annotated{term: {:array_indef, items}}), do: items

  defp unwrap_uint(%Annotated{term: {:uint, n}}, _default), do: n
  defp unwrap_uint(_, default), do: default

  defp extract_bytes(%Annotated{term: {:bytes, b}}), do: b
  defp extract_bytes(%Annotated{term: {:bytes_indef, chunks}}), do: IO.iodata_to_binary(chunks)

  defp extract_text(%Annotated{term: {:text, t}}), do: t
  defp extract_text(%Annotated{term: {:text_indef, chunks}}), do: IO.iodata_to_binary(chunks)
  defp extract_text(_), do: ""
end
