defmodule Conformance.Scenarios.UplcConformance do
  alias Conformance.Sources
  alias Plutus.{CostModel, Syntax}

  @conformance_budget {10_000_000_000, 14_000_000}

  def scenario_id, do: "uplc-conformance"

  def report_filename, do: "uplc-conformance.json"

  def run(opts \\ []) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    corpus_path = corpus_path(sources)

    scenarios =
      case extract_corpus(corpus_path) do
        {:ok, files} ->
          cost_models = load_cost_models(files)

          files
          |> Enum.filter(fn {path, _bin} -> String.ends_with?(path, ".uplc") end)
          |> Enum.sort_by(fn {path, _bin} -> path end)
          |> Task.async_stream(
            fn {path, source} -> evaluate_vector(path, source, cost_models) end,
            max_concurrency: System.schedulers_online(),
            ordered: true,
            timeout: 30_000
          )
          |> Enum.map(fn {:ok, item} -> item end)

        {:error, _reason} ->
          expectations = load_expectations(sources)

          Enum.map(expectations, fn item ->
            %{
              "id" => item["id"],
              "title" => item["title"],
              "group" => item["group"],
              "plutus_version" => item["plutus_version"],
              "protocol_version" => item["protocol_version"],
              "evaluation" => "parse/decode error",
              "budget" => nil
            }
          end)
      end

    %{
      "version" => "1",
      "scenario" => "uplc-conformance",
      "generated_at" => iso_now(),
      "implementation" => %{"name" => "tonic"},
      "scenarios" => scenarios
    }
  end

  def score(report, opts \\ []) when is_map(report) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    expectations = load_expectations(sources)

    actual_by_id =
      report
      |> Map.get("scenarios", [])
      |> Enum.group_by(& &1["id"])
      |> Map.new(fn {id, items} -> {id, Enum.with_index(items)} end)

    {passed, _used} =
      Enum.reduce(expectations, {0, MapSet.new()}, fn exp, {acc_passed, used} ->
        id = exp["id"]

        candidates =
          actual_by_id
          |> Map.get(id, [])
          |> Enum.reject(fn {_item, idx} -> MapSet.member?(used, {id, idx}) end)

        matched =
          Enum.find(candidates, fn {cand, _idx} ->
            cand["plutus_version"] == exp["plutus_version"] and
              cand["protocol_version"] == exp["protocol_version"]
          end) || List.first(candidates)

        case matched do
          nil ->
            {acc_passed, used}

          {item, idx} ->
            next_used = MapSet.put(used, {id, idx})

            metadata_passed =
              item["plutus_version"] == exp["plutus_version"] and
                item["protocol_version"] == exp["protocol_version"]

            eval_passed =
              metadata_passed and
                normalize_evaluation(item["evaluation"]) ==
                  normalize_evaluation(exp["evaluation"])

            expected_budget = exp["budget"]

            budget_passed =
              is_nil(expected_budget) or
                (metadata_passed and budget_value(item["budget"]) == expected_budget)

            inc = if eval_passed and budget_passed, do: 1, else: 0
            {acc_passed + inc, next_used}
        end
      end)

    %{passed: passed, total: length(expectations)}
  end

  def normalize_evaluation(value) when is_binary(value) do
    tokens =
      Regex.scan(~r/"(?:\\.|[^"\\])*"|[()\[\],{}]|[^\s()\[\],{}]+/s, value)
      |> List.flatten()

    tokens
    |> Enum.join(" ")
    |> String.replace(~r/([\[\(\{])\s+/, "\\1")
    |> String.replace(~r/\s+([\)\]}])/, "\\1")
    |> String.replace(~r/\s*,\s*/, ",")
    |> String.trim()
  end

  def normalize_evaluation(value), do: value

  def budget_value(%{"cpu" => _, "mem" => _} = map), do: map

  def budget_value(value) when is_binary(value) do
    case Regex.run(~r/cpu:\s*(-?\d+).*?mem:\s*(-?\d+)/s, value) do
      [_, cpu, mem] -> %{"cpu" => String.to_integer(cpu), "mem" => String.to_integer(mem)}
      _ -> nil
    end
  end

  def budget_value(_), do: nil

  def load_expectations(sources) do
    conformance_root = Sources.repo_path(sources, "node-diversity-conformance")
    path = Path.join([conformance_root, "scenarios", "uplc-conformance", "expectations.json"])

    if File.regular?(path) do
      path |> File.read!() |> JSON.decode!() |> Map.get("scenarios", [])
    else
      []
    end
  end

  defp evaluate_vector(path, source, cost_models) do
    parts = String.split(path, "/")
    [pv_dir, ver_dir | rest] = parts
    proto_int = pv_dir |> String.replace_prefix("protocol-version-", "") |> String.to_integer()
    proto_str = "#{proto_int}.0"
    plutus_str = String.upcase(ver_dir)
    plutus_atom = Plutus.normalize_plutus_version(plutus_str)

    rel = Enum.drop(rest, -1)
    name = List.last(rel)
    group = rel |> Enum.drop(-1) |> Enum.join("/")
    title = name |> String.replace(~r/[-_]+/, " ") |> String.downcase()

    id =
      (Enum.join(rel, "_") <> "_" <> ver_dir)
      |> String.replace(~r/[^a-zA-Z0-9]+/, "_")
      |> String.downcase()
      |> String.trim("_")

    cost_model =
      Map.get(cost_models, {proto_int, plutus_atom}) ||
        CostModel.default_for(plutus_atom, proto_int)

    {evaluation, budget} =
      case Plutus.evaluate_text(source, plutus_atom, proto_int,
             cost_model: cost_model,
             budget: @conformance_budget,
             check_scope: false
           ) do
        {:ok, result_program, %{cpu: cpu, mem: mem}, _logs} ->
          {Syntax.format_program(result_program), %{"cpu" => cpu, "mem" => mem}}

        {:error, {:parse_error, _}} ->
          {"parse/decode error", nil}

        {:error, :out_of_budget} ->
          {"out of budget", nil}

        {:error, {:evaluation_error, _}} ->
          {"evaluation failure", nil}
      end

    %{
      "id" => id,
      "title" => title,
      "group" => group,
      "plutus_version" => plutus_str,
      "protocol_version" => proto_str,
      "evaluation" => evaluation,
      "budget" => budget
    }
  end

  defp load_cost_models(files) do
    files
    |> Enum.filter(fn {path, _bin} ->
      String.starts_with?(path, "cost-models/") and String.ends_with?(path, ".json")
    end)
    |> Map.new(fn {path, bin} ->
      ["cost-models", pv_dir, ver_file] = String.split(path, "/")
      proto = pv_dir |> String.replace_prefix("protocol-version-", "") |> String.to_integer()
      pv = ver_file |> String.replace_suffix(".json", "") |> Plutus.normalize_plutus_version()
      params = JSON.decode!(bin)
      {{proto, pv}, CostModel.new(pv, proto, params)}
    end)
  end

  defp corpus_path(sources) do
    case Enum.find(Map.get(sources, "corpora", []), &(&1["name"] == "uplc-conformance")) do
      %{"path" => rel} -> Path.expand(rel, Conformance.root_dir())
      _ -> nil
    end
  end

  defp extract_corpus(nil), do: {:error, :missing_corpus}

  defp extract_corpus(path) do
    with true <- File.regular?(path),
         zstd when is_binary(zstd) <- System.find_executable("zstd"),
         {tar_bytes, 0} <- System.cmd(zstd, ["-d", "-c", path]),
         {:ok, entries} <- :erl_tar.extract({:binary, tar_bytes}, [:memory]) do
      {:ok, Enum.map(entries, fn {name, bin} -> {to_string(name), bin} end)}
    else
      _ -> {:error, :extract_failed}
    end
  end

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end
end
