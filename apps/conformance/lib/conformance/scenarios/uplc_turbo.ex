defmodule Conformance.Scenarios.UplcTurbo do
  alias Conformance.Sources
  alias Plutus.{Cek, CostModel, Flat}

  @deviation_limit 1.0
  @cpu_tolerance_us 200
  @memory_tolerance_bytes 320 * 1024
  @default_iterations 50
  @default_keep 30

  def scenario_id, do: "uplc-turbo"

  def report_filename, do: "uplc-turbo.json"

  def run(opts \\ []) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    iterations = Keyword.get(opts, :iterations, @default_iterations)
    keep = Keyword.get(opts, :keep, min(@default_keep, iterations))

    default_conc = min(4, System.schedulers_online())
    max_concurrency = Keyword.get(opts, :max_concurrency, default_conc)
    corpus_path = corpus_path(sources)

    benchmarks =
      case extract_corpus(corpus_path) do
        {:ok, files} ->
          files
          |> Enum.filter(fn {path, _bin} -> String.ends_with?(path, ".flat") end)
          |> Enum.sort_by(fn {path, _bin} -> Path.basename(path) end)
          |> Task.async_stream(
            fn {path, bin} -> run_benchmark(path, bin, iterations, keep) end,
            max_concurrency: max_concurrency,
            ordered: true,
            timeout: 120_000
          )
          |> Enum.map(fn {:ok, item} -> item end)

        {:error, _reason} ->
          []
      end

    %{
      "version" => "1",
      "scenario" => "uplc-turbo",
      "generated_at" => iso_now(),
      "implementation" => %{
        "name" => "tonic",
        "language" => "Elixir"
      },
      "machine" => machine_info(),
      "benchmarks" => benchmarks
    }
  end

  def score(report, opts \\ []) when is_map(report) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    expected_ids = load_benchmark_ids(sources)
    oracle_budgets = load_oracle_budgets(sources)
    expected_set = MapSet.new(expected_ids)

    items_by_bench =
      report
      |> Map.get("benchmarks", [])
      |> Enum.filter(fn item -> is_map(item) and MapSet.member?(expected_set, item["bench"]) end)
      |> Map.new(fn item -> {item["bench"], item} end)

    passed =
      Enum.count(expected_ids, fn bench ->
        case Map.get(items_by_bench, bench) do
          nil -> false
          item -> benchmark_passes?(item, Map.get(oracle_budgets, bench))
        end
      end)

    %{passed: passed, total: length(expected_ids), reported: map_size(items_by_bench)}
  end

  def budget_parity(report, opts \\ []) when is_map(report) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    expected_ids = load_benchmark_ids(sources)
    oracle_budgets = load_oracle_budgets(sources)
    expected_set = MapSet.new(expected_ids)

    items_by_bench =
      report
      |> Map.get("benchmarks", [])
      |> Enum.filter(fn item -> is_map(item) and MapSet.member?(expected_set, item["bench"]) end)
      |> Map.new(fn item -> {item["bench"], item} end)

    matched =
      Enum.count(expected_ids, fn bench ->
        case {Map.get(items_by_bench, bench), Map.get(oracle_budgets, bench)} do
          {item, %{cpu: cpu, mem: mem}}
          when is_map(item) and is_integer(cpu) and is_integer(mem) ->
            item["budget_cpu"] == cpu and item["budget_mem"] == mem

          _ ->
            false
        end
      end)

    %{matched: matched, total: length(expected_ids)}
  end

  def reference_score(sources) do
    case load_oracle_report(sources) do
      {:ok, oracle_report} -> score(oracle_report, sources: sources)
      :error -> %{passed: 0, total: 0, reported: 0}
    end
  end

  def load_benchmark_ids(sources) do
    conformance_root = Sources.repo_path(sources, "node-diversity-conformance")
    path = Path.join([conformance_root, "scenarios", "uplc-turbo", "schema.json"])

    if File.regular?(path) do
      schema = path |> File.read!() |> JSON.decode!()
      get_in(schema, ["$defs", "benchmark", "properties", "bench", "enum"]) || []
    else
      []
    end
  end

  def load_oracle_budgets(sources) do
    case load_oracle_report(sources) do
      {:ok, %{"benchmarks" => benchmarks}} ->
        Map.new(benchmarks, fn item ->
          {item["bench"], %{cpu: item["budget_cpu"], mem: item["budget_mem"]}}
        end)

      _ ->
        %{}
    end
  end

  defp load_oracle_report(sources) do
    conformance_root = Sources.repo_path(sources, "node-diversity-conformance")

    path =
      Path.join([conformance_root, "scenarios", "uplc-turbo", "preview", "cardano-node.json.zst"])

    with true <- File.regular?(path),
         zstd when is_binary(zstd) <- System.find_executable("zstd"),
         {json_str, 0} <- System.cmd(zstd, ["-d", "-c", path], stderr_to_stdout: true),
         {:ok, decoded} when is_map(decoded) <- JSON.decode(json_str) do
      {:ok, decoded}
    else
      _ -> :error
    end
  end

  defp run_benchmark(path, bin, iterations, keep) do
    bench = Path.basename(path)
    epoch = path |> Path.dirname() |> Path.basename() |> String.to_integer()
    proto_int = epoch_to_protocol_version(epoch)
    proto_str = "#{proto_int}.0"
    {plutus_atom, plutus_str} = parse_plutus_version(bench)
    costs = CostModel.default_for(plutus_atom, proto_int)
    budget = CostModel.default_budget(proto_int)

    case Flat.decode_turbo(bin, plutus_version: plutus_atom, protocol_version: proto_int) do
      {:ok, {:program, _version, term}} ->
        {budget_cpu, budget_mem, cpu_us, mem_bytes} =
          measure_eval(term, costs, budget, iterations, keep)

        %{
          "bench" => bench,
          "plutus_version" => plutus_str,
          "protocol_version" => proto_str,
          "budget_cpu" => budget_cpu,
          "budget_mem" => budget_mem,
          "cpu_us" => cpu_us,
          "mem_bytes" => mem_bytes
        }

      {:error, _reason} ->
        %{
          "bench" => bench,
          "plutus_version" => plutus_str,
          "protocol_version" => proto_str,
          "budget_cpu" => nil,
          "budget_mem" => nil,
          "cpu_us" => 0.0,
          "mem_bytes" => nil
        }
    end
  end

  defp measure_eval(term, costs, budget, iterations, keep) do
    word_size = :erlang.system_info(:wordsize)

    samples =
      for _ <- 1..iterations do
        :erlang.garbage_collect()
        {:total_heap_size, heap_before} = :erlang.process_info(self(), :total_heap_size)
        {:binary, bins_before} = :erlang.process_info(self(), :binary)
        bin_bytes_before = sum_refc_bins(bins_before)
        t0 = :erlang.monotonic_time(:nanosecond)
        res = Cek.evaluate_value(term, costs, budget)
        t1 = :erlang.monotonic_time(:nanosecond)
        {:total_heap_size, heap_after} = :erlang.process_info(self(), :total_heap_size)
        {:binary, bins_after} = :erlang.process_info(self(), :binary)
        bin_bytes_after = sum_refc_bins(bins_after)

        heap_delta = max(0, heap_after - heap_before) * word_size
        bin_delta = max(0, bin_bytes_after - bin_bytes_before)
        {t1 - t0, heap_delta + bin_delta, res}
      end

    {_, _, first_res} = hd(samples)

    {budget_cpu, budget_mem} =
      case first_res do
        {:ok, _val, %{cpu: cpu, mem: mem}, _logs} -> {cpu, mem}
        _ -> {nil, nil}
      end

    best_cpu_ns =
      samples
      |> Enum.map(&elem(&1, 0))
      |> Enum.sort()
      |> Enum.take(keep)

    best_mem =
      samples
      |> Enum.map(&elem(&1, 1))
      |> Enum.sort()
      |> Enum.take(keep)

    mean_cpu_us = Float.round(Enum.sum(best_cpu_ns) / length(best_cpu_ns) / 1000.0, 2)
    mean_mem_bytes = round(Enum.sum(best_mem) / length(best_mem))

    {budget_cpu, budget_mem, mean_cpu_us, mean_mem_bytes}
  end

  defp sum_refc_bins(bins) do
    Enum.reduce(bins, 0, fn {_id, size, _refs}, acc -> acc + size end)
  end

  defp epoch_to_protocol_version(epoch) when epoch >= 644, do: 11
  defp epoch_to_protocol_version(epoch) when epoch >= 537, do: 10
  defp epoch_to_protocol_version(epoch) when epoch >= 507, do: 9
  defp epoch_to_protocol_version(_epoch), do: 8

  defp parse_plutus_version(bench) do
    cond do
      String.ends_with?(bench, "-v1.flat") -> {:v1, "V1"}
      String.ends_with?(bench, "-v2.flat") -> {:v2, "V2"}
      String.ends_with?(bench, "-v3.flat") -> {:v3, "V3"}
    end
  end

  defp corpus_path(sources) do
    case Enum.find(Map.get(sources, "corpora", []), &(&1["name"] == "uplc-turbo")) do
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

  defp benchmark_passes?(item, oracle) do
    cpu_check = cpu_dimension_pass(item, oracle)
    mem_check = mem_dimension_pass(item, oracle)
    checks = Enum.reject([cpu_check, mem_check], &is_nil/1)
    checks != [] and Enum.all?(checks)
  end

  defp cpu_dimension_pass(item, oracle) do
    budget_cpu = item["budget_cpu"]
    cpu_us = item["cpu_us"]

    cond do
      is_map(oracle) and is_number(oracle.cpu) and budget_cpu != oracle.cpu ->
        false

      is_number(cpu_us) and is_number(budget_cpu) and budget_cpu > 0 ->
        cpu_budget = budget_cpu / 1_000_000

        abs(cpu_us - cpu_budget) <= @cpu_tolerance_us or
          (cpu_us - cpu_budget) / cpu_budget <= @deviation_limit

      true ->
        nil
    end
  end

  defp mem_dimension_pass(item, oracle) do
    budget_mem = item["budget_mem"]
    mem_bytes = item["mem_bytes"]

    cond do
      is_map(oracle) and is_number(oracle.mem) and budget_mem != oracle.mem ->
        false

      is_number(mem_bytes) and is_number(budget_mem) and budget_mem > 0 ->
        abs(mem_bytes - budget_mem) <= @memory_tolerance_bytes or
          (mem_bytes - budget_mem) / budget_mem <= @deviation_limit

      true ->
        nil
    end
  end

  defp machine_info do
    {os_family, os_name} = :os.type()

    %{
      "os" => Atom.to_string(os_name || os_family),
      "os_version" => os_version(),
      "architecture" => system_architecture(),
      "cpu" => cpu_model(),
      "logical_cores" => System.schedulers_online(),
      "memory_bytes" => total_memory_bytes()
    }
  end

  defp os_version do
    case :os.version() do
      {major, minor, patch} -> "#{major}.#{minor}.#{patch}"
      other -> to_string(other)
    end
  end

  defp system_architecture do
    :erlang.system_info(:system_architecture)
    |> to_string()
    |> String.split("-")
    |> List.first()
  end

  defp cpu_model do
    case File.read("/proc/cpuinfo") do
      {:ok, content} ->
        content
        |> String.split("\n")
        |> Enum.find_value(fn line ->
          case String.split(line, ":", parts: 2) do
            [key, value] ->
              if String.trim(key) in ["model name", "Model", "Hardware"] do
                String.trim(value)
              end

            _ ->
              nil
          end
        end)

      _ ->
        nil
    end
  end

  defp total_memory_bytes do
    case File.read("/proc/meminfo") do
      {:ok, content} ->
        content
        |> String.split("\n")
        |> Enum.find_value(fn line ->
          case Regex.run(~r/^MemTotal:\s+(\d+)\s+kB/, line) do
            [_, kb] -> String.to_integer(kb) * 1024
            _ -> nil
          end
        end)

      _ ->
        nil
    end
  end

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end
end
