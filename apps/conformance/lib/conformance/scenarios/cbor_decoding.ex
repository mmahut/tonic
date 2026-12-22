defmodule Conformance.Scenarios.CborDecoding do
  alias Conformance.Sources

  def scenario_id, do: "cbor-decoding"

  def report_filename, do: "cbor-decoding.json"

  def run(opts \\ []) do
    run_era("conway", Codec, Conformance.protocol_version(), opts)
  end

  def run_dijkstra(opts \\ []) do
    run_era("dijkstra", Codec.Dijkstra, "12.0", opts)
  end

  defp run_era(era, codec_mod, default_pv, opts) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    dataset_root = Sources.repo_path(sources, "cardano-cbor-dataset")
    dataset_commit = Sources.repo_commit(sources, "cardano-cbor-dataset")
    impl_commit = Keyword.get_lazy(opts, :implementation_commit, &Sources.implementation_commit/0)
    protocol_version = Keyword.get(opts, :protocol_version, default_pv)
    era_dir = Path.join([dataset_root, "dataset", era])

    samples = list_samples(era_dir)

    results =
      samples
      |> Task.async_stream(
        fn rel_path -> {rel_path, evaluate_sample(era_dir, rel_path, codec_mod)} end,
        max_concurrency: System.schedulers_online(),
        ordered: false,
        timeout: 30_000
      )
      |> Map.new(fn {:ok, pair} -> pair end)

    %{
      "version" => "2",
      "generated_at" => System.system_time(:millisecond),
      "protocol_version" => protocol_version,
      "dataset_commit" => dataset_commit,
      "implementation_commit" => impl_commit,
      "results" => results
    }
  end

  def expected_samples(sources) do
    dataset_root = Sources.repo_path(sources, "cardano-cbor-dataset")
    conway_dir = Path.join([dataset_root, "dataset", "conway"])
    list_samples(conway_dir)
  end

  def score(report, opts \\ []) when is_map(report) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    expected = expected_samples(sources)
    results = Map.get(report, "results", %{})

    passed =
      Enum.count(expected, fn sample ->
        Map.get(results, sample) == true
      end)

    expected_set = MapSet.new(expected)
    reported_set = MapSet.new(Map.keys(results))

    %{
      passed: passed,
      total: length(expected),
      reported: map_size(results),
      complete: length(expected) > 0 and MapSet.equal?(expected_set, reported_set)
    }
  end

  defp evaluate_sample(era_dir, rel_path, codec_mod) do
    [rule, category | _] = String.split(rel_path, "/")
    input_path = Path.join(era_dir, rel_path)

    case File.read(input_path) do
      {:ok, input_bytes} ->
        if valid_category?(category) do
          expected_path = String.replace_suffix(input_path, ".input.cbor", ".expected.cbor")
          evaluate_valid(codec_mod, rule, input_bytes, expected_path)
        else
          evaluate_invalid(rule, input_bytes, &codec_mod.decode/2)
        end

      {:error, reason} ->
        "decode: failed to read input (#{inspect(reason)})"
    end
  end

  defp evaluate_valid(codec_mod, rule, input_bytes, expected_path) do
    case codec_mod.decode(rule, input_bytes) do
      {:ok, value} ->
        reencoded = codec_mod.encode(rule, value)
        compare_reencoded(codec_mod, rule, reencoded, input_bytes, expected_path)

      {:error, reason} ->
        "decode: #{inspect(reason)}"
    end
  rescue
    e -> "decode: exception #{Exception.message(e)}"
  end

  defp compare_reencoded(codec_mod, rule, reencoded, input_bytes, expected_path) do
    expected_bytes =
      case File.read(expected_path) do
        {:ok, bytes} -> bytes
        {:error, :enoent} -> input_bytes
        {:error, reason} -> raise "missing expected file (#{inspect(reason)})"
      end

    if codec_mod.byte_exact?(rule) do
      if reencoded == expected_bytes do
        true
      else
        "encode: byte-exact mismatch (got #{byte_size(reencoded)}B, expected #{byte_size(expected_bytes)}B)"
      end
    else
      with {:ok, norm_got} <- Cbor.normalize(reencoded),
           {:ok, norm_exp} <- Cbor.normalize(expected_bytes) do
        if norm_got == norm_exp do
          true
        else
          "encode: normalized mismatch (got #{byte_size(norm_got)}B, expected #{byte_size(norm_exp)}B)"
        end
      else
        {:error, reason} -> "encode: normalization failed (#{inspect(reason)})"
      end
    end
  rescue
    e -> "encode: exception #{Exception.message(e)}"
  end

  def evaluate_invalid(rule, input_bytes, decoder \\ &Codec.decode/2) do
    case decoder.(rule, input_bytes) do
      {:error, _reason} -> true
      {:ok, _value} -> "decode: succeeded when expected to fail"
    end
  rescue
    e -> "decode: exception #{Exception.message(e)}"
  end

  defp valid_category?(cat), do: cat in ["valid", "manual-valid"]

  defp list_samples(conway_dir) do
    if File.dir?(conway_dir) do
      conway_dir
      |> collect_cbor_files("")
      |> Enum.sort()
    else
      []
    end
  end

  defp collect_cbor_files(base_dir, rel_prefix) do
    dir = if rel_prefix == "", do: base_dir, else: Path.join(base_dir, rel_prefix)

    case File.ls(dir) do
      {:ok, entries} ->
        Enum.flat_map(entries, fn entry ->
          rel = if rel_prefix == "", do: entry, else: rel_prefix <> "/" <> entry
          full = Path.join(base_dir, rel)

          cond do
            File.dir?(full) -> collect_cbor_files(base_dir, rel)
            String.ends_with?(entry, ".input.cbor") -> [rel]
            true -> []
          end
        end)

      {:error, _} ->
        []
    end
  end
end
