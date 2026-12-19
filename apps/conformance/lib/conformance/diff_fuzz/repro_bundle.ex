defmodule Conformance.DiffFuzz.ReproBundle do
  @spec dump!(keyword() | map()) :: String.t()
  def dump!(opts) do
    opts_map = Map.new(opts)
    base_dir = Map.get(opts_map, :base_dir) || Path.expand("tmp/bounty-repros")
    suite = sanitize(to_string(Map.get(opts_map, :suite, "diff_fuzz")), 32)
    case_name = sanitize(to_string(Map.get(opts_map, :case_name, "divergence")), 64)
    ts = format_timestamp(DateTime.utc_now())

    bundle_dir = unique_bundle_dir(base_dir, "#{ts}-#{suite}-#{case_name}")
    File.mkdir_p!(bundle_dir)

    cnode_res = Map.get(opts_map, :cnode_result, %{}) |> to_json_safe()
    tonic_res = Map.get(opts_map, :tonic_result, %{}) |> to_json_safe()

    File.write!(Path.join(bundle_dir, "cnode_result.json"), JSON.encode!(cnode_res))
    File.write!(Path.join(bundle_dir, "tonic_result.json"), JSON.encode!(tonic_res))

    if cmd = Map.get(opts_map, :repro_command) do
      File.write!(Path.join(bundle_dir, "repro_command.txt"), to_string(cmd) <> "\n")
    end

    if input_cbor = Map.get(opts_map, :input_cbor) do
      if is_binary(input_cbor) do
        File.write!(Path.join(bundle_dir, "input.cbor"), input_cbor)
      end
    end

    case Map.get(opts_map, :sequence) do
      items when is_list(items) and items != [] ->
        seq_dir = Path.join(bundle_dir, "sequence")
        File.mkdir_p!(seq_dir)

        items
        |> Enum.with_index()
        |> Enum.each(fn
          {{name, bin}, idx} when is_binary(bin) ->
            prefix = String.pad_leading(Integer.to_string(idx), 3, "0")
            safe = sanitize(to_string(name), 48)
            File.write!(Path.join(seq_dir, "#{prefix}_#{safe}.cbor"), bin)

          {bin, idx} when is_binary(bin) ->
            prefix = String.pad_leading(Integer.to_string(idx), 3, "0")
            File.write!(Path.join(seq_dir, "#{prefix}.cbor"), bin)

          _ ->
            :ok
        end)

      _ ->
        :ok
    end

    case Map.get(opts_map, :genesis_dir) do
      gdir when is_binary(gdir) ->
        if File.dir?(gdir) do
          dst_genesis = Path.join(bundle_dir, "genesis")
          File.mkdir_p!(dst_genesis)

          gdir
          |> File.ls!()
          |> Enum.filter(&String.ends_with?(&1, ".json"))
          |> Enum.each(fn fname ->
            src = Path.join(gdir, fname)

            if File.regular?(src) do
              File.cp!(src, Path.join(dst_genesis, fname))
            end
          end)
        end

      _ ->
        :ok
    end

    bundle_dir
  end

  defp unique_bundle_dir(base_dir, stem) do
    candidate = Path.join(base_dir, stem)

    if File.exists?(candidate) do
      Path.join(base_dir, "#{stem}-#{System.unique_integer([:positive])}")
    else
      candidate
    end
  end

  defp format_timestamp(%DateTime{} = dt) do
    dt = DateTime.truncate(dt, :second)

    [
      pad4(dt.year),
      pad2(dt.month),
      pad2(dt.day),
      "_",
      pad2(dt.hour),
      pad2(dt.minute),
      pad2(dt.second)
    ]
    |> IO.iodata_to_binary()
  end

  defp pad4(n), do: n |> Integer.to_string() |> String.pad_leading(4, "0")
  defp pad2(n), do: n |> Integer.to_string() |> String.pad_leading(2, "0")

  defp sanitize(str, max_len) do
    str
    |> String.replace(~r/[^a-zA-Z0-9_-]+/, "_")
    |> String.trim("_")
    |> case do
      "" -> "unnamed"
      s -> String.slice(s, 0, max_len)
    end
  end

  defp to_json_safe(val) when is_map(val) do
    val
    |> maybe_from_struct()
    |> Enum.map(fn {k, v} -> {to_string(k), to_json_safe(v)} end)
    |> Map.new()
  end

  defp to_json_safe(val) when is_list(val), do: Enum.map(val, &to_json_safe/1)

  defp to_json_safe(val) when is_tuple(val),
    do: val |> Tuple.to_list() |> Enum.map(&to_json_safe/1)

  defp to_json_safe(val) when is_atom(val) and not is_nil(val) and not is_boolean(val),
    do: Atom.to_string(val)

  defp to_json_safe(val) when is_binary(val) do
    if String.valid?(val), do: val, else: Base.encode16(val, case: :lower)
  end

  defp to_json_safe(val), do: val

  defp maybe_from_struct(%{__struct__: _} = s), do: Map.from_struct(s)
  defp maybe_from_struct(m), do: m
end
