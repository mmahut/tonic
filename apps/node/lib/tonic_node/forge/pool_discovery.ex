defmodule TonicNode.Forge.PoolDiscovery do
  alias TonicNode.Forge.{Cip0203, Credentials}

  @required_files ["kes.skey", "vrf.skey", "opcert.cert"]

  @spec discover(String.t()) :: {:ok, [map()]} | {:error, term()}
  def discover(pools_dir) when is_binary(pools_dir) do
    expanded = Path.expand(pools_dir)

    with :ok <- ensure_dir(expanded),
         {:ok, overrides} <- load_overrides(expanded),
         {:ok, entries} <- scan_subdirs(expanded, overrides) do
      if entries == [] do
        {:error, {:no_pools_found, expanded}}
      else
        {:ok, entries}
      end
    end
  end

  def discover(other), do: {:error, {:invalid_pools_dir, other}}

  @spec load_all(String.t(), map(), keyword()) :: {:ok, [map()]} | {:error, term()}
  def load_all(pools_dir, clock, defaults \\ []) when is_binary(pools_dir) and is_list(defaults) do
    default_producer_id = Keyword.get(defaults, :producer_id, Cip0203.tonic_id())
    default_cip0203 = Keyword.get(defaults, :cip0203_payload, false)

    with {:ok, entries} <- discover(pools_dir) do
      load_entries(entries, clock, default_producer_id, default_cip0203)
    end
  end

  defp ensure_dir(dir) do
    if File.dir?(dir), do: :ok, else: {:error, {:invalid_pools_dir, dir}}
  end

  defp load_overrides(pools_dir) do
    path = Path.join(pools_dir, "pools.json")

    case File.read(path) do
      {:ok, raw} ->
        case JSON.decode(raw) do
          {:ok, %{} = map} ->
            validate_overrides_map(map, path)

          {:ok, _other} ->
            {:error, {:invalid_pools_config, path}}

          {:error, reason} ->
            {:error, {:invalid_pools_config_json, path, reason}}
        end

      {:error, :enoent} ->
        {:ok, %{}}

      {:error, reason} ->
        {:error, {:pools_config_read_failed, path, reason}}
    end
  end

  defp validate_overrides_map(map, path) do
    Enum.reduce_while(map, {:ok, %{}}, fn
      {name, %{} = entry}, {:ok, acc} when is_binary(name) ->
        with {:ok, normalized} <- normalize_override(entry, name, path) do
          {:cont, {:ok, Map.put(acc, name, normalized)}}
        else
          err -> {:halt, err}
        end

      {name, _other}, _acc ->
        {:halt, {:error, {:invalid_pool_override, path, name}}}
    end)
  end

  defp normalize_override(entry, name, path) do
    enabled =
      case Map.get(entry, "enabled") do
        nil -> true
        v when is_boolean(v) -> v
        other -> {:error, {:invalid_pool_override_field, path, name, "enabled", other}}
      end

    producer_id =
      case Map.get(entry, "producer_id") do
        nil -> nil
        v when is_integer(v) and v >= 0 and v <= 65_535 -> v
        other -> {:error, {:invalid_pool_override_field, path, name, "producer_id", other}}
      end

    cip0203 =
      case Map.get(entry, "cip0203_payload") do
        nil -> nil
        v when is_boolean(v) -> v
        other -> {:error, {:invalid_pool_override_field, path, name, "cip0203_payload", other}}
      end

    with true <- is_boolean(enabled) || enabled,
         true <- is_nil(producer_id) or is_integer(producer_id) || producer_id,
         true <- is_nil(cip0203) or is_boolean(cip0203) || cip0203 do
      {:ok, %{enabled: enabled, producer_id: producer_id, cip0203_payload: cip0203}}
    end
  end

  defp scan_subdirs(pools_dir, overrides) do
    case File.ls(pools_dir) do
      {:ok, names} ->
        names
        |> Enum.reject(&String.starts_with?(&1, "."))
        |> Enum.sort()
        |> Enum.reduce_while({:ok, []}, fn name, {:ok, acc} ->
          subdir = Path.join(pools_dir, name)

          if File.dir?(subdir) do
            override = Map.get(overrides, name, %{})

            if Map.get(override, :enabled, true) do
              case inspect_pool_dir(name, subdir, override) do
                {:ok, entry} -> {:cont, {:ok, [entry | acc]}}
                {:error, _} = err -> {:halt, err}
              end
            else
              {:cont, {:ok, acc}}
            end
          else
            {:cont, {:ok, acc}}
          end
        end)
        |> case do
          {:ok, rev} -> {:ok, Enum.reverse(rev)}
          {:error, _} = err -> err
        end

      {:error, reason} ->
        {:error, {:pools_dir_list_failed, pools_dir, reason}}
    end
  end

  defp inspect_pool_dir(name, subdir, override) do
    missing =
      Enum.find(@required_files, fn filename ->
        not File.regular?(Path.join(subdir, filename))
      end)

    case missing do
      nil ->
        bls_candidate = Path.join(subdir, "bls.skey")
        bls_path = if File.regular?(bls_candidate), do: bls_candidate, else: nil

        {:ok,
         %{
           pool_name: name,
           dir: subdir,
           kes_path: Path.join(subdir, "kes.skey"),
           vrf_path: Path.join(subdir, "vrf.skey"),
           ocert_path: Path.join(subdir, "opcert.cert"),
           bls_path: bls_path,
           producer_id: Map.get(override, :producer_id),
           cip0203_payload: Map.get(override, :cip0203_payload)
         }}

      filename ->
        {:error, {:missing_pool_file, name, filename, Path.join(subdir, filename)}}
    end
  end

  defp load_entries(entries, clock, default_producer_id, default_cip0203) do
    Enum.reduce_while(entries, {:ok, [], %{}}, fn entry, {:ok, acc, seen_ids} ->
      case Credentials.load(
             kes_path: entry.kes_path,
             vrf_path: entry.vrf_path,
             ocert_path: entry.ocert_path,
             bls_path: entry.bls_path,
             max_kes_evolutions: clock.max_kes_evolutions
           ) do
        {:ok, creds} ->
          case Map.get(seen_ids, creds.pool_id) do
            nil ->
              loaded =
                entry
                |> Map.put(:credentials, creds)
                |> Map.put(:producer_id, entry.producer_id || default_producer_id)
                |> Map.put(
                  :cip0203_payload,
                  if(is_nil(entry.cip0203_payload),
                    do: default_cip0203,
                    else: entry.cip0203_payload
                  )
                )

              {:cont, {:ok, [loaded | acc], Map.put(seen_ids, creds.pool_id, entry.pool_name)}}

            prev_name ->
              {:halt,
               {:error,
                {:duplicate_pool_id, prev_name, entry.pool_name,
                 Base.encode16(creds.pool_id, case: :lower)}}}
          end

        {:error, reason} ->
          {:halt, {:error, {:pool_credential_error, entry.pool_name, reason}}}
      end
    end)
    |> case do
      {:ok, rev, _seen} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end
end
