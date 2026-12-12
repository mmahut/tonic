defmodule Network.Topology do
  def load_file(path) when is_binary(path) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- decode_json(raw) do
      parse(decoded)
    end
  end

  def parse(map) when is_map(map) do
    peers =
      extract_local_roots(map) ++
        extract_public_roots(map) ++
        extract_bootstrap_peers(map) ++
        extract_producers(map) ++
        extract_simple_peers(map)

    validated =
      peers
      |> Enum.uniq_by(fn p -> {p.host, p.port} end)
      |> Enum.reduce_while({:ok, []}, fn peer, {:ok, acc} ->
        case validate_peer(peer) do
          :ok -> {:cont, {:ok, [peer | acc]}}
          {:error, _} = err -> {:halt, err}
        end
      end)

    case validated do
      {:ok, []} -> {:error, :no_peers_configured}
      {:ok, list} -> {:ok, Enum.reverse(list)}
      {:error, _} = err -> err
    end
  end

  def parse(_), do: {:error, :invalid_topology}

  defp extract_local_roots(%{"localRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} = root when is_list(aps) ->
        trusted = Map.get(root, "trustable", false) == true
        Enum.map(aps, &access_point_to_peer(&1, :local_root, trusted))

      _ ->
        []
    end)
  end

  defp extract_local_roots(_), do: []

  defp extract_public_roots(%{"publicRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} when is_list(aps) ->
        Enum.map(aps, &access_point_to_peer(&1, :public_root, false))

      _ ->
        []
    end)
  end

  defp extract_public_roots(_), do: []

  defp extract_bootstrap_peers(%{"bootstrapPeers" => peers}) when is_list(peers) do
    Enum.map(peers, &access_point_to_peer(&1, :bootstrap, false))
  end

  defp extract_bootstrap_peers(_), do: []

  defp extract_producers(%{"Producers" => producers}) when is_list(producers) do
    Enum.map(producers, fn p ->
      %{host: Map.get(p, "addr"), port: Map.get(p, "port"), source: :producer, trusted: false}
    end)
  end

  defp extract_producers(_), do: []

  defp extract_simple_peers(%{"peers" => peers}) when is_list(peers) do
    Enum.map(peers, fn p ->
      %{
        host: Map.get(p, "host") || Map.get(p, "address"),
        port: Map.get(p, "port"),
        source: :static,
        trusted: Map.get(p, "trusted", false) == true
      }
    end)
  end

  defp extract_simple_peers(_), do: []

  defp access_point_to_peer(ap, source, trusted) when is_map(ap) do
    %{host: Map.get(ap, "address"), port: Map.get(ap, "port"), source: source, trusted: trusted}
  end

  defp access_point_to_peer(_, source, trusted) do
    %{host: nil, port: nil, source: source, trusted: trusted}
  end

  defp validate_peer(%{host: host, port: port})
       when is_binary(host) and byte_size(host) > 0 and is_integer(port) and port >= 1 and
              port <= 65_535 do
    :ok
  end

  defp validate_peer(peer), do: {:error, {:invalid_peer_entry, peer}}

  defp decode_json(raw) do
    {:ok, JSON.decode!(raw)}
  rescue
    e -> {:error, {:invalid_json, Exception.message(e)}}
  end
end
