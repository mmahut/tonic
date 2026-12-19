defmodule Network.Topology do
  def load_file(path) when is_binary(path) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- decode_json(raw) do
      parse(decoded)
    end
  end

  def load_file_detailed(path) when is_binary(path) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- decode_json(raw) do
      parse_detailed(decoded)
    end
  end

  def load_peer_snapshot(path) when is_binary(path) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- decode_json(raw) do
      parse_peer_snapshot(decoded)
    end
  end

  def parse_peer_snapshot(%{"bigLedgerPools" => pools}) when is_list(pools) do
    relays =
      pools
      |> Enum.flat_map(fn
        %{"relays" => list} when is_list(list) ->
          Enum.map(list, &snapshot_relay_to_peer/1)

        _ ->
          []
      end)
      |> Enum.filter(&(validate_peer(&1) == :ok))
      |> Enum.uniq_by(fn p -> {p.host, p.port} end)

    {:ok, relays}
  end

  def parse_peer_snapshot(_), do: {:error, :invalid_peer_snapshot}

  def parse_detailed(map) when is_map(map) do
    with {:ok, peers} <- parse_peers(map) do
      {:ok,
       %{
         peers: peers,
         local_roots: parse_local_root_groups(map),
         public_roots: parse_public_root_groups(map),
         bootstrap_peers: extract_bootstrap_peers(map),
         use_ledger_after_slot: Map.get(map, "useLedgerAfterSlot"),
         peer_snapshot_file: Map.get(map, "peerSnapshotFile")
       }}
    end
  end

  def parse_detailed(_), do: {:error, :invalid_topology}

  def parse(map) when is_map(map) do
    case parse_peers(map) do
      {:ok, []} -> {:error, :no_peers_configured}
      {:ok, list} -> {:ok, list}
      {:error, _} = err -> err
    end
  end

  def parse(_), do: {:error, :invalid_topology}

  defp parse_peers(map) when is_map(map) do
    peers =
      extract_local_roots(map) ++
        extract_public_roots(map) ++
        extract_bootstrap_peers(map) ++
        extract_producers(map) ++
        extract_simple_peers(map)

    peers
    |> Enum.uniq_by(fn p -> {p.host, p.port} end)
    |> Enum.reduce_while({:ok, []}, fn peer, {:ok, acc} ->
      case validate_peer(peer) do
        :ok -> {:cont, {:ok, [peer | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      {:error, _} = err -> err
    end
  end

  defp extract_local_roots(%{"localRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} = root when is_list(aps) ->
        trusted = Map.get(root, "trustable", false) == true
        meta = root_metadata(root)
        Enum.map(aps, &access_point_to_peer(&1, :local_root, trusted, meta))

      _ ->
        []
    end)
  end

  defp extract_local_roots(_), do: []

  defp extract_public_roots(%{"publicRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} = root when is_list(aps) ->
        meta = root_metadata(root)
        Enum.map(aps, &access_point_to_peer(&1, :public_root, false, meta))

      _ ->
        []
    end)
  end

  defp extract_public_roots(_), do: []

  defp parse_local_root_groups(%{"localRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} = root when is_list(aps) ->
        [
          %{
            access_points: Enum.map(aps, &access_point_to_peer(&1, :local_root, false, %{})),
            advertise: Map.get(root, "advertise", false) == true,
            trustable: Map.get(root, "trustable", false) == true,
            valency: Map.get(root, "valency"),
            diffusion_mode: Map.get(root, "diffusionMode")
          }
        ]

      _ ->
        []
    end)
  end

  defp parse_local_root_groups(_), do: []

  defp parse_public_root_groups(%{"publicRoots" => roots}) when is_list(roots) do
    Enum.flat_map(roots, fn
      %{"accessPoints" => aps} = root when is_list(aps) ->
        [
          %{
            access_points: Enum.map(aps, &access_point_to_peer(&1, :public_root, false, %{})),
            advertise: Map.get(root, "advertise", false) == true,
            valency: Map.get(root, "valency")
          }
        ]

      _ ->
        []
    end)
  end

  defp parse_public_root_groups(_), do: []

  defp root_metadata(root) do
    %{
      valency: Map.get(root, "valency"),
      advertise: Map.get(root, "advertise", false) == true,
      diffusion_mode: Map.get(root, "diffusionMode")
    }
  end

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

  defp access_point_to_peer(ap, source, trusted, meta \\ %{})

  defp access_point_to_peer(ap, source, trusted, meta) when is_map(ap) do
    %{host: Map.get(ap, "address"), port: Map.get(ap, "port"), source: source, trusted: trusted}
    |> Map.merge(meta)
  end

  defp access_point_to_peer(_, source, trusted, _meta) do
    %{host: nil, port: nil, source: source, trusted: trusted}
  end

  defp snapshot_relay_to_peer(relay) when is_map(relay) do
    host =
      Map.get(relay, "address") ||
        Map.get(relay, "host") ||
        Map.get(relay, "ipv4") ||
        Map.get(relay, "ipv6")

    %{host: host, port: Map.get(relay, "port"), source: :peer_snapshot, trusted: false}
  end

  defp snapshot_relay_to_peer(_),
    do: %{host: nil, port: nil, source: :peer_snapshot, trusted: false}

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
