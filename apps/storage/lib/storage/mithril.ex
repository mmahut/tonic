defmodule Storage.Mithril do
  alias Storage.Snapshot

  @preprod_aggregator "https://aggregator.release-preprod.api.mithril.network/aggregator"
  @preview_aggregator "https://aggregator.testing-preview.api.mithril.network/aggregator"
  @mainnet_aggregator "https://aggregator.release-mainnet.api.mithril.network/aggregator"

  @preprod_genesis_vkey <<127, 73, 124, 161, 6, 137, 131, 213, 207, 117, 198, 85, 176, 199, 162,
                          241, 68, 123, 119, 145, 13, 232, 243, 49, 229, 2, 249, 205, 205, 39,
                          235, 44>>

  @preprod_ancillary_vkey <<189, 192, 216, 150, 114, 216, 237, 210, 45, 18, 21, 196, 208, 246,
                            146, 2, 252, 243, 251, 197, 28, 157, 204, 145, 30, 14, 228, 168, 129,
                            83, 136, 36>>

  @preview_genesis_vkey <<127, 73, 124, 161, 6, 137, 131, 213, 207, 117, 198, 85, 176, 199, 162,
                          241, 68, 123, 119, 145, 13, 232, 243, 49, 229, 2, 249, 205, 205, 39,
                          235, 44>>

  @preview_ancillary_vkey <<189, 192, 216, 150, 114, 216, 237, 210, 45, 18, 21, 196, 208, 246,
                            146, 2, 252, 243, 251, 197, 28, 157, 204, 145, 30, 14, 228, 168, 129,
                            83, 136, 36>>

  @mainnet_genesis_vkey <<191, 66, 140, 185, 138, 11, 237, 207, 250, 144, 27, 2, 188, 30, 12, 81,
                          155, 204, 10, 179, 75, 23, 138, 196, 217, 5, 14, 20, 57, 79, 39, 176>>

  @mainnet_ancillary_vkey <<23, 71, 96, 133, 47, 253, 226, 136, 235, 57, 164, 106, 186, 2, 21, 29,
                            120, 163, 89, 121, 177, 138, 208, 138, 214, 99, 58, 22, 0, 58, 3, 69>>

  @bls_g2_generator_compressed Base.decode16!(
                                 "93E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8",
                                 case: :upper
                               )

  @protocol_message_key_order [
    "snapshot_digest",
    "cardano_transactions_merkle_root",
    "cardano_blocks_transactions_merkle_root",
    "next_aggregate_verification_key",
    "next_protocol_parameters",
    "current_epoch",
    "latest_block_number",
    "cardano_blocks_transactions_block_number_offset",
    "cardano_stake_distribution_epoch",
    "cardano_stake_distribution_merkle_root",
    "cardano_database_merkle_root",
    "next_aggregate_verification_key_snark"
  ]

  @ev_max Bitwise.bsl(1, 512)
  @default_max_archive_bytes 4 * 1024 * 1024 * 1024
  @hard_max_archive_bytes 16 * 1024 * 1024 * 1024

  @spec network_config(:mainnet | :preview | :preprod) :: {:ok, map()} | {:error, term()}
  def network_config(:mainnet) do
    {:ok,
     %{
       aggregator_url: @mainnet_aggregator,
       genesis_vkey: @mainnet_genesis_vkey,
       ancillary_vkey: @mainnet_ancillary_vkey
     }}
  end

  def network_config(:preview) do
    {:ok,
     %{
       aggregator_url: @preview_aggregator,
       genesis_vkey: @preview_genesis_vkey,
       ancillary_vkey: @preview_ancillary_vkey
     }}
  end

  def network_config(:preprod) do
    {:ok,
     %{
       aggregator_url: @preprod_aggregator,
       genesis_vkey: @preprod_genesis_vkey,
       ancillary_vkey: @preprod_ancillary_vkey
     }}
  end

  def network_config(other), do: {:error, {:unsupported_network, other}}

  @spec preprod_aggregator_url() :: String.t()
  def preprod_aggregator_url, do: @preprod_aggregator

  @spec preprod_genesis_vkey() :: binary()
  def preprod_genesis_vkey, do: @preprod_genesis_vkey

  @spec preprod_ancillary_vkey() :: binary()
  def preprod_ancillary_vkey, do: @preprod_ancillary_vkey

  @spec mainnet_aggregator_url() :: String.t()
  def mainnet_aggregator_url, do: @mainnet_aggregator

  @spec mainnet_genesis_vkey() :: binary()
  def mainnet_genesis_vkey, do: @mainnet_genesis_vkey

  @spec mainnet_ancillary_vkey() :: binary()
  def mainnet_ancillary_vkey, do: @mainnet_ancillary_vkey

  @spec preview_aggregator_url() :: String.t()
  def preview_aggregator_url, do: @preview_aggregator

  @spec preview_genesis_vkey() :: binary()
  def preview_genesis_vkey, do: @preview_genesis_vkey

  @spec preview_ancillary_vkey() :: binary()
  def preview_ancillary_vkey, do: @preview_ancillary_vkey

  @spec parse_hex_vkey(String.t()) :: {:ok, binary()} | {:error, term()}
  def parse_hex_vkey(hex_str) when is_binary(hex_str) do
    with {:ok, raw} <- Base.decode16(String.trim(hex_str), case: :mixed),
         {:ok, list} when is_list(list) <- JSON.decode(raw) do
      bytes = :erlang.list_to_binary(list)

      if byte_size(bytes) == 32 do
        {:ok, bytes}
      else
        {:error, :invalid_vkey_length}
      end
    else
      _ -> {:error, :invalid_vkey_encoding}
    end
  end

  @spec fetch_latest_snapshot(String.t()) :: {:ok, map()} | {:error, term()}
  def fetch_latest_snapshot(aggregator_url \\ @preprod_aggregator) do
    with {:ok, list} when is_list(list) and list != [] <-
           http_get_json("#{aggregator_url}/artifact/cardano-database"),
         hash when is_binary(hash) <- hd(list)["hash"] do
      http_get_json("#{aggregator_url}/artifact/cardano-database/#{hash}")
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :no_snapshots_available}
    end
  end

  @spec fetch_certificate(String.t(), String.t()) :: {:ok, map()} | {:error, term()}
  def fetch_certificate(cert_hash, aggregator_url \\ @preprod_aggregator) do
    http_get_json("#{aggregator_url}/certificate/#{cert_hash}")
  end

  @spec fetch_digests(String.t()) :: {:ok, [map()]} | {:error, term()}
  def fetch_digests(aggregator_url \\ @preprod_aggregator) do
    http_get_json("#{aggregator_url}/artifact/cardano-database/digests")
  end

  @spec download_and_extract_zst(String.t(), String.t(), keyword()) :: :ok | {:error, term()}
  def download_and_extract_zst(url, dest_dir, opts \\ [])
      when is_binary(url) and is_binary(dest_dir) and is_list(opts) do
    requested_max = Keyword.get(opts, :max_bytes, @default_max_archive_bytes)
    max_bytes = min(requested_max, @hard_max_archive_bytes)

    with {:ok, curl} <- require_executable("curl"),
         {:ok, zstd} <- require_executable("zstd"),
         {:ok, tar} <- require_executable("tar"),
         {:ok, staging_root} <- create_private_staging_dir("tonic_mithril_stage") do
      archive_zst = Path.join(staging_root, "archive.tar.zst")
      archive_tar = Path.join(staging_root, "archive.tar")
      stage_out = Path.join(staging_root, "out")
      File.mkdir_p!(stage_out)
      File.chmod!(stage_out, 0o700)

      try do
        with :ok <- download_bounded(curl, url, archive_zst, max_bytes),
             :ok <- decompress_bounded(zstd, archive_zst, archive_tar, max_bytes),
             :ok <- inspect_tar_members(tar, archive_tar),
             :ok <- extract_tar_safe(tar, archive_tar, stage_out),
             :ok <- move_staged_tree(stage_out, dest_dir) do
          :ok
        end
      after
        File.rm_rf(staging_root)
      end
    end
  end

  @spec fetch_and_verify_ancillary(:mainnet | :preview | :preprod, String.t(), keyword()) ::
          {:ok, String.t(), map()} | {:error, term()}
  def fetch_and_verify_ancillary(network, out_root, opts \\ [])
      when network in [:mainnet, :preview, :preprod] and is_binary(out_root) and is_list(opts) do
    with {:ok, net_cfg} <- network_config(network) do
      aggregator = Keyword.get(opts, :aggregator_url, net_cfg.aggregator_url)
      genesis_vkey = Keyword.get(opts, :genesis_vkey, net_cfg.genesis_vkey)
      ancillary_vkey = Keyword.get(opts, :ancillary_vkey, net_cfg.ancillary_vkey)

      max_anc_bytes =
        opts
        |> Keyword.get(:max_ancillary_bytes, @hard_max_archive_bytes)
        |> min(@hard_max_archive_bytes)

      with {:ok, snap} <-
             (case Keyword.get(opts, :snapshot_hash) do
                h when is_binary(h) and h != "" ->
                  http_get_json("#{aggregator}/artifact/cardano-database/#{h}")

                _ ->
                  fetch_latest_snapshot(aggregator)
              end),
           cert_hash when is_binary(cert_hash) <- snap["certificate_hash"],
           {:ok, chain_info} <-
             verify_certificate_chain(cert_hash, &fetch_certificate(&1, aggregator),
               genesis_vkey: genesis_vkey,
               expected_network: network
             ),
           {:ok, imm_num} <-
             verify_snapshot_certificate_binding(snap, chain_info.leaf_cert, network),
           {:ok, digests} <- fetch_digests(aggregator),
           {:ok, mmr_root} <-
             verify_digests_against_certificate(digests, imm_num, chain_info.leaf_cert),
           anc_uri when is_binary(anc_uri) <-
             get_in(snap, ["ancillary", "locations", Access.at(0), "uri"]),
           {:ok, anc_stage} <- create_private_staging_dir("tonic_mithril_anc") do
        try do
          with :ok <- download_and_extract_zst(anc_uri, anc_stage, max_bytes: max_anc_bytes),
               {:ok, manifest_bin} <- File.read(Path.join(anc_stage, "ancillary_manifest.json")),
               {:ok, manifest} <- JSON.decode(manifest_bin),
               :ok <- verify_ancillary_files(anc_stage, manifest, ancillary_vkey),
               {:ok, ledger_dir} <-
                 find_latest_ledger_snapshot_dir(Path.join(anc_stage, "ledger")),
               :ok <- verify_ancillary_ledger_binding(anc_stage, ledger_dir, manifest),
               slot_name = Path.basename(ledger_dir),
               dest_dir = Path.join(out_root, slot_name),
               provenance =
                 build_provenance(
                   network,
                   cert_hash,
                   snap["hash"],
                   mmr_root,
                   chain_info.leaf_cert["epoch"],
                   imm_num,
                   slot_name,
                   manifest_bin
                 ),
               :ok <-
                 install_verified_snapshot(
                   ledger_dir,
                   manifest_bin,
                   dest_dir,
                   ancillary_vkey,
                   provenance
                 ) do
            {:ok, dest_dir,
             %{
               snapshot_hash: snap["hash"],
               certificate_hash: cert_hash,
               chain_depth: chain_info.depth,
               merkle_root: mmr_root,
               epoch: chain_info.leaf_cert["epoch"],
               slot: slot_name
             }}
          end
        after
          File.rm_rf(anc_stage)
        end
      else
        {:error, reason} -> {:error, reason}
        _ -> {:error, :malformed_snapshot_response}
      end
    end
  end

  @spec verify_cached_snapshot(String.t(), binary(), keyword()) :: :ok | {:error, term()}
  def verify_cached_snapshot(snapshot_dir, ancillary_vkey, opts \\ [])
      when is_binary(snapshot_dir) and is_binary(ancillary_vkey) and is_list(opts) do
    manifest_path = Path.join(snapshot_dir, "ancillary_manifest.json")

    with {:ok, manifest_bin} <- File.read(manifest_path),
         {:ok, manifest} <- JSON.decode(manifest_bin),
         :ok <- verify_ancillary_manifest(manifest, ancillary_vkey),
         files when is_map(files) <- manifest["files"] do
      slot_name = Path.basename(snapshot_dir)
      expected_prefix = "ledger/" <> slot_name <> "/"

      required =
        ["meta", "state", "tables"]
        |> Enum.map(fn name ->
          rel = expected_prefix <> name

          case Map.fetch(files, rel) do
            {:ok, hex} -> {:ok, name, hex}
            :error -> {:error, {:missing_manifest_file, rel}}
          end
        end)

      with :ok <-
             Enum.reduce_while(required, :ok, fn
               {:ok, name, expected_hex}, :ok ->
                 case stream_sha256_hex(Path.join(snapshot_dir, name)) do
                   {:ok, actual} ->
                     if actual == expected_hex do
                       {:cont, :ok}
                     else
                       {:halt,
                        {:error, {:cached_snapshot_digest_mismatch, name, expected_hex, actual}}}
                     end

                   {:error, reason} ->
                     {:halt, {:error, {:cached_snapshot_unreadable, name, reason}}}
                 end

               {:error, _} = err, :ok ->
                 {:halt, err}
             end) do
        verify_cached_provenance(snapshot_dir, manifest_bin, slot_name, opts)
      end
    end
  end

  defp verify_cached_provenance(snapshot_dir, manifest_bin, slot_name, opts) do
    prov_path = Path.join(snapshot_dir, "mithril_provenance.json")
    require? = Keyword.get(opts, :require_provenance, false)
    expected_network = Keyword.get(opts, :expected_network)
    expected_manifest_sha = manifest_bin |> Crypto.sha2_256() |> Base.encode16(case: :lower)

    case File.read(prov_path) do
      {:error, :enoent} ->
        if require? do
          {:error, :missing_mithril_provenance}
        else
          :ok
        end

      {:error, reason} ->
        {:error, {:mithril_provenance_unreadable, reason}}

      {:ok, prov_bin} ->
        with {:ok, prov} when is_map(prov) <- JSON.decode(prov_bin) do
          cond do
            prov["ancillary_manifest_sha256"] != expected_manifest_sha ->
              {:error, :provenance_manifest_mismatch}

            prov["slot"] != slot_name ->
              {:error, {:provenance_slot_mismatch, prov["slot"], slot_name}}

            expected_network != nil and prov["network"] != to_string(expected_network) ->
              {:error, {:provenance_network_mismatch, prov["network"], expected_network}}

            not is_binary(prov["certificate_hash"]) or prov["certificate_hash"] == "" ->
              {:error, :invalid_mithril_provenance}

            not is_binary(prov["merkle_root"]) or prov["merkle_root"] == "" ->
              {:error, :invalid_mithril_provenance}

            true ->
              :ok
          end
        else
          _ -> {:error, :invalid_mithril_provenance}
        end
    end
  end

  @spec bootstrap_snapshot(Storage.LedgerStore.t(), String.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def bootstrap_snapshot(ledger_store, target_dir, opts \\ [])
      when is_binary(target_dir) and is_list(opts) do
    aggregator = Keyword.get(opts, :aggregator_url, @preprod_aggregator)
    genesis_vkey = Keyword.get(opts, :genesis_vkey, @preprod_genesis_vkey)
    ancillary_vkey = Keyword.get(opts, :ancillary_vkey, @preprod_ancillary_vkey)

    max_anc_bytes =
      opts
      |> Keyword.get(:max_ancillary_bytes, @default_max_archive_bytes)
      |> min(@hard_max_archive_bytes)

    expected_network = Keyword.get(opts, :network) || network_from_aggregator(aggregator)

    with {:ok, snap} <- fetch_latest_snapshot(aggregator),
         cert_hash when is_binary(cert_hash) <- snap["certificate_hash"],
         {:ok, chain_info} <-
           verify_certificate_chain(cert_hash, &fetch_certificate(&1, aggregator),
             genesis_vkey: genesis_vkey,
             expected_network: expected_network
           ),
         {:ok, imm_num} <-
           verify_snapshot_certificate_binding(snap, chain_info.leaf_cert, expected_network),
         {:ok, digests} <- fetch_digests(aggregator),
         {:ok, mmr_root} <-
           verify_digests_against_certificate(digests, imm_num, chain_info.leaf_cert),
         anc_uri when is_binary(anc_uri) <-
           get_in(snap, ["ancillary", "locations", Access.at(0), "uri"]),
         {:ok, anc_stage} <- create_private_staging_dir("tonic_mithril_anc") do
      try do
        with :ok <- download_and_extract_zst(anc_uri, anc_stage, max_bytes: max_anc_bytes),
             {:ok, manifest_bin} <- File.read(Path.join(anc_stage, "ancillary_manifest.json")),
             {:ok, manifest} <- JSON.decode(manifest_bin),
             :ok <- verify_ancillary_files(anc_stage, manifest, ancillary_vkey),
             {:ok, ledger_dir} <-
               find_latest_ledger_snapshot_dir(Path.join(anc_stage, "ledger")),
             :ok <- verify_ancillary_ledger_binding(anc_stage, ledger_dir, manifest),
             :ok <- verify_immutable_tree_if_present(anc_stage, digests),
             :ok <- move_staged_tree(anc_stage, target_dir),
             {:ok, final_ledger_dir} <-
               find_latest_ledger_snapshot_dir(Path.join(target_dir, "ledger")),
             :ok <-
               verify_immutable_tree_if_present(target_dir, digests),
             provenance =
               build_provenance(
                 expected_network,
                 cert_hash,
                 snap["hash"],
                 mmr_root,
                 chain_info.leaf_cert["epoch"],
                 imm_num,
                 Path.basename(final_ledger_dir),
                 manifest_bin
               ),
             :ok <- write_provenance(final_ledger_dir, provenance),
             {:ok, import_stats} <- Snapshot.import_snapshot(ledger_store, final_ledger_dir, opts) do
          {:ok,
           %{
             snapshot_hash: snap["hash"],
             certificate_hash: cert_hash,
             chain_depth: chain_info.depth,
             merkle_root: mmr_root,
             import_stats: import_stats
           }}
        end
      after
        File.rm_rf(anc_stage)
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :malformed_snapshot_response}
    end
  end

  @doc false
  @spec verify_snapshot_certificate_binding(map(), map(), atom() | String.t() | nil) ::
          {:ok, non_neg_integer()} | {:error, term()}
  def verify_snapshot_certificate_binding(snap, leaf_cert, expected_network \\ nil)
      when is_map(snap) and is_map(leaf_cert) do
    snap_cert_hash = snap["certificate_hash"]
    cert_hash = leaf_cert["hash"]
    snap_epoch = get_in(snap, ["beacon", "epoch"])
    cert_epoch = leaf_cert["epoch"]
    snap_imm = get_in(snap, ["beacon", "immutable_file_number"])
    cert_network = get_in(leaf_cert, ["metadata", "network"])
    snap_network = snap["network"] || get_in(snap, ["beacon", "network"])
    snap_root = snap["merkle_root"] || snap["cardano_database_merkle_root"]

    cert_root =
      get_in(leaf_cert, ["protocol_message", "message_parts", "cardano_database_merkle_root"])

    with {:ok, entity_epoch, entity_imm} <-
           extract_certified_db_entity(leaf_cert["signed_entity_type"]),
         :ok <- verify_expected_network(cert_network, expected_network) do
      cond do
        not is_binary(snap_cert_hash) or not is_binary(cert_hash) or cert_hash != snap_cert_hash ->
          {:error, {:certificate_hash_binding_mismatch, snap_cert_hash, cert_hash}}

        not is_integer(snap_epoch) or not is_integer(cert_epoch) or snap_epoch != cert_epoch ->
          {:error, {:beacon_epoch_mismatch, snap_epoch, cert_epoch}}

        entity_epoch != cert_epoch ->
          {:error, {:signed_entity_epoch_mismatch, entity_epoch, cert_epoch}}

        not is_integer(snap_imm) or snap_imm != entity_imm ->
          {:error, {:immutable_file_number_mismatch, snap_imm, entity_imm}}

        is_binary(snap_network) and snap_network != cert_network ->
          {:error, {:snapshot_network_mismatch, snap_network, cert_network}}

        is_binary(snap_root) and snap_root != cert_root ->
          {:error, {:snapshot_merkle_root_mismatch, snap_root, cert_root}}

        true ->
          {:ok, entity_imm}
      end
    end
  end

  defp extract_certified_db_entity(%{
         "CardanoDatabase" => %{"epoch" => epoch, "immutable_file_number" => imm}
       })
       when is_integer(epoch) and is_integer(imm) and imm >= 0,
       do: {:ok, epoch, imm}

  defp extract_certified_db_entity(%{
         "CardanoImmutableFilesFull" => %{"epoch" => epoch, "immutable_file_number" => imm}
       })
       when is_integer(epoch) and is_integer(imm) and imm >= 0,
       do: {:ok, epoch, imm}

  defp extract_certified_db_entity(other), do: {:error, {:invalid_signed_entity_type, other}}

  defp verify_expected_network(cert_network, expected)
       when not is_binary(cert_network) or cert_network == "" do
    {:error, {:missing_certificate_network, expected, cert_network}}
  end

  defp verify_expected_network(_cert_network, nil), do: :ok

  defp verify_expected_network(cert_network, expected) do
    expected_str = if is_atom(expected), do: Atom.to_string(expected), else: expected

    if cert_network == expected_str do
      :ok
    else
      {:error, {:certificate_network_mismatch, expected, cert_network}}
    end
  end

  defp network_from_aggregator(@mainnet_aggregator), do: :mainnet
  defp network_from_aggregator(@preview_aggregator), do: :preview
  defp network_from_aggregator(@preprod_aggregator), do: :preprod
  defp network_from_aggregator(_), do: nil

  @doc false
  @spec validate_https_url(String.t()) :: :ok | {:error, term()}
  def validate_https_url(url) when is_binary(url) do
    cond do
      url == "" or String.starts_with?(url, "-") or String.contains?(url, ["\r", "\n", <<0>>]) ->
        {:error, {:unsafe_url, url}}

      true ->
        uri = URI.parse(url)

        if uri.scheme == "https" and is_binary(uri.host) and uri.host != "" and
             is_nil(uri.userinfo) do
          :ok
        else
          {:error, {:insecure_url, url}}
        end
    end
  end

  def validate_https_url(other), do: {:error, {:unsafe_url, other}}

  defp verify_ancillary_ledger_binding(_anc_stage, ledger_dir, manifest) do
    slot_name = Path.basename(ledger_dir)
    files = manifest["files"] || %{}
    prefix = "ledger/" <> slot_name <> "/"
    required = [prefix <> "meta", prefix <> "state", prefix <> "tables"]

    cond do
      not Enum.all?(required, &Map.has_key?(files, &1)) ->
        {:error, {:missing_ledger_files_in_manifest, slot_name}}

      not Enum.all?(["meta", "state", "tables"], &File.regular?(Path.join(ledger_dir, &1))) ->
        {:error, {:incomplete_ledger_snapshot, slot_name}}

      true ->
        :ok
    end
  end

  defp install_verified_snapshot(ledger_dir, manifest_bin, dest_dir, ancillary_vkey, provenance) do
    manifest_dst = Path.join(dest_dir, "ancillary_manifest.json")

    if File.regular?(manifest_dst) and
         verify_cached_snapshot(dest_dir, ancillary_vkey,
           expected_network: provenance["network"],
           require_provenance: true
         ) == :ok do
      :ok
    else
      File.rm_rf(dest_dir)
      File.mkdir_p!(dest_dir)

      for name <- ["meta", "state", "tables"] do
        File.cp!(Path.join(ledger_dir, name), Path.join(dest_dir, name))
      end

      File.write!(manifest_dst, manifest_bin)
      write_provenance(dest_dir, provenance)
    end
  end

  @spec verify_downloaded_db(
          :mainnet | :preview | :preprod,
          String.t(),
          String.t(),
          keyword()
        ) :: :ok | {:error, term()}
  def verify_downloaded_db(network, db_dir, snap_copy_dir, opts \\ [])
      when network in [:mainnet, :preview, :preprod] and is_binary(db_dir) and
             is_binary(snap_copy_dir) do
    with {:ok, net_cfg} <- network_config(network) do
      aggregator = Keyword.get(opts, :aggregator_url, net_cfg.aggregator_url)
      genesis_vkey = Keyword.get(opts, :genesis_vkey, net_cfg.genesis_vkey)
      ancillary_vkey = Keyword.get(opts, :ancillary_vkey, net_cfg.ancillary_vkey)

      with {:ok, snap} <-
             (case Keyword.get(opts, :snapshot_hash) do
                h when is_binary(h) and h != "" ->
                  http_get_json("#{aggregator}/artifact/cardano-database/#{h}")

                _ ->
                  fetch_latest_snapshot(aggregator)
              end),
           cert_hash when is_binary(cert_hash) <- snap["certificate_hash"],
           {:ok, chain_info} <-
             verify_certificate_chain(cert_hash, &fetch_certificate(&1, aggregator),
               genesis_vkey: genesis_vkey,
               expected_network: network
             ),
           {:ok, imm_num} <-
             verify_snapshot_certificate_binding(snap, chain_info.leaf_cert, network),
           {:ok, digests} <- fetch_digests(aggregator),
           {:ok, mmr_root} <-
             verify_digests_against_certificate(digests, imm_num, chain_info.leaf_cert),
           :ok <-
             verify_immutable_files_against_digests(
               Path.join(db_dir, "immutable"),
               digests,
               0..imm_num
             ),
           {:ok, manifest_bin} <- File.read(Path.join(db_dir, "ancillary_manifest.json")),
           {:ok, manifest} <- JSON.decode(manifest_bin),
           :ok <- verify_ancillary_files(db_dir, manifest, ancillary_vkey),
           slot_name = Path.basename(snap_copy_dir),
           ledger_dir = Path.join(db_dir, Path.join("ledger", slot_name)),
           :ok <- verify_ancillary_ledger_binding(db_dir, ledger_dir, manifest) do
        provenance =
          build_provenance(
            network,
            cert_hash,
            snap["hash"],
            mmr_root,
            chain_info.leaf_cert["epoch"],
            imm_num,
            slot_name,
            manifest_bin
          )

        File.write!(Path.join(snap_copy_dir, "ancillary_manifest.json"), manifest_bin)
        :ok = write_provenance(snap_copy_dir, provenance)

        verify_cached_snapshot(snap_copy_dir, ancillary_vkey,
          expected_network: network,
          require_provenance: true
        )
      else
        {:error, _} = err -> err
        _ -> {:error, :malformed_snapshot_response}
      end
    end
  end

  defp build_provenance(
         network,
         cert_hash,
         snapshot_hash,
         merkle_root,
         epoch,
         imm_num,
         slot_name,
         manifest_bin
       ) do
    %{
      "network" => to_string(network),
      "certificate_hash" => cert_hash,
      "snapshot_hash" => snapshot_hash,
      "merkle_root" => merkle_root,
      "epoch" => epoch,
      "immutable_file_number" => imm_num,
      "slot" => slot_name,
      "ancillary_manifest_sha256" =>
        manifest_bin |> Crypto.sha2_256() |> Base.encode16(case: :lower)
    }
  end

  defp write_provenance(dir, provenance) do
    File.write(Path.join(dir, "mithril_provenance.json"), JSON.encode!(provenance))
  end

  defp verify_immutable_tree_if_present(root_dir, digests) do
    imm_dir = Path.join(root_dir, "immutable")

    case File.ls(imm_dir) do
      {:ok, entries} ->
        chunk_nos =
          entries
          |> Enum.filter(&String.ends_with?(&1, ".chunk"))
          |> Enum.flat_map(fn f ->
            case Integer.parse(Path.rootname(f)) do
              {n, ""} -> [n]
              _ -> []
            end
          end)

        case chunk_nos do
          [] ->
            :ok

          list ->
            verify_immutable_files_against_digests(
              imm_dir,
              digests,
              Enum.min(list)..Enum.max(list)
            )
        end

      {:error, _} ->
        :ok
    end
  end

  defp stream_sha256_hex(path) do
    if File.regular?(path) do
      digest =
        File.stream!(path, 65_536)
        |> Enum.reduce(:crypto.hash_init(:sha256), fn chunk, acc ->
          :crypto.hash_update(acc, chunk)
        end)
        |> :crypto.hash_final()
        |> Base.encode16(case: :lower)

      {:ok, digest}
    else
      case File.lstat(path) do
        {:ok, _} -> {:error, :not_regular_file}
        {:error, reason} -> {:error, reason}
      end
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp create_private_staging_dir(prefix) do
    token = :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
    dir = Path.join(System.tmp_dir!(), "#{prefix}_#{token}")

    case :file.make_dir(String.to_charlist(dir)) do
      :ok ->
        :ok = File.chmod(dir, 0o700)
        {:ok, dir}

      {:error, :eexist} ->
        create_private_staging_dir(prefix)

      {:error, reason} ->
        {:error, {:staging_dir_failed, reason}}
    end
  end

  @spec compute_protocol_message_hash(map()) :: String.t()
  def compute_protocol_message_hash(message_parts) when is_map(message_parts) do
    known_iodata =
      Enum.flat_map(@protocol_message_key_order, fn key ->
        case Map.fetch(message_parts, key) do
          {:ok, val} -> [key, val]
          :error -> []
        end
      end)

    known_set = MapSet.new(@protocol_message_key_order)

    extra_iodata =
      message_parts
      |> Enum.reject(fn {k, _} -> MapSet.member?(known_set, k) end)
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.flat_map(fn {k, v} -> [k, v] end)

    (known_iodata ++ extra_iodata)
    |> IO.iodata_to_binary()
    |> Crypto.sha2_256()
    |> Base.encode16(case: :lower)
  end

  @spec compute_protocol_parameters_hash(map()) :: String.t()
  def compute_protocol_parameters_hash(%{"k" => k, "m" => m, "phi_f" => phi_f}) do
    phi_fixed = round(phi_f * 16_777_216)

    <<k::64-big, m::64-big, phi_fixed::32-big>>
    |> Crypto.sha2_256()
    |> Base.encode16(case: :lower)
  end

  @spec compute_metadata_hash(map()) :: {:ok, String.t()} | {:error, term()}
  def compute_metadata_hash(
        %{
          "network" => network,
          "version" => version,
          "parameters" => params,
          "initiated_at" => initiated_at,
          "sealed_at" => sealed_at
        } = meta
      )
      when is_binary(network) and is_binary(version) and is_map(params) do
    signers = Map.get(meta, "signers", [])

    with :ok <- validate_protocol_parameters(params),
         {:ok, init_ns} <- parse_rfc3339_nanos(initiated_at),
         {:ok, seal_ns} <- parse_rfc3339_nanos(sealed_at),
         {:ok, signer_hashes} <- hash_metadata_signers(signers) do
      pp_hash = compute_protocol_parameters_hash(params)

      digest =
        [
          network,
          version,
          pp_hash,
          <<init_ns::64-signed-big, seal_ns::64-signed-big>>
          | signer_hashes
        ]
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()
        |> Base.encode16(case: :lower)

      {:ok, digest}
    end
  end

  def compute_metadata_hash(_), do: {:error, :invalid_certificate_metadata}

  @spec compute_certificate_hash(map()) :: {:ok, String.t()} | {:error, term()}
  def compute_certificate_hash(cert) when is_map(cert) do
    with prev_hash when is_binary(prev_hash) <- cert["previous_hash"],
         epoch when is_integer(epoch) and epoch >= 0 <- cert["epoch"],
         meta when is_map(meta) <- cert["metadata"],
         {:ok, meta_hash} <- compute_metadata_hash(meta),
         parts when is_map(parts) <- get_in(cert, ["protocol_message", "message_parts"]),
         signed_message when is_binary(signed_message) <- cert["signed_message"],
         avk when is_binary(avk) <- cert["aggregate_verification_key"],
         {:ok, entity_bytes, sig_hex} <- certificate_signature_hash_parts(cert) do
      pm_hash = compute_protocol_message_hash(parts)

      hash =
        [
          prev_hash,
          <<epoch::64-big>>,
          meta_hash,
          pm_hash,
          signed_message,
          avk,
          entity_bytes,
          sig_hex
        ]
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()
        |> Base.encode16(case: :lower)

      {:ok, hash}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :malformed_certificate}
    end
  end

  @spec compute_mmr_root([{String.t(), String.t()}]) :: String.t()
  def compute_mmr_root(named_digests) when is_list(named_digests) do
    leaves =
      named_digests
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(&elem(&1, 1))

    mmr_root_from_leaves(leaves)
  end

  @spec verify_digests_against_certificate([map()], non_neg_integer(), map()) ::
          {:ok, String.t()} | {:error, term()}
  def verify_digests_against_certificate(digests, last_immutable_file_number, cert)
      when is_list(digests) and is_integer(last_immutable_file_number) and is_map(cert) do
    expected_root =
      get_in(cert, ["protocol_message", "message_parts", "cardano_database_merkle_root"])

    filtered =
      digests
      |> Enum.flat_map(fn
        %{"immutable_file_name" => name, "digest" => digest}
        when is_binary(name) and is_binary(digest) ->
          case parse_immutable_file_number(name) do
            {:ok, num} when num <= last_immutable_file_number -> [{name, digest}]
            _ -> []
          end

        _ ->
          []
      end)

    computed_root = compute_mmr_root(filtered)

    if is_binary(expected_root) and computed_root == expected_root do
      {:ok, computed_root}
    else
      {:error, {:merkle_root_mismatch, expected_root, computed_root}}
    end
  end

  @spec verify_immutable_files_against_digests(String.t(), [map()], Range.t()) ::
          :ok | {:error, term()}
  def verify_immutable_files_against_digests(immutable_dir, digests, chunk_range)
      when is_binary(immutable_dir) and is_list(digests) do
    digest_map =
      Map.new(digests, fn %{"immutable_file_name" => name, "digest" => digest} ->
        {name, digest}
      end)

    expected_files =
      for chunk_no <- chunk_range,
          ext <- ["chunk", "primary", "secondary"] do
        String.pad_leading(Integer.to_string(chunk_no), 5, "0") <> "." <> ext
      end

    Enum.reduce_while(expected_files, :ok, fn name, :ok ->
      case Map.fetch(digest_map, name) do
        :error ->
          {:halt, {:error, {:missing_certified_digest, name}}}

        {:ok, expected_hex} ->
          path = Path.join(immutable_dir, name)

          case stream_sha256_hex(path) do
            {:ok, actual} ->
              if actual == expected_hex do
                {:cont, :ok}
              else
                {:halt, {:error, {:immutable_file_digest_mismatch, name, expected_hex, actual}}}
              end

            {:error, reason} ->
              {:halt, {:error, {:immutable_file_unreadable, name, reason}}}
          end
      end
    end)
  end

  @spec verify_certificate(map(), binary()) :: :ok | {:error, term()}
  def verify_certificate(cert, genesis_vkey \\ @preprod_genesis_vkey) when is_map(cert) do
    parts = get_in(cert, ["protocol_message", "message_parts"]) || %{}
    signed_message = cert["signed_message"]
    computed_msg = compute_protocol_message_hash(parts)
    params = get_in(cert, ["metadata", "parameters"])

    with :ok <- reject_self_chaining(cert),
         :ok <- validate_protocol_parameters(params),
         {:ok, computed_hash} <- compute_certificate_hash(cert),
         :ok <- verify_computed_hash(cert["hash"], computed_hash),
         :ok <- verify_signed_message(signed_message, computed_msg) do
      cond do
        is_genesis_cert?(cert) ->
          with :ok <- verify_genesis_fields_bound(cert, parts, params) do
            verify_genesis_signature(cert["genesis_signature"], signed_message, genesis_vkey)
          end

        is_multi_sig_cert?(cert) ->
          with :ok <- verify_epoch_matches_signed_message(cert, parts) do
            verify_stm_certificate(cert)
          end

        true ->
          {:error, :missing_certificate_signature}
      end
    end
  end

  @spec verify_certificate_chain(
          String.t(),
          (String.t() -> {:ok, map()} | {:error, term()}),
          keyword()
        ) ::
          {:ok, %{depth: pos_integer(), genesis_hash: String.t(), leaf_cert: map()}}
          | {:error, term()}
  def verify_certificate_chain(leaf_hash, fetch_cert_fn, opts \\ [])
      when is_binary(leaf_hash) and is_function(fetch_cert_fn, 1) do
    genesis_vkey = Keyword.get(opts, :genesis_vkey, @preprod_genesis_vkey)
    max_depth = Keyword.get(opts, :max_depth, 512)
    expected_network = Keyword.get(opts, :expected_network)

    verify_chain_loop(
      leaf_hash,
      fetch_cert_fn,
      genesis_vkey,
      max_depth,
      0,
      nil,
      MapSet.new(),
      nil,
      expected_network
    )
  end

  @spec verify_ancillary_manifest(map(), binary()) :: :ok | {:error, term()}
  def verify_ancillary_manifest(%{"files" => files, "signature" => sig_hex}, ancillary_vkey)
      when is_map(files) and is_binary(sig_hex) and byte_size(ancillary_vkey) == 32 do
    with :ok <- validate_manifest_paths(files),
         {:ok, sig} <- decode_ed25519_sig(sig_hex) do
      hash_bytes =
        files
        |> Enum.sort_by(fn {path, _digest} -> Path.split(path) end)
        |> Enum.flat_map(fn {path, digest} -> [path, digest] end)
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()

      if Crypto.ed25519_verify(ancillary_vkey, hash_bytes, sig) do
        :ok
      else
        {:error, :invalid_ancillary_signature}
      end
    end
  end

  def verify_ancillary_manifest(_, _), do: {:error, :invalid_ancillary_manifest}

  @spec verify_ancillary_files(String.t(), map(), binary()) :: :ok | {:error, term()}
  def verify_ancillary_files(dir, manifest, ancillary_vkey \\ @preprod_ancillary_vkey)
      when is_binary(dir) and is_map(manifest) do
    with :ok <- verify_ancillary_manifest(manifest, ancillary_vkey),
         files when is_map(files) <- manifest["files"],
         :ok <- reject_unexpected_disk_files(dir, files) do
      Enum.reduce_while(files, :ok, fn {rel_path, expected_hex}, :ok ->
        full_path = Path.join(dir, rel_path)

        case stream_sha256_hex(full_path) do
          {:ok, actual} ->
            if actual == expected_hex do
              {:cont, :ok}
            else
              {:halt, {:error, {:ancillary_file_digest_mismatch, rel_path, expected_hex, actual}}}
            end

          {:error, reason} ->
            {:halt, {:error, {:ancillary_file_unreadable, rel_path, reason}}}
        end
      end)
    end
  end

  @spec lottery_won?(float(), binary(), non_neg_integer(), pos_integer()) ::
          {:ok, boolean()} | {:error, term()}
  def lottery_won?(_phi_f, _ev, _stake, total_stake)
      when not is_integer(total_stake) or total_stake <= 0 do
    {:error, :zero_total_stake}
  end

  def lottery_won?(phi_f, _ev, _stake, _total_stake)
      when not is_number(phi_f) or phi_f <= 0.0 or phi_f > 1.0 do
    {:error, {:phi_f_out_of_range, phi_f}}
  end

  def lottery_won?(phi_f, <<ev_int::512-little>>, stake, total_stake)
      when is_integer(stake) and stake >= 0 do
    cond do
      abs(phi_f - 1.0) < 1.0e-15 ->
        {:ok, true}

      ev_int >= @ev_max ->
        {:ok, false}

      stake == 0 ->
        {:ok, false}

      true ->
        q = rat_reduce(@ev_max, @ev_max - ev_int)
        c_float = :math.log(1.0 - phi_f)
        {c_num, c_den} = float_to_rational(c_float)
        x = rat_reduce(-stake * c_num, total_stake * c_den)
        {:ok, taylor_comparison(1000, q, x)}
    end
  end

  def lottery_won?(_, _, _, _), do: {:error, :invalid_lottery_input}

  defp verify_chain_loop(_hash, _fetch, _gvkey, max_depth, depth, _child, _seen, _leaf, _exp_net)
       when depth >= max_depth do
    {:error, :certificate_chain_too_deep}
  end

  defp verify_chain_loop(
         hash,
         fetch_cert_fn,
         genesis_vkey,
         max_depth,
         depth,
         child,
         seen,
         leaf,
         expected_network
       ) do
    if MapSet.member?(seen, hash) do
      {:error, :certificate_chain_cycle}
    else
      with {:ok, cert} <- fetch_cert_fn.(hash),
           :ok <-
             if(is_nil(expected_network),
               do: :ok,
               else:
                 verify_expected_network(get_in(cert, ["metadata", "network"]), expected_network)
             ),
           {:ok, computed_hash} <- compute_certificate_hash(cert),
           :ok <- verify_hash_matches(hash, cert, computed_hash),
           :ok <- verify_certificate(cert, genesis_vkey),
           :ok <- verify_chain_link(child, cert, computed_hash) do
        next_leaf = leaf || cert
        prev_hash = cert["previous_hash"]

        cond do
          is_genesis_cert?(cert) ->
            {:ok, %{depth: depth + 1, genesis_hash: computed_hash, leaf_cert: next_leaf}}

          prev_hash == "" ->
            {:error, :chain_did_not_reach_genesis}

          true ->
            verify_chain_loop(
              prev_hash,
              fetch_cert_fn,
              genesis_vkey,
              max_depth,
              depth + 1,
              cert,
              MapSet.put(seen, computed_hash),
              next_leaf,
              expected_network
            )
        end
      end
    end
  end

  defp verify_hash_matches(expected_hash, %{"hash" => actual_hash}, computed_hash) do
    cond do
      actual_hash != computed_hash ->
        {:error, {:certificate_hash_mismatch, actual_hash, computed_hash}}

      expected_hash != computed_hash ->
        {:error, {:cert_hash_mismatch, expected_hash, computed_hash}}

      true ->
        :ok
    end
  end

  defp verify_hash_matches(_, _, _), do: {:error, :missing_cert_hash}

  defp verify_computed_hash(claimed, computed) when claimed == computed, do: :ok

  defp verify_computed_hash(claimed, computed),
    do: {:error, {:certificate_hash_mismatch, claimed, computed}}

  defp verify_signed_message(signed, computed) when signed == computed, do: :ok

  defp verify_signed_message(signed, computed),
    do: {:error, {:signed_message_mismatch, signed, computed}}

  defp reject_self_chaining(%{"hash" => h, "previous_hash" => p})
       when is_binary(h) and h != "" and h == p do
    {:error, :certificate_chain_cycle}
  end

  defp reject_self_chaining(_), do: :ok

  defp verify_epoch_matches_signed_message(%{"epoch" => epoch}, parts) when is_integer(epoch) do
    case Map.fetch(parts, "current_epoch") do
      {:ok, signed_epoch} ->
        if signed_epoch == Integer.to_string(epoch) do
          :ok
        else
          {:error, {:certificate_epoch_mismatch, epoch, signed_epoch}}
        end

      :error ->
        {:error, :missing_signed_current_epoch}
    end
  end

  defp verify_epoch_matches_signed_message(_, _), do: {:error, :invalid_certificate_epoch}

  defp verify_genesis_fields_bound(cert, parts, params) do
    next_avk = Map.get(parts, "next_aggregate_verification_key")
    next_pp = Map.get(parts, "next_protocol_parameters")
    actual_pp = compute_protocol_parameters_hash(params)

    cond do
      not is_binary(next_avk) or cert["aggregate_verification_key"] != next_avk ->
        {:error, :genesis_certificate_avk_mismatch}

      not is_binary(next_pp) or actual_pp != next_pp ->
        {:error, :genesis_certificate_protocol_parameters_mismatch}

      true ->
        :ok
    end
  end

  defp verify_chain_link(nil, _parent, _parent_computed_hash), do: :ok

  defp verify_chain_link(child, parent, parent_computed_hash) do
    child_epoch = child["epoch"]
    parent_epoch = parent["epoch"]
    parent_parts = get_in(parent, ["protocol_message", "message_parts"]) || %{}
    child_pp = compute_protocol_parameters_hash(get_in(child, ["metadata", "parameters"]))
    parent_pp = compute_protocol_parameters_hash(get_in(parent, ["metadata", "parameters"]))

    cond do
      child["previous_hash"] != parent_computed_hash ->
        {:error, {:previous_hash_mismatch, child["previous_hash"], parent_computed_hash}}

      is_genesis_cert?(parent) and child_epoch != parent_epoch + 1 ->
        {:error, {:epoch_after_genesis_mismatch, child_epoch, parent_epoch}}

      child_epoch == parent_epoch ->
        cond do
          child["aggregate_verification_key"] != parent["aggregate_verification_key"] ->
            {:error, {:avk_mismatch_same_epoch, child_epoch}}

          child_pp != parent_pp ->
            {:error, {:protocol_params_mismatch_same_epoch, child_epoch}}

          true ->
            :ok
        end

      child_epoch == parent_epoch + 1 ->
        expected_avk = Map.get(parent_parts, "next_aggregate_verification_key")
        expected_pp = Map.get(parent_parts, "next_protocol_parameters")

        cond do
          not is_binary(expected_avk) or child["aggregate_verification_key"] != expected_avk ->
            {:error, {:avk_chain_mismatch, child_epoch, parent_epoch}}

          not is_binary(expected_pp) or child_pp != expected_pp ->
            {:error, {:protocol_params_chain_mismatch, expected_pp, child_pp}}

          true ->
            :ok
        end

      child_epoch > parent_epoch + 1 ->
        {:error, {:certificate_chain_missing_epoch, parent_epoch, child_epoch}}

      true ->
        {:error, {:non_monotonic_epoch, child_epoch, parent_epoch}}
    end
  end

  defp validate_protocol_parameters(%{"k" => k, "m" => m, "phi_f" => phi_f})
       when is_integer(k) and is_integer(m) and is_number(phi_f) do
    cond do
      k <= 0 -> {:error, :invalid_protocol_parameter_k}
      m <= 0 -> {:error, :invalid_protocol_parameter_m}
      k > m -> {:error, :invalid_protocol_parameter_k_gt_m}
      phi_f <= 0.0 or phi_f > 1.0 -> {:error, :invalid_protocol_parameter_phi_f}
      true -> :ok
    end
  end

  defp validate_protocol_parameters(_), do: {:error, :invalid_protocol_parameters}

  defp is_genesis_cert?(cert) do
    is_binary(cert["genesis_signature"]) and cert["genesis_signature"] != ""
  end

  defp is_multi_sig_cert?(cert) do
    is_binary(cert["multi_signature"]) and cert["multi_signature"] != ""
  end

  defp certificate_signature_hash_parts(cert) do
    cond do
      is_genesis_cert?(cert) ->
        {:ok, <<>>, cert["genesis_signature"]}

      is_multi_sig_cert?(cert) ->
        with {:ok, entity_bytes} <- encode_signed_entity_type_hash(cert["signed_entity_type"]) do
          {:ok, entity_bytes, cert["multi_signature"]}
        end

      true ->
        {:error, :missing_certificate_signature}
    end
  end

  defp encode_signed_entity_type_hash(%{"MithrilStakeDistribution" => epoch})
       when is_integer(epoch) do
    {:ok, <<epoch::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{"CardanoStakeDistribution" => epoch})
       when is_integer(epoch) do
    {:ok, <<epoch::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{
         "CardanoDatabase" => %{"epoch" => epoch, "immutable_file_number" => imm}
       })
       when is_integer(epoch) and is_integer(imm) do
    {:ok, <<epoch::64-big, imm::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{
         "CardanoImmutableFilesFull" => %{"epoch" => epoch, "immutable_file_number" => imm}
       })
       when is_integer(epoch) and is_integer(imm) do
    {:ok, <<epoch::64-big, imm::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{"CardanoTransactions" => [epoch, block_no]})
       when is_integer(epoch) and is_integer(block_no) do
    {:ok, <<epoch::64-big, block_no::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{
         "CardanoTransactions" => %{"epoch" => epoch, "block_number" => block_no}
       })
       when is_integer(epoch) and is_integer(block_no) do
    {:ok, <<epoch::64-big, block_no::64-big>>}
  end

  defp encode_signed_entity_type_hash(%{
         "CardanoBlocksTransactions" => [epoch, block_no, offset]
       })
       when is_integer(epoch) and is_integer(block_no) and is_integer(offset) do
    {:ok, <<5::64-big, epoch::64-big, block_no::64-big, offset::64-big>>}
  end

  defp encode_signed_entity_type_hash(_), do: {:error, :unsupported_signed_entity_type}

  defp hash_metadata_signers(signers) when is_list(signers) do
    Enum.reduce_while(signers, {:ok, []}, fn
      %{"party_id" => party_id, "stake" => stake}, {:ok, acc}
      when is_binary(party_id) and is_integer(stake) and stake >= 0 ->
        h =
          <<party_id::binary, stake::64-big>>
          |> Crypto.sha2_256()
          |> Base.encode16(case: :lower)

        {:cont, {:ok, [h | acc]}}

      _, _ ->
        {:halt, {:error, :invalid_metadata_signer}}
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp hash_metadata_signers(_), do: {:error, :invalid_metadata_signers}

  defp parse_rfc3339_nanos(ts) when is_binary(ts) do
    case Regex.run(
           ~r/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/,
           ts
         ) do
      [_, base, frac, tz] ->
        case DateTime.from_iso8601(base <> tz) do
          {:ok, dt, _offset} ->
            secs = DateTime.to_unix(dt, :second)
            nanos = frac |> String.pad_trailing(9, "0") |> String.to_integer()
            {:ok, secs * 1_000_000_000 + nanos}

          _ ->
            {:error, {:invalid_timestamp, ts}}
        end

      _ ->
        {:error, {:invalid_timestamp, ts}}
    end
  end

  defp parse_rfc3339_nanos(other), do: {:error, {:invalid_timestamp, other}}

  defp verify_genesis_signature(sig_hex, signed_message, genesis_vkey) do
    with {:ok, sig} <- decode_ed25519_sig(sig_hex) do
      if Crypto.ed25519_verify(genesis_vkey, signed_message, sig) do
        :ok
      else
        {:error, :invalid_genesis_signature}
      end
    end
  end

  defp decode_ed25519_sig(sig_hex) do
    case Base.decode16(sig_hex, case: :mixed) do
      {:ok, raw} when byte_size(raw) == 64 ->
        {:ok, raw}

      {:ok, raw} ->
        case JSON.decode(raw) do
          {:ok, list} when is_list(list) and length(list) == 64 ->
            {:ok, :erlang.list_to_binary(list)}

          _ ->
            {:error, :invalid_ed25519_signature_encoding}
        end

      :error ->
        {:error, :invalid_ed25519_signature_hex}
    end
  end

  defp verify_stm_certificate(cert) do
    with {:ok, avk} <- decode_json_hex(cert["aggregate_verification_key"]),
         {:ok, msig} <- decode_json_hex(cert["multi_signature"]),
         params <- get_in(cert, ["metadata", "parameters"]),
         {:ok, root} <- byte_list_to_bin(get_in(avk, ["mt_commitment", "root"]), 32),
         nr_leaves when is_integer(nr_leaves) and nr_leaves > 0 <-
           get_in(avk, ["mt_commitment", "nr_leaves"]),
         total_stake when is_integer(total_stake) and total_stake > 0 <- avk["total_stake"],
         sigs when is_list(sigs) <- msig["signatures"],
         batch_proof when is_map(batch_proof) <- msig["batch_proof"] do
      msgp = cert["signed_message"] <> root

      with {:ok, parsed_sigs} <- parse_stm_signatures(sigs),
           :ok <- check_stm_lotteries(parsed_sigs, msgp, params, total_stake),
           :ok <- verify_stm_merkle_batch(parsed_sigs, batch_proof, root, nr_leaves),
           :ok <- verify_stm_bls_signatures(parsed_sigs, msgp) do
        :ok
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :malformed_stm_certificate}
    end
  end

  defp parse_stm_signatures(sigs) do
    Enum.reduce_while(sigs, {:ok, []}, fn entry, {:ok, acc} ->
      case entry do
        %{
          "sig" => %{
            "sigma" => sigma_list,
            "indexes" => indexes,
            "signer_index" => signer_index
          },
          "reg_party" => [vk_list, stake]
        } ->
          with {:ok, sigma} <- byte_list_to_bin(sigma_list, 48),
               {:ok, vk} <- byte_list_to_bin(vk_list, 96) do
            item = %{
              sigma: sigma,
              indexes: indexes,
              signer_index: signer_index,
              vk: vk,
              stake: stake
            }

            {:cont, {:ok, [item | acc]}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end

        [
          %{
            "sigma" => sigma_list,
            "indexes" => indexes,
            "signer_index" => signer_index
          },
          [vk_list, stake]
        ] ->
          with {:ok, sigma} <- byte_list_to_bin(sigma_list, 48),
               {:ok, vk} <- byte_list_to_bin(vk_list, 96) do
            item = %{
              sigma: sigma,
              indexes: indexes,
              signer_index: signer_index,
              vk: vk,
              stake: stake
            }

            {:cont, {:ok, [item | acc]}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end

        _ ->
          {:halt, {:error, :invalid_stm_signature_entry}}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      error -> error
    end
  end

  defp check_stm_lotteries(
         parsed_sigs,
         msgp,
         %{"k" => k, "m" => m, "phi_f" => phi_f},
         total_stake
       ) do
    result =
      Enum.reduce_while(parsed_sigs, {:ok, MapSet.new(), 0}, fn sig, {:ok, seen, count} ->
        Enum.reduce_while(sig.indexes, {:ok, seen, count}, fn idx, {:ok, s, c} ->
          cond do
            not is_integer(idx) or idx < 0 or idx >= m ->
              {:halt, {:error, {:lottery_index_out_of_bounds, idx, m}}}

            MapSet.member?(s, idx) ->
              {:halt, {:error, {:duplicate_lottery_index, idx}}}

            true ->
              case lottery_won?(phi_f, eval_lottery(sig.sigma, msgp, idx), sig.stake, total_stake) do
                {:ok, true} -> {:cont, {:ok, MapSet.put(s, idx), c + 1}}
                {:ok, false} -> {:halt, {:error, {:lottery_lost, idx}}}
                {:error, reason} -> {:halt, {:error, reason}}
              end
          end
        end)
        |> case do
          {:ok, s2, c2} -> {:cont, {:ok, s2, c2}}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)

    case result do
      {:ok, _seen, count} when count >= k -> :ok
      {:ok, _seen, count} -> {:error, {:insufficient_quorum, count, k}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp eval_lottery(sigma_48, msgp, index) do
    Crypto.blake2b_512(<<"map", msgp::binary, index::64-little, sigma_48::binary-size(48)>>)
  end

  defp float_to_rational(f) when is_float(f) do
    <<sign::1, exp::11, mant::52>> = <<f::float-64-big>>

    {num, shift} =
      if exp == 0 do
        {mant, -1074}
      else
        {Bitwise.bor(Bitwise.bsl(1, 52), mant), exp - 1075}
      end

    signed_num = if sign == 1, do: -num, else: num

    if shift >= 0 do
      {Bitwise.bsl(signed_num, shift), 1}
    else
      rat_reduce(signed_num, Bitwise.bsl(1, -shift))
    end
  end

  defp taylor_comparison(bound, cmp, x) do
    do_taylor(0, bound, cmp, x, x, {1, 1}, 1)
  end

  defp do_taylor(step, bound, _cmp, _x, _new_x, _phi, _divisor) when step >= bound, do: false

  defp do_taylor(step, bound, cmp, x, new_x, phi, divisor) do
    phi2 = rat_add(phi, new_x)
    next_div = divisor + 1
    next_x = rat_div_int(rat_mul(new_x, x), next_div)
    err_term = rat_mul_int(rat_abs(next_x), 3)

    cond do
      rat_gt(cmp, rat_add(phi2, err_term)) -> false
      rat_lt(cmp, rat_sub(phi2, err_term)) -> true
      true -> do_taylor(step + 1, bound, cmp, x, next_x, phi2, next_div)
    end
  end

  defp rat_reduce(0, _d), do: {0, 1}

  defp rat_reduce(n, d) when d < 0, do: rat_reduce(-n, -d)

  defp rat_reduce(n, d) do
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp rat_add({n1, d1}, {n2, d2}), do: rat_reduce(n1 * d2 + n2 * d1, d1 * d2)
  defp rat_sub({n1, d1}, {n2, d2}), do: rat_reduce(n1 * d2 - n2 * d1, d1 * d2)
  defp rat_mul({n1, d1}, {n2, d2}), do: rat_reduce(n1 * n2, d1 * d2)
  defp rat_mul_int({n, d}, k), do: rat_reduce(n * k, d)
  defp rat_div_int({n, d}, k), do: rat_reduce(n, d * k)
  defp rat_abs({n, d}), do: {abs(n), d}
  defp rat_gt({n1, d1}, {n2, d2}), do: n1 * d2 > n2 * d1
  defp rat_lt({n1, d1}, {n2, d2}), do: n1 * d2 < n2 * d1

  defp verify_stm_merkle_batch(
         parsed_sigs,
         %{"values" => raw_values, "indices" => indices},
         root,
         nr_leaves
       ) do
    cond do
      parsed_sigs == [] or length(parsed_sigs) != length(indices) ->
        {:error, :invalid_merkle_batch_indices}

      not strictly_increasing?(indices) ->
        {:error, :invalid_merkle_batch_indices}

      Enum.any?(indices, fn i -> not is_integer(i) or i < 0 or i >= nr_leaves end) ->
        {:error, :invalid_merkle_batch_indices}

      true ->
        with {:ok, proof_values} <- decode_byte_list_array(raw_values) do
          nr_leaves_pow2 = next_power_of_two(nr_leaves)
          nr_nodes = nr_leaves_pow2 + nr_leaves - 1

          leaf_hashes =
            Enum.map(parsed_sigs, fn sig ->
              Crypto.blake2b_256(<<sig.vk::binary-size(96), sig.stake::64-big>>)
            end)

          tree_indices = Enum.map(indices, fn i -> nr_leaves_pow2 + i - 1 end)

          case merkle_batch_climb(tree_indices, leaf_hashes, proof_values, nr_nodes) do
            {:ok, [^root]} -> :ok
            {:ok, [other]} -> {:error, {:merkle_batch_root_mismatch, root, other}}
            {:error, reason} -> {:error, reason}
          end
        end
    end
  end

  defp strictly_increasing?([]), do: true
  defp strictly_increasing?([_]), do: true
  defp strictly_increasing?([a, b | rest]) when a < b, do: strictly_increasing?([b | rest])
  defp strictly_increasing?(_), do: false

  defp merkle_batch_climb([0], hashes, [], _nr_nodes), do: {:ok, hashes}

  defp merkle_batch_climb([0], _hashes, _leftover, _nr_nodes),
    do: {:error, :leftover_merkle_proof_values}

  defp merkle_batch_climb(indices, hashes, values, nr_nodes) do
    case merkle_batch_level(indices, hashes, values, nr_nodes, [], []) do
      {:ok, next_indices, next_hashes, rem_values} ->
        merkle_batch_climb(next_indices, next_hashes, rem_values, nr_nodes)

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp merkle_batch_level([], [], values, _nr_nodes, acc_idx, acc_h) do
    {:ok, Enum.reverse(acc_idx), Enum.reverse(acc_h), values}
  end

  defp merkle_batch_level([idx | rest_idx], [h | rest_h], values, nr_nodes, acc_idx, acc_h) do
    p = div(idx - 1, 2)

    if rem(idx, 2) == 0 do
      case values do
        [left_sib | rem_vals] ->
          merged = Crypto.blake2b_256(left_sib <> h)

          merkle_batch_level(rest_idx, rest_h, rem_vals, nr_nodes, [p | acc_idx], [merged | acc_h])

        [] ->
          {:error, :merkle_batch_proof_exhausted}
      end
    else
      sib = idx + 1

      case {rest_idx, rest_h} do
        {[^sib | tail_idx], [h2 | tail_h]} ->
          merged = Crypto.blake2b_256(h <> h2)
          merkle_batch_level(tail_idx, tail_h, values, nr_nodes, [p | acc_idx], [merged | acc_h])

        _ when sib < nr_nodes ->
          case values do
            [right_sib | rem_vals] ->
              merged = Crypto.blake2b_256(h <> right_sib)

              merkle_batch_level(rest_idx, rest_h, rem_vals, nr_nodes, [p | acc_idx], [
                merged | acc_h
              ])

            [] ->
              {:error, :merkle_batch_proof_exhausted}
          end

        _ ->
          merged = Crypto.blake2b_256(h <> Crypto.blake2b_256(<<0>>))
          merkle_batch_level(rest_idx, rest_h, values, nr_nodes, [p | acc_idx], [merged | acc_h])
      end
    end
  end

  defp verify_stm_bls_signatures(parsed_sigs, msgp) do
    with {:ok, g2_gen} <- Crypto.bls12_381_g2_uncompress(@bls_g2_generator_compressed),
         {:ok, h_msg} <- Crypto.bls12_381_g1_hash_to_group(msgp, <<>>) do
      Enum.reduce_while(parsed_sigs, :ok, fn %{sigma: sigma_c, vk: vk_c}, :ok ->
        with {:ok, sig_g1} <- Crypto.bls12_381_g1_uncompress(sigma_c),
             {:ok, vk_g2} <- Crypto.bls12_381_g2_uncompress(vk_c),
             {:ok, ml_sig} <- Crypto.bls12_381_miller_loop(sig_g1, g2_gen),
             {:ok, ml_msg} <- Crypto.bls12_381_miller_loop(h_msg, vk_g2),
             {:ok, true} <- Crypto.bls12_381_final_verify(ml_sig, ml_msg) do
          {:cont, :ok}
        else
          {:ok, false} -> {:halt, {:error, :bls_signature_invalid}}
          {:error, reason} -> {:halt, {:error, {:bls_verify_error, reason}}}
        end
      end)
    end
  end

  defp validate_manifest_paths(files) do
    Enum.reduce_while(files, :ok, fn {path, digest}, :ok ->
      cond do
        not is_binary(path) or not is_binary(digest) ->
          {:halt, {:error, :invalid_manifest_entry}}

        not plain_relative_path?(path) ->
          {:halt, {:error, {:unsafe_manifest_path, path}}}

        true ->
          {:cont, :ok}
      end
    end)
  end

  defp plain_relative_path?(path) when is_binary(path) do
    path != "" and
      not String.starts_with?(path, "/") and
      not String.contains?(path, "\\") and
      not String.contains?(path, <<0>>) and
      Enum.all?(String.split(path, "/"), fn seg -> seg != "" and seg != "." and seg != ".." end)
  end

  defp reject_unexpected_disk_files(dir, manifest_files) do
    expected = MapSet.new(Map.keys(manifest_files))

    disk_files =
      dir
      |> walk_relative_files("")
      |> Enum.reject(&(&1 == "ancillary_manifest.json"))
      |> MapSet.new()

    extras = MapSet.difference(disk_files, expected)

    if MapSet.size(extras) == 0 do
      :ok
    else
      {:error, {:unexpected_ancillary_files, MapSet.to_list(extras)}}
    end
  end

  defp walk_relative_files(root, rel) do
    full = if rel == "", do: root, else: Path.join(root, rel)

    case File.ls(full) do
      {:ok, entries} ->
        Enum.flat_map(entries, fn entry ->
          child_rel = if rel == "", do: entry, else: Path.join(rel, entry)
          child_full = Path.join(root, child_rel)

          case File.lstat(child_full) do
            {:ok, %{type: :directory}} -> walk_relative_files(root, child_rel)
            {:ok, %{type: :regular}} -> [child_rel]
            _ -> [child_rel]
          end
        end)

      {:error, _} ->
        []
    end
  end

  defp require_executable(name) do
    case System.find_executable(name) do
      nil -> {:error, {:missing_executable, name}}
      path -> {:ok, path}
    end
  end

  defp download_bounded(curl, url, dest_path, max_bytes) do
    with :ok <- validate_https_url(url) do
      port =
        Port.open({:spawn_executable, curl}, [
          :binary,
          :exit_status,
          {:args,
           [
             "-fsSL",
             "--proto",
             "=https",
             "--proto-redir",
             "=https",
             "--retry",
             "3",
             "--max-time",
             "600",
             "--max-filesize",
             Integer.to_string(max_bytes),
             "--",
             url
           ]}
        ])

      with {:ok, fd} <- :file.open(String.to_charlist(dest_path), [:write, :binary, :raw]) do
        try do
          case stream_port_to_file(port, fd, 0, max_bytes, :download) do
            :ok ->
              case File.stat(dest_path) do
                {:ok, %{size: size}} when size <= max_bytes -> :ok
                {:ok, %{size: size}} -> {:error, {:archive_exceeds_limit, size, max_bytes}}
                {:error, reason} -> {:error, reason}
              end

            {:error, _} = err ->
              err
          end
        after
          :file.close(fd)
        end
      end
    end
  end

  defp decompress_bounded(zstd, src_zst, dst_tar, max_bytes) do
    port =
      Port.open({:spawn_executable, zstd}, [
        :binary,
        :exit_status,
        {:args, ["-dc", src_zst]}
      ])

    with {:ok, fd} <- :file.open(String.to_charlist(dst_tar), [:write, :binary, :raw]) do
      try do
        stream_port_to_file(port, fd, 0, max_bytes, :zstd)
      after
        :file.close(fd)
      end
    end
  end

  defp stream_port_to_file(port, fd, written, max_bytes, mode) do
    timeout_ms = if mode == :download, do: 600_000, else: 120_000

    receive do
      {^port, {:data, chunk}} ->
        next = written + byte_size(chunk)

        if next > max_bytes do
          Port.close(port)

          if mode == :download do
            {:error, {:archive_exceeds_limit, next, max_bytes}}
          else
            {:error, {:decompressed_exceeds_limit, next, max_bytes}}
          end
        else
          :ok = :file.write(fd, chunk)
          stream_port_to_file(port, fd, next, max_bytes, mode)
        end

      {^port, {:exit_status, 0}} ->
        :ok

      {^port, {:exit_status, code}} ->
        if mode == :download do
          {:error, {:download_failed, code}}
        else
          {:error, {:zstd_failed, code}}
        end
    after
      timeout_ms ->
        Port.close(port)

        if mode == :download do
          {:error, :download_timeout}
        else
          {:error, :zstd_timeout}
        end
    end
  end

  defp inspect_tar_members(tar, archive_tar) do
    case System.cmd(tar, ["-tvf", archive_tar], stderr_to_stdout: true) do
      {listing, 0} ->
        listing
        |> String.split("\n", trim: true)
        |> Enum.reduce_while(:ok, fn line, :ok ->
          type_char = String.at(line, 0)
          parts = String.split(line, ~r/\s+/, parts: 6)
          member = List.last(parts) || ""
          cleaned = String.trim_trailing(member, "/")
          cleaned = String.trim_leading(cleaned, "./")

          cond do
            type_char not in ["-", "d"] ->
              {:halt, {:error, {:unsafe_tar_member_type, type_char, member}}}

            cleaned != "" and not plain_relative_path?(cleaned) ->
              {:halt, {:error, {:unsafe_tar_member_path, member}}}

            true ->
              {:cont, :ok}
          end
        end)

      {out, code} ->
        {:error, {:tar_list_failed, code, out}}
    end
  end

  defp extract_tar_safe(tar, archive_tar, stage_out) do
    case System.cmd(
           tar,
           ["-xf", archive_tar, "--no-same-owner", "--no-overwrite-dir", "-C", stage_out],
           stderr_to_stdout: true
         ) do
      {_out, 0} -> :ok
      {out, code} -> {:error, {:tar_extract_failed, code, out}}
    end
  end

  defp move_staged_tree(src_dir, dst_dir) do
    File.mkdir_p!(dst_dir)

    src_dir
    |> walk_relative_files("")
    |> Enum.each(fn rel ->
      src = Path.join(src_dir, rel)
      dst = Path.join(dst_dir, rel)
      File.mkdir_p!(Path.dirname(dst))
      File.cp!(src, dst)
    end)

    :ok
  end

  defp find_latest_ledger_snapshot_dir(ledger_dir) do
    case File.ls(ledger_dir) do
      {:ok, entries} ->
        entries
        |> Enum.flat_map(fn name ->
          case Integer.parse(name) do
            {slot, ""} -> [{slot, Path.join(ledger_dir, name)}]
            _ -> []
          end
        end)
        |> Enum.sort_by(&elem(&1, 0))
        |> List.last()
        |> case do
          {_slot, path} -> {:ok, path}
          nil -> {:error, :no_ledger_snapshot_found}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp mmr_root_from_leaves([]), do: ""

  defp mmr_root_from_leaves(leaves) do
    peaks =
      Enum.reduce(leaves, [], fn leaf, stack ->
        mmr_push(stack, 0, leaf)
      end)

    [{_h, right_most} | rest] = peaks

    root_bytes =
      Enum.reduce(rest, right_most, fn {_h, left_peak}, acc_right ->
        Crypto.blake2s_256(acc_right <> left_peak)
      end)

    Base.encode16(root_bytes, case: :lower)
  end

  defp mmr_push([{h, left} | rest], h, right) do
    mmr_push(rest, h + 1, Crypto.blake2s_256(left <> right))
  end

  defp mmr_push(stack, h, node), do: [{h, node} | stack]

  defp parse_immutable_file_number(name) do
    case String.split(name, ".") do
      [digits, ext] when ext in ["chunk", "primary", "secondary"] ->
        case Integer.parse(digits) do
          {n, ""} -> {:ok, n}
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp next_power_of_two(n) when n <= 1, do: 1
  defp next_power_of_two(n), do: do_next_pow2(1, n)

  defp do_next_pow2(acc, n) when acc >= n, do: acc
  defp do_next_pow2(acc, n), do: do_next_pow2(acc * 2, n)

  defp decode_json_hex(hex_str) when is_binary(hex_str) do
    with {:ok, raw} <- Base.decode16(hex_str, case: :mixed),
         {:ok, decoded} <- JSON.decode(raw) do
      {:ok, decoded}
    else
      _ -> {:error, :invalid_json_hex}
    end
  end

  defp byte_list_to_bin(list, expected_len) when is_list(list) and length(list) == expected_len do
    {:ok, :erlang.list_to_binary(list)}
  end

  defp byte_list_to_bin(_, _), do: {:error, :invalid_byte_list}

  defp decode_byte_list_array(list) when is_list(list) do
    Enum.reduce_while(list, {:ok, []}, fn item, {:ok, acc} ->
      if is_list(item) do
        {:cont, {:ok, [:erlang.list_to_binary(item) | acc]}}
      else
        {:halt, {:error, :invalid_proof_node}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      error -> error
    end
  end

  @max_json_response_bytes 16 * 1024 * 1024

  defp http_get_json(url) do
    with :ok <- validate_https_url(url),
         {:ok, curl} <- require_executable("curl") do
      port =
        Port.open({:spawn_executable, curl}, [
          :binary,
          :exit_status,
          {:args,
           [
             "-fsSL",
             "--proto",
             "=https",
             "--proto-redir",
             "=https",
             "--max-time",
             "20",
             "--max-filesize",
             Integer.to_string(@max_json_response_bytes),
             "--",
             url
           ]}
        ])

      with {:ok, body} <- stream_port_to_iodata(port, [], 0, @max_json_response_bytes) do
        JSON.decode(body)
      end
    end
  end

  defp stream_port_to_iodata(port, chunks, total, max_bytes) do
    receive do
      {^port, {:data, chunk}} ->
        next = total + byte_size(chunk)

        if next > max_bytes do
          Port.close(port)
          {:error, {:json_response_exceeds_limit, next, max_bytes}}
        else
          stream_port_to_iodata(port, [chunk | chunks], next, max_bytes)
        end

      {^port, {:exit_status, 0}} ->
        {:ok, IO.iodata_to_binary(Enum.reverse(chunks))}

      {^port, {:exit_status, code}} ->
        {:error, {:http_error, code}}
    after
      25_000 ->
        Port.close(port)
        {:error, :http_timeout}
    end
  end
end
