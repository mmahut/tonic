defmodule TonicNode.PublicGenesis do
  alias Consensus.Byron.State, as: ByronPbft
  alias Consensus.Praos.State, as: PraosState
  alias Ledger.Byron.Genesis, as: ByronGenesis
  alias Ledger.Byron.State, as: ByronState
  alias Ledger.{State, TxDecoder}
  alias TonicNode.Config

  @hardfork_eras [
    {"TestConwayHardForkAtEpoch", :conway},
    {"TestBabbageHardForkAtEpoch", :babbage},
    {"TestAlonzoHardForkAtEpoch", :alonzo},
    {"TestMaryHardForkAtEpoch", :mary},
    {"TestAllegraHardForkAtEpoch", :allegra},
    {"TestShelleyHardForkAtEpoch", :shelley}
  ]

  @spec load(Config.t()) :: {:ok, map()} | {:error, term()}
  def load(%Config{} = config) do
    cfg_json = config.config_json || %{}
    base_dir = resolve_base_dir(config)

    shelley_rel = Map.get(cfg_json, "ShelleyGenesisFile", "shelley-genesis.json")
    byron_rel = Map.get(cfg_json, "ByronGenesisFile", "byron-genesis.json")
    alonzo_rel = Map.get(cfg_json, "AlonzoGenesisFile", "alonzo-genesis.json")
    conway_rel = Map.get(cfg_json, "ConwayGenesisFile", "conway-genesis.json")

    with {:ok, shelley_raw, shelley_json} <-
           load_hashed_json(base_dir, shelley_rel, Map.get(cfg_json, "ShelleyGenesisHash")),
         {:ok, alonzo_json} <-
           load_optional_hashed_json(base_dir, alonzo_rel, Map.get(cfg_json, "AlonzoGenesisHash")),
         {:ok, conway_json} <-
           load_optional_hashed_json(base_dir, conway_rel, Map.get(cfg_json, "ConwayGenesisHash")),
         {:ok, byron_gen} <-
           load_byron(base_dir, byron_rel, Map.get(cfg_json, "ByronGenesisHash")) do
      target_ep0_era = fast_forward_epoch0_era(cfg_json)
      init_nonce = {:nonce, Crypto.blake2b_256(shelley_raw)}

      praos_state = %PraosState{
        last_slot: :origin,
        ocert_counters: %{},
        evolving_nonce: init_nonce,
        candidate_nonce: init_nonce,
        epoch_nonce: init_nonce,
        previous_epoch_nonce: :neutral,
        lab_nonce: :neutral,
        last_epoch_block_nonce: :neutral
      }

      clock = config.clock

      bundle = %{
        shelley_raw: shelley_raw,
        shelley_json: shelley_json,
        alonzo_json: alonzo_json,
        conway_json: conway_json,
        byron_epoch_slots: (byron_gen && byron_gen.epoch_slots) || 21_600,
        byron_k: (byron_gen && byron_gen.k) || 2_160
      }

      if target_ep0_era != nil or byron_gen == nil do
        initial_era = target_ep0_era || :shelley
        {:ok, byron_utxos} = convert_byron_utxos(byron_gen)

        ledger_state =
          State.from_shelley_genesis(shelley_json,
            initial_era: initial_era,
            extra_utxo: byron_utxos,
            alonzo_genesis: alonzo_json,
            conway_genesis: conway_json
          )

        utxos = ledger_state.utxo
        clean_ls = %{ledger_state | utxo: %{}}

        {:ok,
         %{
           mode: :post_byron,
           clock: clock,
           era_history: Config.build_era_history(clock),
           ledger_state: clean_ls,
           praos_state: praos_state,
           pool_distrs: %{},
           utxos: utxos,
           byron_state: nil,
           byron_pbft: nil,
           genesis_bundle: bundle
         }}
      else
        byron_state = ByronState.from_genesis(byron_gen)
        byron_pbft = ByronPbft.from_genesis(byron_gen)
        max_supply = Map.get(shelley_json, "maxLovelaceSupply", 45_000_000_000_000_000)

        placeholder_ls =
          State.new(
            era: :byron,
            epoch: 0,
            network_id: config.network_id,
            slots_per_epoch: byron_gen.epoch_slots,
            active_slot_coeff: clock.active_slot_coeff,
            max_lovelace_supply: max_supply
          )

        {:ok,
         %{
           mode: :byron,
           clock: clock,
           era_history: Config.build_era_history(clock),
           ledger_state: placeholder_ls,
           praos_state: praos_state,
           pool_distrs: %{},
           utxos: %{},
           byron_state: byron_state,
           byron_pbft: byron_pbft,
           genesis_bundle: bundle
         }}
      end
    end
  end

  defp resolve_base_dir(%Config{config_path: path}) when is_binary(path), do: Path.dirname(path)
  defp resolve_base_dir(%Config{genesis_dir: dir}) when is_binary(dir), do: dir
  defp resolve_base_dir(_), do: "."

  defp fast_forward_epoch0_era(cfg_json) do
    Enum.find_value(@hardfork_eras, fn {key, era} ->
      if Map.get(cfg_json, key) == 0, do: era
    end)
  end

  defp load_hashed_json(base_dir, rel_path, expected_hex) do
    full_path = Path.expand(rel_path, base_dir)

    with {:ok, raw} <- File.read(full_path),
         :ok <- verify_blake2b_256(raw, expected_hex, rel_path) do
      {:ok, raw, JSON.decode!(raw)}
    end
  end

  defp load_optional_hashed_json(base_dir, rel_path, expected_hex) do
    full_path = Path.expand(rel_path, base_dir)

    if File.exists?(full_path) do
      with {:ok, _raw, decoded} <- load_hashed_json(base_dir, rel_path, expected_hex) do
        {:ok, decoded}
      end
    else
      {:ok, nil}
    end
  end

  defp load_byron(base_dir, rel_path, expected_hex) do
    full_path = Path.expand(rel_path, base_dir)

    if File.exists?(full_path) do
      opts = if is_binary(expected_hex), do: [expected_hash: expected_hex], else: []
      ByronGenesis.load(full_path, opts)
    else
      {:ok, nil}
    end
  end

  defp verify_blake2b_256(_raw, nil, _label), do: :ok

  defp verify_blake2b_256(raw, expected_hex, label) when is_binary(expected_hex) do
    actual = raw |> Crypto.blake2b_256() |> Base.encode16(case: :lower)

    if actual == String.downcase(expected_hex) do
      :ok
    else
      {:error, {:genesis_hash_mismatch, label, expected_hex, actual}}
    end
  end

  defp convert_byron_utxos(nil), do: {:ok, %{}}

  defp convert_byron_utxos(%{utxo: byron_utxo}) do
    Enum.reduce_while(byron_utxo, {:ok, %{}}, fn {tx_in, %{address_raw: addr_raw, coin: coin}},
                                                 {:ok, acc} ->
      if coin <= 0 do
        {:cont, {:ok, acc}}
      else
        encoded_out = Cbor.encode({:array, [{:bytes, addr_raw}, {:uint, coin}]})

        case TxDecoder.decode_utxo_output(encoded_out) do
          {:ok, out} -> {:cont, {:ok, Map.put(acc, tx_in, out)}}
          {:error, _} = err -> {:halt, err}
        end
      end
    end)
  end
end
