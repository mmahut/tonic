defmodule Ledger.Byron.Genesis do
  alias Codec.Byron.Address

  def canonical_json(term) do
    term
    |> encode_canonical_iodata()
    |> IO.iodata_to_binary()
  end

  def genesis_hash(raw) when is_binary(raw) do
    raw |> :json.decode() |> canonical_json() |> Crypto.blake2b_256()
  end

  def genesis_hash(term) when is_map(term) do
    term |> canonical_json() |> Crypto.blake2b_256()
  end

  def load(path, opts \\ []) when is_binary(path) and is_list(opts) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- safe_json_decode(raw),
         hash = genesis_hash(decoded),
         :ok <- check_expected_hash(hash, Keyword.get(opts, :expected_hash)),
         {:ok, protocol_consts} <- parse_protocol_consts(decoded),
         {:ok, start_time} <- parse_int(Map.get(decoded, "startTime"), :invalid_start_time),
         {:ok, bvd} <- parse_bvd(Map.get(decoded, "blockVersionData")),
         {:ok, boot_stakeholders} <- parse_boot_stakeholders(Map.get(decoded, "bootStakeholders")),
         {:ok, heavy_delegations} <-
           parse_heavy_delegations(
             Map.get(decoded, "heavyDelegation"),
             protocol_consts.protocol_magic
           ),
         {:ok, non_avvm_utxo} <- parse_non_avvm_balances(Map.get(decoded, "nonAvvmBalances", %{})),
         {:ok, avvm_utxo} <-
           parse_avvm_distr(
             Map.get(decoded, "avvmDistr", %{}),
             protocol_consts.protocol_magic
           ) do
      utxo = Map.merge(non_avvm_utxo, avvm_utxo)

      {:ok,
       %{
         genesis_hash: hash,
         k: protocol_consts.k,
         epoch_slots: protocol_consts.k * 10,
         protocol_magic: protocol_consts.protocol_magic,
         start_time: start_time,
         bvd: bvd,
         boot_stakeholders: boot_stakeholders,
         heavy_delegations: heavy_delegations,
         utxo: utxo
       }}
    end
  end

  defp safe_json_decode(raw) do
    {:ok, :json.decode(raw)}
  rescue
    _ -> {:error, :invalid_json}
  end

  defp check_expected_hash(_hash, nil), do: :ok

  defp check_expected_hash(hash, expected) when is_binary(expected) and byte_size(expected) == 32 do
    if hash == expected, do: :ok, else: {:error, {:genesis_hash_mismatch, hash, expected}}
  end

  defp check_expected_hash(hash, expected_hex) when is_binary(expected_hex) do
    case Base.decode16(expected_hex, case: :mixed) do
      {:ok, expected} when byte_size(expected) == 32 -> check_expected_hash(hash, expected)
      _ -> {:error, :invalid_expected_hash}
    end
  end

  defp parse_protocol_consts(%{"protocolConsts" => %{"k" => k_raw, "protocolMagic" => pm_raw}}) do
    with {:ok, k} <- parse_pos_int(k_raw, :invalid_k),
         {:ok, pm} <- parse_int(pm_raw, :invalid_protocol_magic) do
      {:ok, %{k: k, protocol_magic: pm}}
    end
  end

  defp parse_protocol_consts(_), do: {:error, :missing_protocol_consts}

  defp parse_bvd(bvd) when is_map(bvd) do
    with {:ok, script_version} <-
           parse_int(Map.get(bvd, "scriptVersion", 0), :invalid_script_version),
         {:ok, slot_duration} <-
           parse_int(Map.get(bvd, "slotDuration"), :invalid_slot_duration),
         {:ok, max_block_size} <-
           parse_int(Map.get(bvd, "maxBlockSize"), :invalid_max_block_size),
         {:ok, max_header_size} <-
           parse_int(Map.get(bvd, "maxHeaderSize"), :invalid_max_header_size),
         {:ok, max_tx_size} <- parse_int(Map.get(bvd, "maxTxSize"), :invalid_max_tx_size),
         {:ok, max_proposal_size} <-
           parse_int(Map.get(bvd, "maxProposalSize"), :invalid_max_proposal_size),
         {:ok, mpc_thd} <- parse_int(Map.get(bvd, "mpcThd"), :invalid_mpc_thd),
         {:ok, heavy_del_thd} <- parse_int(Map.get(bvd, "heavyDelThd"), :invalid_heavy_del_thd),
         {:ok, update_vote_thd} <-
           parse_int(Map.get(bvd, "updateVoteThd"), :invalid_update_vote_thd),
         {:ok, update_proposal_thd} <-
           parse_int(Map.get(bvd, "updateProposalThd"), :invalid_update_proposal_thd),
         {:ok, update_implicit} <-
           parse_int(Map.get(bvd, "updateImplicit"), :invalid_update_implicit),
         {:ok, softfork_rule} <- parse_softfork_rule(Map.get(bvd, "softforkRule")),
         {:ok, tx_fee_policy} <- parse_tx_fee_policy(Map.get(bvd, "txFeePolicy")),
         {:ok, unlock_stake_epoch} <-
           parse_int(Map.get(bvd, "unlockStakeEpoch"), :invalid_unlock_stake_epoch) do
      {:ok,
       %{
         script_version: script_version,
         slot_duration: slot_duration,
         max_block_size: max_block_size,
         max_header_size: max_header_size,
         max_tx_size: max_tx_size,
         max_proposal_size: max_proposal_size,
         mpc_thd: mpc_thd,
         heavy_del_thd: heavy_del_thd,
         update_vote_thd: update_vote_thd,
         update_proposal_thd: update_proposal_thd,
         update_implicit: update_implicit,
         softfork_rule: softfork_rule,
         tx_fee_policy: tx_fee_policy,
         unlock_stake_epoch: unlock_stake_epoch
       }}
    end
  end

  defp parse_bvd(_), do: {:error, :missing_block_version_data}

  defp parse_softfork_rule(%{"initThd" => i, "minThd" => m, "thdDecrement" => d}) do
    with {:ok, init_thd} <- parse_int(i, :invalid_softfork_rule),
         {:ok, min_thd} <- parse_int(m, :invalid_softfork_rule),
         {:ok, thd_dec} <- parse_int(d, :invalid_softfork_rule) do
      {:ok, %{init_thd: init_thd, min_thd: min_thd, thd_decrement: thd_dec}}
    end
  end

  defp parse_softfork_rule(_), do: {:error, :invalid_softfork_rule}

  defp parse_tx_fee_policy(%{"summand" => s, "multiplier" => m}) do
    with {:ok, summand} <- parse_int(s, :invalid_tx_fee_policy),
         {:ok, multiplier} <- parse_int(m, :invalid_tx_fee_policy) do
      {:ok, %{summand: summand, multiplier: multiplier}}
    end
  end

  defp parse_tx_fee_policy(_), do: {:error, :invalid_tx_fee_policy}

  defp parse_boot_stakeholders(bs) when is_map(bs) do
    Enum.reduce_while(bs, {:ok, %{}}, fn {hex_key, weight}, {:ok, acc} ->
      with {:ok, kh} <- Base.decode16(hex_key, case: :mixed),
           true <- byte_size(kh) == 28,
           {:ok, w} <- parse_int(weight, :invalid_boot_stakeholder_weight) do
        {:cont, {:ok, Map.put(acc, kh, w)}}
      else
        _ -> {:halt, {:error, :invalid_boot_stakeholders}}
      end
    end)
  end

  defp parse_boot_stakeholders(_), do: {:error, :invalid_boot_stakeholders}

  defp parse_heavy_delegations(hd_map, pm) when is_map(hd_map) do
    pm_raw = Cbor.encode({:uint, pm})

    Enum.reduce_while(hd_map, {:ok, %{}}, fn {hex_key, entry}, {:ok, acc} ->
      with {:ok, kh} <- Base.decode16(hex_key, case: :mixed),
           true <- byte_size(kh) == 28,
           {:ok, omega} <- parse_int(Map.get(entry, "omega"), :invalid_delegation_omega),
           {:ok, issuer_pk} <- Base.decode64(Map.get(entry, "issuerPk", "")),
           {:ok, delegate_pk} <- Base.decode64(Map.get(entry, "delegatePk", "")),
           {:ok, cert} <- Base.decode16(Map.get(entry, "cert", ""), case: :mixed),
           true <- byte_size(issuer_pk) == 64 and byte_size(delegate_pk) == 64,
           true <- byte_size(cert) == 64,
           true <- Address.key_hash(issuer_pk) == kh,
           omega_raw = Cbor.encode({:uint, omega}),
           msg = <<0x0A>> <> pm_raw <> Cbor.encode({:bytes, "00" <> delegate_pk <> omega_raw}),
           true <- Crypto.ed25519_verify_byron(issuer_pk, msg, cert) do
        {:cont,
         {:ok,
          Map.put(acc, kh, %{
            omega: omega,
            issuer_pk: issuer_pk,
            issuer_hash: kh,
            delegate_pk: delegate_pk,
            delegate_hash: Address.key_hash(delegate_pk),
            cert: cert
          })}}
      else
        _ -> {:halt, {:error, {:invalid_heavy_delegation, hex_key}}}
      end
    end)
  end

  defp parse_heavy_delegations(_, _), do: {:error, :invalid_heavy_delegations}

  defp parse_non_avvm_balances(balances) when is_map(balances) do
    Enum.reduce_while(balances, {:ok, %{}}, fn {addr_str, coin_raw}, {:ok, acc} ->
      with {:ok, addr_raw} <- Address.base58_decode(addr_str),
           {:ok, _decoded} <- Address.decode(addr_raw),
           {:ok, coin} <- parse_int(coin_raw, :invalid_non_avvm_coin) do
        tx_in = {Crypto.blake2b_256(addr_raw), 0}
        {:cont, {:ok, Map.put(acc, tx_in, %{address_raw: addr_raw, coin: coin})}}
      else
        _ -> {:halt, {:error, {:invalid_non_avvm_balance, addr_str}}}
      end
    end)
  end

  defp parse_avvm_distr(avvm, pm) when is_map(avvm) do
    Enum.reduce_while(avvm, {:ok, %{}}, fn {vk_b64url, coin_raw}, {:ok, acc} ->
      with {:ok, vk} <- decode_base64url(vk_b64url),
           true <- byte_size(vk) == 32,
           {:ok, coin} <- parse_int(coin_raw, :invalid_avvm_coin) do
        addr_raw = Address.redeem_address(vk, pm)
        tx_in = {Crypto.blake2b_256(addr_raw), 0}
        {:cont, {:ok, Map.put(acc, tx_in, %{address_raw: addr_raw, coin: coin})}}
      else
        _ -> {:halt, {:error, {:invalid_avvm_entry, vk_b64url}}}
      end
    end)
  end

  defp decode_base64url(str) when is_binary(str) do
    padded =
      case rem(byte_size(str), 4) do
        0 -> str
        2 -> str <> "=="
        3 -> str <> "="
        _ -> str
      end

    Base.url_decode64(padded)
  end

  defp parse_pos_int(v, err) do
    with {:ok, n} <- parse_int(v, err) do
      if n > 0, do: {:ok, n}, else: {:error, err}
    end
  end

  defp parse_int(v, _err) when is_integer(v) and v >= 0, do: {:ok, v}

  defp parse_int(v, err) when is_binary(v) do
    case Integer.parse(v) do
      {n, ""} when n >= 0 -> {:ok, n}
      _ -> {:error, err}
    end
  end

  defp parse_int(_, err), do: {:error, err}

  defp encode_canonical_iodata(map) when is_map(map) do
    inner =
      map
      |> Map.to_list()
      |> Enum.sort_by(fn {k, _} -> k end)
      |> Enum.map(fn {k, v} -> [:json.encode(k), ?:, encode_canonical_iodata(v)] end)
      |> Enum.intersperse(?,)

    [?{, inner, ?}]
  end

  defp encode_canonical_iodata(list) when is_list(list) do
    [?[, list |> Enum.map(&encode_canonical_iodata/1) |> Enum.intersperse(?,), ?]]
  end

  defp encode_canonical_iodata(other), do: :json.encode(other)
end
