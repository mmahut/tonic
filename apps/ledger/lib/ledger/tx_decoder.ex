defmodule Ledger.TxDecoder do
  alias Cbor.Annotated
  alias Codec.Conway.{Address, Certificates, Helpers, Metadata, Transaction}
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Ledger.Value

  @spec decode_tx(binary(), keyword()) :: {:ok, map()} | {:error, term()}
  def decode_tx(raw, opts \\ []) when is_binary(raw) do
    era = Keyword.get(opts, :era, :conway)
    mode = Keyword.get(opts, :mode, :any)
    body_opts = if era == :dijkstra, do: [era: :dijkstra, allow_indefinite: true], else: []

    case Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: Cbor.tx_max_nodes()) do
      {:ok, %Annotated{term: {arr_kind, [body_a, wits_a, third_a, fourth_a]}} = ann}
      when arr_kind in [:array, :array_indef] ->
        cond do
          era == :dijkstra and third_a.term == {:simple, 20} ->
            {:error, :invalid_transaction}

          era == :dijkstra and third_a.term == {:simple, 21} ->
            decode_three_elem_tx(body_a, wits_a, fourth_a, body_opts, raw)

          third_a.term in [{:simple, 20}, {:simple, 21}] ->
            with {:ok, tx} <- Transaction.decode_transaction(ann) do
              aux_raw = if tx.auxiliary_data == nil, do: nil, else: fourth_a.raw

              {:ok,
               build_tx_from_parts(
                 tx.body,
                 body_a,
                 tx.witness_set,
                 wits_a,
                 tx.is_valid,
                 tx.auxiliary_data,
                 aux_raw,
                 raw
               )}
            end

          era == :dijkstra and mode != :mempool and fourth_a.term in [{:simple, 20}, {:simple, 21}] ->
            with {:ok, tx} <- DijkstraBlock.decode_tx(ann) do
              {:ok,
               build_tx_from_parts(
                 tx.body,
                 body_a,
                 tx.witness_set,
                 wits_a,
                 tx.is_valid,
                 tx.auxiliary_data,
                 tx.aux_raw,
                 raw
               )}
            end

          true ->
            {:error, :invalid_transaction}
        end

      {:ok, %Annotated{term: {arr_kind, [body_a, wits_a, aux_a]}}}
      when arr_kind in [:array, :array_indef] ->
        decode_three_elem_tx(body_a, wits_a, aux_a, body_opts, raw)

      {:ok, _} ->
        {:error, :invalid_transaction}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp decode_three_elem_tx(body_a, wits_a, aux_a, opts, raw) do
    aux_mode = if Keyword.get(opts, :era) == :dijkstra, do: :dijkstra, else: :conway_strict

    with {:ok, body} <- Transaction.decode_transaction_body(body_a, opts),
         {:ok, wits} <- Transaction.decode_transaction_witness_set(wits_a, opts),
         {:ok, aux} <-
           Helpers.decode_nullable(aux_a, &Metadata.decode_auxiliary_data(&1, aux_mode)) do
      aux_raw = if aux == nil, do: nil, else: aux_a.raw

      {:ok,
       build_tx_from_parts(
         body,
         body_a,
         wits,
         wits_a,
         true,
         aux,
         aux_raw,
         raw
       )}
    else
      _ -> {:error, :invalid_transaction}
    end
  end

  @spec build_tx_from_parts(
          map(),
          Annotated.t(),
          map(),
          Annotated.t(),
          boolean(),
          term(),
          binary() | nil,
          binary() | nil
        ) ::
          map()
  def build_tx_from_parts(body, body_a, wits, wits_a, is_valid, aux_data, aux_raw, raw \\ nil) do
    {:ok, body_fields} = extract_uint_map(body_a)
    {:ok, wits_fields} = extract_uint_map(wits_a)
    tx_id = Crypto.blake2b_256(body.raw)
    datums_raw = map_field_raw(wits_fields, 4)
    redeemers_raw = map_field_raw(wits_fields, 5)
    outputs_anns = list_items(Map.get(body_fields, 1))

    outputs =
      Enum.zip(body.outputs, outputs_anns)
      |> Enum.map(fn {out, out_ann} -> normalize_output(out, out_ann) end)

    coll_return =
      case {body.collateral_return, Map.get(body_fields, 16)} do
        {nil, _} -> nil
        {out, out_ann} -> normalize_output(out, out_ann)
      end

    sub_txs_norm =
      body
      |> Map.get(:sub_transactions)
      |> unwrap_set()
      |> Enum.map(fn sub ->
        build_tx_from_parts(
          sub.body,
          sub.body_ann,
          sub.witness_set,
          sub.wits_ann,
          true,
          sub.auxiliary_data,
          sub.aux_raw,
          sub.raw
        )
      end)

    %{
      tx_id: tx_id,
      raw: raw,
      body:
        Map.merge(body, %{
          outputs_norm: outputs,
          collateral_return_norm: coll_return,
          sub_transactions_norm: sub_txs_norm
        }),
      witness_set:
        Map.merge(wits, %{
          datums_raw: datums_raw,
          redeemers_raw: redeemers_raw
        }),
      is_valid: is_valid,
      auxiliary_data: aux_data,
      aux_raw: aux_raw
    }
  end

  @spec all_referenced_tx_ins(map()) :: [{<<_::256>>, non_neg_integer()}]
  def all_referenced_tx_ins(tx) do
    top_ins =
      unwrap_set(tx.body.inputs) ++
        unwrap_set(tx.body.reference_inputs) ++
        unwrap_set(tx.body.collateral)

    sub_ins =
      tx.body
      |> Map.get(:sub_transactions_norm, [])
      |> Enum.flat_map(fn sub ->
        unwrap_set(sub.body.inputs) ++ unwrap_set(sub.body.reference_inputs)
      end)

    top_ins ++ sub_ins
  end

  @spec decode_utxo_input(binary()) :: {:ok, {<<_::256>>, non_neg_integer()}} | {:error, term()}
  def decode_utxo_input(raw) when is_binary(raw) do
    with {:ok, ann} <- Cbor.decode(raw) do
      Transaction.decode_transaction_input(ann)
    end
  end

  @spec decode_utxo_output(binary(), keyword()) :: {:ok, map()} | {:error, term()}
  def decode_utxo_output(raw, opts \\ []) when is_binary(raw) do
    era = Keyword.get(opts, :era, :conway)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth()),
         {:ok, out} <- Transaction.decode_transaction_output(ann, era) do
      {:ok, normalize_output(out, ann)}
    end
  end

  @spec decode_credential(binary()) :: {:ok, {0 | 1, <<_::224>>}} | {:error, term()}
  def decode_credential(raw) when is_binary(raw) do
    with {:ok, ann} <- Cbor.decode(raw) do
      Certificates.decode_credential(ann)
    end
  end

  @spec decode_drep(binary()) :: {:ok, term()} | {:error, term()}
  def decode_drep(raw) when is_binary(raw) do
    with {:ok, ann} <- Cbor.decode(raw) do
      Codec.Conway.Governance.decode_drep(ann)
    end
  end

  @spec script_hash({atom(), term()}) :: <<_::224>>
  def script_hash({:native, %{raw: raw}}), do: Crypto.blake2b_224(<<0>> <> raw)
  def script_hash({:plutus_v1, bytes}), do: Crypto.blake2b_224(<<1>> <> bytes)
  def script_hash({:plutus_v2, bytes}), do: Crypto.blake2b_224(<<2>> <> bytes)
  def script_hash({:plutus_v3, bytes}), do: Crypto.blake2b_224(<<3>> <> bytes)
  def script_hash({:plutus_v4, bytes}), do: Crypto.blake2b_224(<<4>> <> bytes)

  @spec parse_address(term()) :: map()
  def parse_address({:byron, raw, _canonical}) do
    {root, attrs_size, net_id} = parse_byron_details(raw)

    %{
      type: :byron,
      network_id: net_id,
      payment_cred: {:byron, root},
      stake_cred: nil,
      byron_attrs_size: attrs_size,
      raw: raw
    }
  end

  def parse_address(<<header::4, net::4, rest::binary>> = raw) do
    cond do
      header in 0..3 ->
        <<pay::binary-size(28), stake::binary-size(28), _::binary>> = rest
        pay_tag = if Bitwise.band(header, 1) == 0, do: 0, else: 1
        stake_tag = if Bitwise.band(header, 2) == 0, do: 0, else: 1

        %{
          type: :base,
          network_id: net,
          payment_cred: {pay_tag, pay},
          stake_cred: {stake_tag, stake},
          byron_attrs_size: 0,
          raw: raw
        }

      header in 4..5 ->
        <<pay::binary-size(28), ptr::binary>> = rest
        pay_tag = if header == 4, do: 0, else: 1
        pointer = decode_pointer(ptr)

        %{
          type: :pointer,
          network_id: net,
          payment_cred: {pay_tag, pay},
          stake_cred: nil,
          pointer: pointer,
          byron_attrs_size: 0,
          raw: raw
        }

      header in 6..7 ->
        <<pay::binary-size(28), _::binary>> = rest
        pay_tag = if header == 6, do: 0, else: 1

        %{
          type: :enterprise,
          network_id: net,
          payment_cred: {pay_tag, pay},
          stake_cred: nil,
          byron_attrs_size: 0,
          raw: raw
        }

      header in [14, 15] ->
        <<cred::binary-size(28)>> = rest
        cred_tag = if header == 14, do: 0, else: 1

        %{
          type: :reward,
          network_id: net,
          payment_cred: nil,
          stake_cred: {cred_tag, cred},
          byron_attrs_size: 0,
          raw: raw
        }

      true ->
        %{
          type: :unknown,
          network_id: net,
          payment_cred: nil,
          stake_cred: nil,
          byron_attrs_size: 0,
          raw: raw
        }
    end
  end

  @spec parse_reward_account(binary()) :: {non_neg_integer(), {0 | 1, <<_::224>>}}
  def parse_reward_account(<<header::4, net::4, cred::binary-size(28)>>) do
    tag = if header == 14, do: 0, else: 1
    {net, {tag, cred}}
  end

  @spec bootstrap_address_root(binary(), binary(), binary()) :: <<_::224>>
  def bootstrap_address_root(vkey, chain_code, attrs_raw)
      when byte_size(vkey) == 32 and is_binary(chain_code) and is_binary(attrs_raw) do
    addr_root_cbor = <<0x83, 0x00, 0x82, 0x00, 0x58, 0x40>> <> vkey <> chain_code <> attrs_raw
    Crypto.blake2b_224(Crypto.sha3_256(addr_root_cbor))
  end

  @spec unwrap_set(nil | {boolean(), list()} | list()) :: list()
  def unwrap_set(nil), do: []
  def unwrap_set({_tagged, list}) when is_list(list), do: list
  def unwrap_set(list) when is_list(list), do: list

  @spec normalize_redeemers(nil | map()) :: [
          {{non_neg_integer(), non_neg_integer()},
           {map(), {non_neg_integer(), non_neg_integer()}}}
        ]
  def normalize_redeemers(nil), do: []

  def normalize_redeemers(%{format: :map, entries: entries}) do
    entries
  end

  def normalize_redeemers(%{format: :array, entries: entries}) do
    Enum.map(entries, fn r -> {{r.tag, r.index}, {r.data, r.ex_units}} end)
  end

  defp normalize_output({:alonzo, out}, ann) do
    val_raw = extract_output_value_raw(ann, :alonzo)
    datum = if out.datum_hash, do: {:hash, out.datum_hash}, else: nil
    val = decode_codec_value(out.value)

    %{
      format: :alonzo,
      address: out.address,
      address_info: parse_address(out.address),
      address_raw: Address.raw_bytes(out.address),
      value: val,
      value_raw: val_raw,
      datum: datum,
      script_ref: nil,
      raw: ann.raw
    }
  end

  defp normalize_output({:babbage, out}, ann) do
    val_raw = extract_output_value_raw(ann, :babbage)
    val = decode_codec_value(out.value)

    %{
      format: :babbage,
      address: out.address,
      address_info: parse_address(out.address),
      address_raw: Address.raw_bytes(out.address),
      value: val,
      value_raw: val_raw,
      datum: out.datum,
      script_ref: out.script_ref,
      raw: ann.raw
    }
  end

  defp decode_codec_value({:coin, c}), do: Value.from_coin(c)

  defp decode_codec_value({:value, c, ma_list}) do
    ma =
      Map.new(ma_list, fn {pol, assets} ->
        {pol, Map.new(assets)}
      end)

    %{coin: c, multiasset: ma}
  end

  defp extract_output_value_raw(%Annotated{term: {k, [_addr_a, val_a | _]}}, :alonzo)
       when k in [:array, :array_indef] do
    val_a.raw
  end

  defp extract_output_value_raw(%Annotated{} = ann, :babbage) do
    case extract_uint_map(ann) do
      {:ok, fields} -> map_field_raw(fields, 1) || <<0>>
      _ -> <<0>>
    end
  end

  defp extract_output_value_raw(_, _), do: <<0>>

  defp parse_byron_details(raw) do
    with {:ok, %Annotated{term: {:array, [%Annotated{term: {:tag, 24, p_a}}, crc_a]}}} <-
           Cbor.decode(raw),
         {:bytes, payload} <- p_a.term,
         {:uint, crc} <- crc_a.term,
         true <- :erlang.crc32(payload) == crc,
         {:ok, %Annotated{term: {:array, [root_a, attrs_a, _type_a]}}} <- Cbor.decode(payload),
         {:bytes, root} when byte_size(root) == 28 <- root_a.term do
      net_id = extract_byron_network_id(attrs_a)
      attrs_size = compute_byron_attrs_size(attrs_a)
      {root, attrs_size, net_id}
    else
      _ -> {<<0::224>>, 0, 1}
    end
  end

  defp compute_byron_attrs_size(%Annotated{term: {k, entries}}) when k in [:map, :map_indef] do
    Enum.reduce(entries, 0, fn
      {%Annotated{term: {:uint, 1}}, %Annotated{term: {:bytes, hd_cbor}}}, acc ->
        case Cbor.decode(hd_cbor) do
          {:ok, %Annotated{term: {:bytes, inner}}} -> acc + byte_size(inner)
          _ -> acc + byte_size(hd_cbor)
        end

      {%Annotated{term: {:uint, 2}}, _val_a}, acc ->
        acc

      {_key_a, %Annotated{term: {:bytes, val_bytes}}}, acc ->
        acc + byte_size(val_bytes)

      {_key_a, %Annotated{term: {:bytes_indef, chunks}}}, acc ->
        acc + IO.iodata_length(chunks)

      {_key_a, %Annotated{raw: val_raw}}, acc ->
        acc + byte_size(val_raw)
    end)
  end

  defp compute_byron_attrs_size(_), do: 0

  defp extract_byron_network_id(%Annotated{term: {k, entries}}) when k in [:map, :map_indef] do
    has_magic =
      Enum.any?(entries, fn
        {%Annotated{term: {:uint, 2}}, _} -> true
        _ -> false
      end)

    if has_magic, do: 0, else: 1
  end

  defp extract_byron_network_id(_), do: 1

  defp extract_uint_map(%Annotated{term: {k, entries}}) when k in [:map, :map_indef] do
    map =
      Enum.reduce(entries, %{}, fn
        {%Annotated{term: {:uint, key}}, val_a}, acc -> Map.put(acc, key, val_a)
        _, acc -> acc
      end)

    {:ok, map}
  end

  defp extract_uint_map(_), do: {:error, :expected_map}

  defp map_field_raw(fields, key) do
    case Map.get(fields, key) do
      %Annotated{raw: raw} -> raw
      _ -> nil
    end
  end

  defp decode_pointer(bin) do
    with {:ok, slot, rest1} <- decode_varuint(bin, 0),
         {:ok, tx_ix, rest2} <- decode_varuint(rest1, 0),
         {:ok, cert_ix, _} <- decode_varuint(rest2, 0) do
      {slot, tx_ix, cert_ix}
    else
      _ -> {0, 0, 0}
    end
  end

  defp decode_varuint(<<1::1, low::7, rest::binary>>, acc) do
    decode_varuint(rest, Bitwise.bsl(acc, 7) + low)
  end

  defp decode_varuint(<<0::1, low::7, rest::binary>>, acc) do
    {:ok, Bitwise.bsl(acc, 7) + low, rest}
  end

  defp decode_varuint(_, _acc), do: :error

  defp list_items(%Annotated{term: {k, items}}) when k in [:array, :array_indef], do: items
  defp list_items(_), do: []
end
