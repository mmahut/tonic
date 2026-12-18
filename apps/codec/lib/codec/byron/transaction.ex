defmodule Codec.Byron.Transaction do
  alias Cbor.Annotated
  alias Codec.Conway.Helpers

  @empty_witness_hash Crypto.blake2b_256(<<0x9F, 0xFF>>)

  def decode_tx_payload(%Annotated{} = ann) do
    with {:ok, tx_aux_anns} <- Helpers.decode_array(ann),
         {:ok, txs} <- decode_tx_aux_list(tx_aux_anns, []) do
      wit_raws = Enum.map(txs, & &1.wits_raw)

      witness_hash =
        if wit_raws == [] do
          @empty_witness_hash
        else
          Crypto.blake2b_256(<<0x9F>> <> IO.iodata_to_binary(wit_raws) <> <<0xFF>>)
        end

      {:ok, %{txs: txs, witness_hash: witness_hash}}
    else
      _ -> {:error, :invalid_byron_tx_payload}
    end
  end

  defp decode_tx_aux_list([], acc), do: {:ok, Enum.reverse(acc)}

  defp decode_tx_aux_list([ann | rest], acc) do
    with {:ok, tx_aux} <- decode_tx_aux(ann) do
      decode_tx_aux_list(rest, [tx_aux | acc])
    end
  end

  def decode_tx_aux(%Annotated{raw: aux_raw} = ann) do
    with {:ok, [tx_a, wits_a]} <- Helpers.decode_array(ann),
         {:ok, tx} <- decode_tx(tx_a),
         {:ok, witnesses} <- decode_witnesses(wits_a) do
      {:ok,
       %{
         tx_id: Crypto.blake2b_256(tx_a.raw),
         tx: tx,
         witnesses: witnesses,
         tx_raw: tx_a.raw,
         wits_raw: wits_a.raw,
         raw: aux_raw,
         size: byte_size(aux_raw)
       }}
    else
      _ -> {:error, :invalid_byron_tx_aux}
    end
  end

  def decode_tx(%Annotated{} = ann) do
    with {:ok, [inputs_a, outputs_a, attrs_a]} <- Helpers.decode_array(ann),
         {:ok, inputs} <- decode_inputs(inputs_a),
         {:ok, outputs} <- decode_outputs(outputs_a),
         {:ok, _attrs} <- Helpers.decode_map(attrs_a) do
      {:ok, %{inputs: inputs, outputs: outputs, attrs_raw: attrs_a.raw}}
    else
      _ -> {:error, :invalid_byron_tx}
    end
  end

  defp decode_inputs(%Annotated{} = ann) do
    with {:ok, items} <- Helpers.decode_array(ann) do
      Helpers.map_ok(items, &decode_input/1)
    end
  end

  defp decode_input(%Annotated{} = ann) do
    with {:ok, [tag_a, payload_a]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_a) do
      case {tag, payload_a.term} do
        {0, {:tag, 24, %Annotated{term: {:bytes, inner_bytes}}}} ->
          with {:ok, inner_a} <- Cbor.decode(inner_bytes),
               {:ok, [txid_a, idx_a]} <- Helpers.decode_array(inner_a),
               {:ok, txid} <- Helpers.decode_fixed_bytes(txid_a, 32),
               {:ok, idx} <- Helpers.decode_uint_range(idx_a, 0, Helpers.max_uint32()) do
            {:ok, {:utxo, txid, idx}}
          else
            _ -> {:error, :invalid_byron_tx_in}
          end

        _ ->
          {:error, :unsupported_byron_tx_in}
      end
    end
  end

  defp decode_outputs(%Annotated{} = ann) do
    with {:ok, items} <- Helpers.decode_array(ann) do
      Helpers.map_ok(items, &decode_output/1)
    end
  end

  defp decode_output(%Annotated{} = ann) do
    with {:ok, [addr_a, coin_a]} <- Helpers.decode_array(ann),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, %{address_raw: addr_a.raw, coin: coin}}
    else
      _ -> {:error, :invalid_byron_tx_out}
    end
  end

  defp decode_witnesses(%Annotated{} = ann) do
    with {:ok, items} <- Helpers.decode_array(ann) do
      Helpers.map_ok(items, &decode_witness/1)
    end
  end

  defp decode_witness(%Annotated{} = ann) do
    with {:ok, [tag_a, payload_a]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_a),
         %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, inner_bytes}}}} <- payload_a,
         {:ok, inner_a} <- Cbor.decode(inner_bytes) do
      case tag do
        0 ->
          with {:ok, [pk_a, sig_a]} <- Helpers.decode_array(inner_a),
               {:ok, pk} <- Helpers.decode_fixed_bytes(pk_a, 64),
               {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
            {:ok, {:pk_witness, pk, sig}}
          else
            _ -> {:error, :invalid_byron_pk_witness}
          end

        2 ->
          with {:ok, [vk_a, sig_a]} <- Helpers.decode_array(inner_a),
               {:ok, vk} <- Helpers.decode_fixed_bytes(vk_a, 32),
               {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
            {:ok, {:redeem_witness, vk, sig}}
          else
            _ -> {:error, :invalid_byron_redeem_witness}
          end

        other ->
          {:ok, {:unknown_witness, other, inner_bytes}}
      end
    else
      _ -> {:error, :invalid_byron_witness}
    end
  end
end
