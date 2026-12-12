defmodule Network.Protocol.TxSubmission2 do
  alias Cbor.Annotated

  @protocol_id 4
  @small_msg_limit 65_535
  @large_msg_limit 2_500_000
  @short_wait_ms 10_000
  @max_unacked_v1 10
  @max_tx_size 65_540
  @max_size_discrepancy 32
  @conway_era_idx 6

  def protocol_id, do: @protocol_id
  def small_msg_limit, do: @small_msg_limit
  def large_msg_limit, do: @large_msg_limit
  def short_wait_ms, do: @short_wait_ms
  def max_unacked_v1, do: @max_unacked_v1
  def max_tx_size, do: @max_tx_size
  def max_size_discrepancy, do: @max_size_discrepancy
  def conway_era_idx, do: @conway_era_idx

  def encode_request_tx_ids(blocking, ack_count, req_count)
      when is_boolean(blocking) and is_integer(ack_count) and ack_count >= 0 and
             ack_count <= 65_535 and is_integer(req_count) and req_count >= 0 and
             req_count <= 65_535 do
    Cbor.encode({:array, [{:uint, 0}, blocking, {:uint, ack_count}, {:uint, req_count}]})
  end

  def encode_reply_tx_ids(entries) when is_list(entries) do
    encoded =
      Enum.map(entries, fn {era_idx, tx_id, wire_size} ->
        {:array, [encode_tx_id_term(era_idx, tx_id), {:uint, wire_size}]}
      end)

    Cbor.encode({:array, [{:uint, 1}, {:array_indef, encoded}]})
  end

  def encode_request_txs(tx_ids) when is_list(tx_ids) do
    encoded =
      Enum.map(tx_ids, fn {era_idx, tx_id} ->
        encode_tx_id_term(era_idx, tx_id)
      end)

    Cbor.encode({:array, [{:uint, 2}, {:array_indef, encoded}]})
  end

  def encode_reply_txs(txs) when is_list(txs) do
    encoded =
      Enum.map(txs, fn {era_idx, raw_tx} ->
        {:array, [{:uint, era_idx}, {:tag, 24, {:bytes, raw_tx}}]}
      end)

    Cbor.encode({:array, [{:uint, 3}, {:array_indef, encoded}]})
  end

  def encode_done, do: Cbor.encode({:array, [{:uint, 4}]})
  def encode_init, do: Cbor.encode({:array, [{:uint, 6}]})

  def encode_tx_id_term(era_idx, tx_id)
      when is_integer(era_idx) and era_idx >= 0 and is_binary(tx_id) and byte_size(tx_id) == 32 do
    {:array, [{:uint, era_idx}, {:bytes, tx_id}]}
  end

  def tx_wire_size(raw_tx, era_idx \\ @conway_era_idx)
      when is_binary(raw_tx) and is_integer(era_idx) do
    byte_size(Cbor.encode({:array, [{:uint, era_idx}, {:tag, 24, {:bytes, raw_tx}}]}))
  end

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             blocking_ann,
             %Annotated{term: {:uint, ack_count}},
             %Annotated{term: {:uint, req_count}}
           ]}
      })
      when ack_count <= 65_535 and req_count <= 65_535 do
    with {:ok, blocking} <- decode_bool(blocking_ann) do
      {:ok, {:request_tx_ids, blocking, ack_count, req_count}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 1}}, %Annotated{term: {:array_indef, items}}]}
      }) do
    parsed =
      Enum.reduce_while(items, {:ok, []}, fn
        %Annotated{
          term: {:array, [tx_id_ann, %Annotated{term: {:uint, wire_size}}]}
        },
        {:ok, acc}
        when wire_size <= 4_294_967_295 ->
          case decode_tx_id(tx_id_ann) do
            {:ok, {era_idx, tx_id}} -> {:cont, {:ok, [{era_idx, tx_id, wire_size} | acc]}}
            {:error, _} = err -> {:halt, err}
          end

        _, _ ->
          {:halt, {:error, :invalid_tx_id_size_pair}}
      end)

    case parsed do
      {:ok, list} -> {:ok, {:reply_tx_ids, Enum.reverse(list)}}
      err -> err
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 2}}, %Annotated{term: {:array_indef, items}}]}
      }) do
    parsed =
      Enum.reduce_while(items, {:ok, []}, fn item_ann, {:ok, acc} ->
        case decode_tx_id(item_ann) do
          {:ok, tx_ref} -> {:cont, {:ok, [tx_ref | acc]}}
          {:error, _} = err -> {:halt, err}
        end
      end)

    case parsed do
      {:ok, list} -> {:ok, {:request_txs, Enum.reverse(list)}}
      err -> err
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 3}}, %Annotated{term: {:array_indef, items}}]}
      }) do
    parsed =
      Enum.reduce_while(items, {:ok, []}, fn item_ann, {:ok, acc} ->
        case decode_gen_tx(item_ann) do
          {:ok, gen_tx} -> {:cont, {:ok, [gen_tx | acc]}}
          {:error, _} = err -> {:halt, err}
        end
      end)

    case parsed do
      {:ok, list} -> {:ok, {:reply_txs, Enum.reverse(list)}}
      err -> err
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 4}}]}}) do
    {:ok, :done}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 6}}]}}) do
    {:ok, :init}
  end

  def decode_message(_), do: {:error, :invalid_tx_submission2_message}

  def decode_tx_id(%Annotated{
        term: {:array, [%Annotated{term: {:uint, era_idx}}, %Annotated{term: {:bytes, tx_id}}]}
      })
      when byte_size(tx_id) == 32 do
    {:ok, {era_idx, tx_id}}
  end

  def decode_tx_id(_), do: {:error, :invalid_gen_tx_id}

  def decode_gen_tx(%Annotated{
        raw: wire_raw,
        term:
          {:array,
           [
             %Annotated{term: {:uint, era_idx}},
             %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_tx}}}}
           ]}
      }) do
    {:ok, %{era_idx: era_idx, raw_tx: raw_tx, wire_size: byte_size(wire_raw)}}
  end

  def decode_gen_tx(_), do: {:error, :invalid_gen_tx}

  def transition(:st_init, :init), do: {:ok, :st_idle}
  def transition(:st_idle, {:request_tx_ids, true, _, _}), do: {:ok, :st_tx_ids_blocking}
  def transition(:st_idle, {:request_tx_ids, false, _, _}), do: {:ok, :st_tx_ids_nonblocking}
  def transition(:st_idle, {:request_txs, _}), do: {:ok, :st_txs}
  def transition(:st_tx_ids_blocking, {:reply_tx_ids, [_ | _]}), do: {:ok, :st_idle}
  def transition(:st_tx_ids_blocking, :done), do: {:ok, :st_done}
  def transition(:st_tx_ids_nonblocking, {:reply_tx_ids, _}), do: {:ok, :st_idle}
  def transition(:st_txs, {:reply_txs, _}), do: {:ok, :st_idle}
  def transition(state, event), do: {:error, {:illegal_transition, state, event}}

  def validate_request_tx_ids(
        unacked_len,
        blocking,
        ack_count,
        req_count,
        max_unacked \\ @max_unacked_v1
      ) do
    cond do
      ack_count > unacked_len ->
        {:error, {:protocol_error_acked_too_many_txids, ack_count, unacked_len}}

      true ->
        remaining = unacked_len - ack_count

        cond do
          remaining + req_count > max_unacked ->
            {:error,
             {:protocol_error_requested_too_many_txids, remaining + req_count, max_unacked}}

          blocking and remaining != 0 ->
            {:error, {:protocol_error_request_blocking, remaining}}

          blocking and req_count == 0 ->
            {:error, :protocol_error_requested_nothing}

          not blocking and remaining == 0 ->
            {:error, :protocol_error_request_non_blocking}

          not blocking and req_count == 0 and ack_count == 0 ->
            {:error, :protocol_error_requested_nothing}

          true ->
            {:ok, remaining}
        end
    end
  end

  defp decode_bool(%Annotated{term: {:simple, 20}}), do: {:ok, false}
  defp decode_bool(%Annotated{term: {:simple, 21}}), do: {:ok, true}
  defp decode_bool(_), do: {:error, :invalid_bool}
end
