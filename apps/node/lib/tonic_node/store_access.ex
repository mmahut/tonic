defmodule TonicNode.StoreAccess do
  import Bitwise

  alias Codec.Conway.Transaction
  alias Ledger.MemPackTxOut
  alias Storage.LedgerStore

  @utxo_prefix "utxo:"

  def encode_tx_in_key({tx_id, idx})
      when is_binary(tx_id) and byte_size(tx_id) == 32 and is_integer(idx) and idx >= 0 do
    <<tx_id::binary-size(32), idx::16-big>>
  end

  def decode_tx_in_key(<<tx_id::binary-size(32), idx::16-big>>), do: {tx_id, idx}

  def get_extra(%LedgerStore{engine: engine, db: db}, key) when is_binary(key) do
    engine.get(db, key)
  end

  def put_extra(%LedgerStore{engine: engine, db: db}, key, val, opts \\ [sync: true])
      when is_binary(key) and is_binary(val) do
    engine.put(db, key, val, opts)
  end

  def put_extra_batch(%LedgerStore{engine: engine, db: db}, puts, opts \\ [sync: true])
      when is_list(puts) do
    ops = Enum.map(puts, fn {k, v} -> {:put, k, v} end)
    engine.atomic_batch(db, ops, opts)
  end

  def list_prefix(%LedgerStore{engine: engine, db: db}, prefix) when is_binary(prefix) do
    engine.range_iter(db, nil, prefix: prefix)
  end

  def fold_prefix(%LedgerStore{engine: engine, db: db}, prefix, acc, fun)
      when is_binary(prefix) and is_function(fun, 2) do
    engine.range_fold(db, nil, acc, fun, prefix: prefix)
  end

  def acquire_snapshot(%LedgerStore{engine: engine, db: db}) do
    engine.snapshot(db)
  end

  def release_snapshot(%LedgerStore{engine: engine}, snap) do
    engine.release_snapshot(snap)
  end

  def snapshot_get_utxo(%LedgerStore{engine: engine, db: db}, snap, tx_in) do
    key = @utxo_prefix <> encode_tx_in_key(tx_in)

    case engine.snapshot_get(db, snap, key) do
      {:ok, val_bin} -> MemPackTxOut.decode(val_bin)
      :not_found -> :not_found
      {:error, _} = err -> err
    end
  end

  def snapshot_utxos_by_tx_in(%LedgerStore{engine: engine, db: db}, snap, tx_ins, overlay \\ nil)
      when is_list(tx_ins) do
    deleted = if(overlay, do: overlay.deleted, else: MapSet.new())
    restored = if(overlay, do: overlay.restored, else: %{})

    Enum.reduce_while(tx_ins, {:ok, %{}}, fn tx_in, {:ok, acc} ->
      raw_k = encode_tx_in_key(tx_in)

      cond do
        Map.has_key?(restored, raw_k) ->
          val_bin = Map.fetch!(restored, raw_k)

          case MemPackTxOut.decode(val_bin) do
            {:ok, out} -> {:cont, {:ok, Map.put(acc, tx_in, mempack_out_to_cbor(out))}}
            {:error, _} = err -> {:halt, err}
          end

        MapSet.member?(deleted, raw_k) ->
          {:cont, {:ok, acc}}

        true ->
          key = @utxo_prefix <> raw_k

          case engine.snapshot_get(db, snap, key) do
            {:ok, val_bin} ->
              case MemPackTxOut.decode(val_bin) do
                {:ok, out} -> {:cont, {:ok, Map.put(acc, tx_in, mempack_out_to_cbor(out))}}
                {:error, _} = err -> {:halt, err}
              end

            :not_found ->
              {:cont, {:ok, acc}}

            {:error, _} = err ->
              {:halt, err}
          end
      end
    end)
  end

  def snapshot_utxos_by_address(
        %LedgerStore{engine: engine, db: db},
        snap,
        addresses,
        overlay \\ nil
      )
      when is_list(addresses) do
    addr_set = MapSet.new(addresses)
    deleted = if(overlay, do: overlay.deleted, else: MapSet.new())
    restored = if(overlay, do: overlay.restored, else: %{})

    base_res =
      engine.snapshot_range_fold(
        db,
        snap,
        nil,
        %{},
        fn {<<"utxo:", k::binary>>, val_bin}, acc ->
          if MapSet.member?(deleted, k) or Map.has_key?(restored, k) do
            acc
          else
            maybe_put_matching_addr_utxo(acc, k, val_bin, addr_set)
          end
        end,
        prefix: @utxo_prefix
      )

    with {:ok, acc} <- base_res do
      final =
        Enum.reduce(restored, acc, fn {k, val_bin}, inner_acc ->
          maybe_put_matching_addr_utxo(inner_acc, k, val_bin, addr_set)
        end)

      {:ok, final}
    end
  end

  defp maybe_put_matching_addr_utxo(acc, k, val_bin, addr_set) do
    case extract_addr_raw(val_bin) do
      {:ok, addr_raw} ->
        if MapSet.member?(addr_set, addr_raw) do
          case MemPackTxOut.decode(val_bin) do
            {:ok, out} -> Map.put(acc, decode_tx_in_key(k), mempack_out_to_cbor(out))
            _ -> acc
          end
        else
          acc
        end

      :error ->
        acc
    end
  end

  def snapshot_all_utxos(
        %LedgerStore{engine: engine, db: db},
        snap,
        limit \\ :infinity,
        overlay \\ nil
      ) do
    deleted = if(overlay, do: overlay.deleted, else: MapSet.new())
    restored = if(overlay, do: overlay.restored, else: %{})

    if MapSet.size(deleted) == 0 and map_size(restored) == 0 do
      iter_opts =
        if is_integer(limit) and limit >= 0 do
          [prefix: @utxo_prefix, limit: limit + 1]
        else
          [prefix: @utxo_prefix]
        end

      with {:ok, kvs} <- engine.snapshot_range_iter(db, snap, nil, iter_opts) do
        if is_integer(limit) and length(kvs) > limit do
          {:error, {:utxo_limit_exceeded, limit}}
        else
          Enum.reduce_while(kvs, {:ok, %{}}, fn {<<"utxo:", k::binary>>, val_bin}, {:ok, acc} ->
            case MemPackTxOut.decode(val_bin) do
              {:ok, out} -> {:cont, {:ok, Map.put(acc, decode_tx_in_key(k), mempack_out_to_cbor(out))}}
              {:error, _} = err -> {:halt, err}
            end
          end)
        end
      end
    else
      fold_res =
        engine.snapshot_range_fold(
          db,
          snap,
          nil,
          {:ok, %{}},
          fn
            _, {:error, _} = err ->
              err

            {<<"utxo:", k::binary>>, val_bin}, {:ok, acc} ->
              if MapSet.member?(deleted, k) or Map.has_key?(restored, k) do
                {:ok, acc}
              else
                case MemPackTxOut.decode(val_bin) do
                  {:ok, out} ->
                    next_acc = Map.put(acc, decode_tx_in_key(k), mempack_out_to_cbor(out))

                    if is_integer(limit) and map_size(next_acc) > limit do
                      {:error, {:utxo_limit_exceeded, limit}}
                    else
                      {:ok, next_acc}
                    end

                  {:error, _} = err ->
                    err
                end
              end
          end,
          prefix: @utxo_prefix
        )

      with {:ok, inner_res} <- fold_res,
           {:ok, acc} <- inner_res do
        Enum.reduce_while(restored, {:ok, acc}, fn {k, val_bin}, {:ok, cur_acc} ->
          case MemPackTxOut.decode(val_bin) do
            {:ok, out} ->
              next_acc = Map.put(cur_acc, decode_tx_in_key(k), mempack_out_to_cbor(out))

              if is_integer(limit) and map_size(next_acc) > limit do
                {:halt, {:error, {:utxo_limit_exceeded, limit}}}
              else
                {:cont, {:ok, next_acc}}
              end

            {:error, _} = err ->
              {:halt, err}
          end
        end)
      end
    end
  end

  def get_utxo_decoded(%LedgerStore{} = store, tx_in) do
    case LedgerStore.get_utxo(store, encode_tx_in_key(tx_in)) do
      {:ok, val_bin} -> MemPackTxOut.decode(val_bin)
      :not_found -> :not_found
      {:error, _} = err -> err
    end
  end

  def mempack_out_to_cbor(out) do
    value_term = encode_value_term(out.value)

    entries = [
      {{:uint, 0}, {:bytes, out.address_raw}},
      {{:uint, 1}, value_term}
    ]

    entries =
      case out.datum do
        nil -> entries
        {:hash, dh} -> entries ++ [{{:uint, 2}, {:array, [{:uint, 0}, {:bytes, dh}]}}]
        {:inline, %{raw: raw}} -> entries ++ [{{:uint, 2}, {:array, [{:uint, 1}, {:tag, 24, {:bytes, raw}}]}}]
      end

    entries =
      case out.script_ref do
        nil -> entries
        {_script, script_cbor} when is_binary(script_cbor) ->
          entries ++ [{{:uint, 3}, {:tag, 24, {:bytes, script_cbor}}}]
      end

    Cbor.encode({:map, entries})
  end

  defp encode_value_term(%{coin: coin, multiasset: ma}) when map_size(ma) == 0 do
    {:uint, coin}
  end

  defp encode_value_term(%{coin: coin, multiasset: ma}) do
    {:array, [{:uint, coin}, Transaction.encode_multiasset_positive_coin(ma)]}
  end

  defp extract_addr_raw(<<tag, len, addr_raw::binary-size(len), _::binary>>)
       when tag in [0, 1, 4, 5] and len < 128 do
    {:ok, addr_raw}
  end

  defp extract_addr_raw(<<tag, rest::binary>>) when tag in [0, 1, 4, 5] do
    case read_varlen(rest, 0) do
      {:ok, len, tail} when byte_size(tail) >= len ->
        <<addr_raw::binary-size(len), _::binary>> = tail
        {:ok, addr_raw}

      _ ->
        :error
    end
  end

  defp extract_addr_raw(
         <<tag, cred_tag, stake_hash::binary-size(28), w0::64-little, w1::64-little, w2::64-little, d::64-little,
           _::binary>>
       )
       when tag in [2, 3] and cred_tag in [0, 1] do
    stake_tag = if cred_tag == 0, do: 1, else: 0
    pay_tail_int = bsr(d, 32)
    pay_hash = <<w0::64-big, w1::64-big, w2::64-big, pay_tail_int::32-big>>
    net = if band(d, 2) != 0, do: 1, else: 0
    pay_tag = if band(d, 1) != 0, do: 0, else: 1
    header = pay_tag + bsl(stake_tag, 1)
    {:ok, <<header::4, net::4, pay_hash::binary-size(28), stake_hash::binary-size(28)>>}
  end

  defp extract_addr_raw(_), do: :error

  defp read_varlen(<<1::1, low::7, rest::binary>>, acc), do: read_varlen(rest, bsl(acc, 7) + low)
  defp read_varlen(<<0::1, low::7, rest::binary>>, acc), do: {:ok, bsl(acc, 7) + low, rest}
  defp read_varlen(_, _acc), do: :error
end
