defmodule Ledger.MemPackTxOut do
  import Bitwise

  alias Codec.Conway.{Address, Plutus}
  alias Ledger.{TxDecoder, Value}

  @spec decode(binary()) :: {:ok, map()} | {:error, term()}
  def decode(<<0, rest::binary>>) do
    with {:ok, addr_raw, rest} <- read_sbs(rest),
         {:ok, value, <<>>} <- read_compact_value(rest) do
      build_tx_out(addr_raw, value, nil, nil)
    else
      _ -> {:error, :invalid_mempack_txout_0}
    end
  end

  def decode(<<1, rest::binary>>) do
    with {:ok, addr_raw, rest} <- read_sbs(rest),
         {:ok, value, rest} <- read_compact_value(rest),
         <<dh::binary-size(32)>> <- rest do
      build_tx_out(addr_raw, value, {:hash, dh}, nil)
    else
      _ -> {:error, :invalid_mempack_txout_1}
    end
  end

  def decode(<<2, rest::binary>>) do
    with {:ok, stake_cred, rest} <- read_credential(rest),
         {:ok, addr_raw, rest} <- read_addr28_extra(rest, stake_cred),
         {:ok, coin, <<>>} <- read_compact_coin(rest) do
      build_tx_out(addr_raw, Value.from_coin(coin), nil, nil)
    else
      _ -> {:error, :invalid_mempack_txout_2}
    end
  end

  def decode(<<3, rest::binary>>) do
    with {:ok, stake_cred, rest} <- read_credential(rest),
         {:ok, addr_raw, rest} <- read_addr28_extra(rest, stake_cred),
         {:ok, coin, rest} <- read_compact_coin(rest),
         <<w0::64-little, w1::64-little, w2::64-little, w3::64-little>> <- rest do
      dh = <<w0::64-big, w1::64-big, w2::64-big, w3::64-big>>
      build_tx_out(addr_raw, Value.from_coin(coin), {:hash, dh}, nil)
    else
      _ -> {:error, :invalid_mempack_txout_3}
    end
  end

  def decode(<<4, rest::binary>>) do
    with {:ok, addr_raw, rest} <- read_sbs(rest),
         {:ok, value, rest} <- read_compact_value(rest),
         {:ok, datum, <<>>} <- read_binary_data(rest) do
      build_tx_out(addr_raw, value, datum, nil)
    else
      _ -> {:error, :invalid_mempack_txout_4}
    end
  end

  def decode(<<5, rest::binary>>) do
    with {:ok, addr_raw, rest} <- read_sbs(rest),
         {:ok, value, rest} <- read_compact_value(rest),
         {:ok, datum, rest} <- read_datum(rest),
         {:ok, script_ref, <<>>} <- read_script(rest) do
      build_tx_out(addr_raw, value, datum, script_ref)
    else
      _ -> {:error, :invalid_mempack_txout_5}
    end
  end

  def decode(_), do: {:error, :invalid_mempack_txout_tag}

  @spec encode(map()) :: binary()
  def encode(out) do
    addr_raw = out.address_raw
    value = out.value
    datum = out.datum
    script_ref = out.script_ref

    cond do
      script_ref != nil ->
        <<5>> <>
          write_sbs(addr_raw) <>
          write_compact_value(value) <>
          write_datum(datum) <>
          write_script(script_ref)

      match?({:inline, _}, datum) ->
        {:inline, %{raw: raw}} = datum

        <<4>> <>
          write_sbs(addr_raw) <>
          write_compact_value(value) <>
          write_sbs(raw)

      Value.ada_only?(value) and can_use_addr28?(out.address_info) ->
        {stake_cred, addr28} = encode_addr28(out.address_info)

        case datum do
          nil ->
            <<2>> <> write_credential(stake_cred) <> addr28 <> write_compact_coin(value.coin)

          {:hash, <<w0::64-big, w1::64-big, w2::64-big, w3::64-big>>} ->
            dh32 = <<w0::64-little, w1::64-little, w2::64-little, w3::64-little>>
            <<3>> <> write_credential(stake_cred) <> addr28 <> write_compact_coin(value.coin) <> dh32
        end

      match?({:hash, _}, datum) ->
        {:hash, dh} = datum
        <<1>> <> write_sbs(addr_raw) <> write_compact_value(value) <> dh

      true ->
        <<0>> <> write_sbs(addr_raw) <> write_compact_value(value)
    end
  end

  defp build_tx_out(addr_raw, value, datum, script_ref) do
    with {:ok, addr} <- decode_address_bytes(addr_raw) do
      {:ok,
       %{
         format: :babbage,
         address: addr,
         address_info: TxDecoder.parse_address(addr),
         address_raw: addr_raw,
         value: value,
         value_raw: <<0>>,
         datum: datum,
         script_ref: script_ref,
         raw: <<>>
       }}
    end
  end

  defp decode_address_bytes(<<header::4, _::4, _::binary>> = raw) when header == 8 do
    case Address.decode_address(%Cbor.Annotated{term: {:bytes, raw}, raw: <<>>}) do
      {:ok, addr} -> {:ok, addr}
      {:error, _} -> {:error, :invalid_mempack_byron_address}
    end
  end

  defp decode_address_bytes(<<header::4, _::4, _pay::binary-size(28), ptr_rest::binary>> = raw)
       when header in [4, 5] do
    if valid_pointer_vlqs?(ptr_rest) do
      {:ok, raw}
    else
      {:error, :invalid_mempack_pointer_address}
    end
  end

  defp decode_address_bytes(raw) when is_binary(raw) do
    case Address.decode_address(%Cbor.Annotated{term: {:bytes, raw}, raw: <<>>}) do
      {:ok, addr} -> {:ok, addr}
      {:error, _} -> {:error, :invalid_mempack_address}
    end
  end

  defp valid_pointer_vlqs?(bin) do
    with {:ok, _slot, r1} <- read_varlen(bin),
         {:ok, _tx_idx, r2} <- read_varlen(r1),
         {:ok, _cert_idx, <<>>} <- read_varlen(r2) do
      true
    else
      _ -> false
    end
  end

  defp read_varlen(bin), do: read_varlen(bin, 0, 0)

  defp read_varlen(_bin, _acc, len) when len >= 10, do: {:error, :varlen_overflow}

  defp read_varlen(<<1::1, low::7, rest::binary>>, acc, len) do
    if len >= 9 do
      {:error, :varlen_overflow}
    else
      read_varlen(rest, bsl(acc, 7) + low, len + 1)
    end
  end

  defp read_varlen(<<0::1, low::7, rest::binary>>, acc, _len) do
    {:ok, bsl(acc, 7) + low, rest}
  end

  defp read_varlen(_, _acc, _len), do: {:error, :truncated_varlen}

  defp write_varlen(n) when is_integer(n) and n >= 0 do
    write_varlen_acc(bsr(n, 7), [band(n, 0x7F)])
  end

  defp write_varlen_acc(0, bytes), do: :erlang.list_to_binary(bytes)

  defp write_varlen_acc(n, bytes) do
    write_varlen_acc(bsr(n, 7), [bor(band(n, 0x7F), 0x80) | bytes])
  end

  defp read_sbs(bin) do
    with {:ok, len, rest} <- read_varlen(bin) do
      if byte_size(rest) >= len do
        <<bytes::binary-size(len), tail::binary>> = rest
        {:ok, bytes, tail}
      else
        {:error, :truncated_sbs}
      end
    end
  end

  defp write_sbs(bin) when is_binary(bin) do
    write_varlen(byte_size(bin)) <> bin
  end

  defp read_compact_coin(<<0, rest::binary>>), do: read_varlen(rest)
  defp read_compact_coin(_), do: {:error, :invalid_compact_coin}

  defp write_compact_coin(coin), do: <<0>> <> write_varlen(coin)

  defp read_compact_value(<<0, rest::binary>>) do
    with {:ok, coin, tail} <- read_varlen(rest) do
      {:ok, Value.from_coin(coin), tail}
    end
  end

  defp read_compact_value(<<1, rest::binary>>) do
    with {:ok, coin, rest} <- read_varlen(rest),
         {:ok, num_ma, rest} <- read_varlen(rest),
         {:ok, rep, tail} <- read_sbs(rest),
         {:ok, multiasset} <- decode_compact_multiasset(num_ma, rep) do
      {:ok, %{coin: coin, multiasset: multiasset}, tail}
    end
  end

  defp read_compact_value(_), do: {:error, :invalid_compact_value}

  defp write_compact_value(%{coin: coin, multiasset: ma}) when map_size(ma) == 0 do
    <<0>> <> write_varlen(coin)
  end

  defp write_compact_value(%{coin: coin, multiasset: ma}) do
    {num_ma, rep} = encode_compact_multiasset(ma)
    <<1>> <> write_varlen(coin) <> write_varlen(num_ma) <> write_sbs(rep)
  end

  defp decode_compact_multiasset(0, _rep), do: {:ok, %{}}

  defp decode_compact_multiasset(n, rep) do
    a_size = 8 * n
    b_size = 2 * n
    c_size = 2 * n

    if byte_size(rep) < a_size + b_size + c_size do
      {:error, :truncated_compact_ma}
    else
      <<a_bin::binary-size(a_size), b_bin::binary-size(b_size), c_bin::binary-size(c_size),
        _rest::binary>> = rep

      quantities = for <<q::64-little <- a_bin>>, do: q
      pid_offsets = for <<o::16-little <- b_bin>>, do: o
      name_offsets = for <<o::16-little <- c_bin>>, do: o

      unique_name_offsets = name_offsets |> Enum.uniq() |> Enum.sort()
      end_of_rep = byte_size(rep)

      next_offset_map =
        unique_name_offsets
        |> Enum.chunk_every(2, 1, [end_of_rep])
        |> Map.new(fn [cur, nxt] -> {cur, nxt} end)

      triples = Enum.zip([quantities, pid_offsets, name_offsets])
      data_start = a_size + b_size + c_size
      pid_set = MapSet.new(pid_offsets)

      Enum.reduce_while(triples, {:ok, %{}}, fn {qty, pid_off, name_off}, {:ok, acc} ->
        cond do
          qty <= 0 ->
            {:halt, {:error, :zero_multiasset_quantity}}

          pid_off < data_start or pid_off + 28 > end_of_rep ->
            {:halt, {:error, :invalid_pid_offset}}

          name_off != end_of_rep and
              (name_off < data_start or name_off >= end_of_rep or
                 not Map.has_key?(next_offset_map, name_off)) ->
            {:halt, {:error, :invalid_name_offset}}

          true ->
            pid = binary_part(rep, pid_off, 28)

            if name_off >= end_of_rep do
              {:cont, {:ok, Map.update(acc, pid, %{<<>> => qty}, &Map.put(&1, <<>>, qty))}}
            else
              nxt = Map.fetch!(next_offset_map, name_off)
              name_len = nxt - name_off

              overlaps_pid? =
                Enum.any?(pid_set, fn po -> name_off < po + 28 and nxt > po end)

              cond do
                name_len <= 0 or name_len > 32 ->
                  {:halt, {:error, :invalid_asset_name_length}}

                overlaps_pid? ->
                  {:halt, {:error, :overlapping_multiasset_offsets}}

                true ->
                  name = binary_part(rep, name_off, name_len)
                  {:cont, {:ok, Map.update(acc, pid, %{name => qty}, &Map.put(&1, name, qty))}}
              end
            end
        end
      end)
    end
  end

  defp encode_compact_multiasset(ma) do
    triples =
      for {pid, assets} <- ma, {name, qty} <- assets, qty != 0 do
        {pid, name, qty}
      end
      |> Enum.sort(fn {p1, n1, _}, {p2, n2, _} ->
        cond do
          n1 != n2 -> n1 > n2
          true -> p1 < p2
        end
      end)

    n = length(triples)
    base_d = 12 * n

    unique_pids =
      triples
      |> Enum.map(&elem(&1, 0))
      |> Enum.uniq()
      |> Enum.sort()

    {pid_off_map, d_iodata, d_end} =
      Enum.reduce(unique_pids, {%{}, [], base_d}, fn pid, {m, io, off} ->
        {Map.put(m, pid, off), [io, pid], off + 28}
      end)

    unique_nonempty_names =
      triples
      |> Enum.map(&elem(&1, 1))
      |> Enum.reject(&(&1 == <<>>))
      |> Enum.uniq()

    {name_off_map, e_iodata, e_end} =
      Enum.reduce(unique_nonempty_names, {%{}, [], d_end}, fn name, {m, io, off} ->
        {Map.put(m, name, off), [io, name], off + byte_size(name)}
      end)

    a_bin = for {_, _, qty} <- triples, into: <<>>, do: <<qty::64-little>>

    b_bin =
      for {pid, _, _} <- triples, into: <<>> do
        <<Map.fetch!(pid_off_map, pid)::16-little>>
      end

    c_bin =
      for {_, name, _} <- triples, into: <<>> do
        off = if name == <<>>, do: e_end, else: Map.fetch!(name_off_map, name)
        <<off::16-little>>
      end

    rep = IO.iodata_to_binary([a_bin, b_bin, c_bin, d_iodata, e_iodata])
    {n, rep}
  end

  defp read_credential(<<0, hash::binary-size(28), rest::binary>>), do: {:ok, {1, hash}, rest}
  defp read_credential(<<1, hash::binary-size(28), rest::binary>>), do: {:ok, {0, hash}, rest}
  defp read_credential(_), do: {:error, :invalid_mempack_credential}

  defp write_credential({1, hash}), do: <<0, hash::binary-size(28)>>
  defp write_credential({0, hash}), do: <<1, hash::binary-size(28)>>

  defp read_addr28_extra(<<w0::64-little, w1::64-little, w2::64-little, d::64-little, rest::binary>>, {stake_tag, stake_hash}) do
    pay_tail_int = bsr(d, 32)
    pay_hash = <<w0::64-big, w1::64-big, w2::64-big, pay_tail_int::32-big>>
    net = if band(d, 2) != 0, do: 1, else: 0
    pay_tag = if band(d, 1) != 0, do: 0, else: 1
    header = pay_tag + bsl(stake_tag, 1)
    addr_raw = <<header::4, net::4, pay_hash::binary-size(28), stake_hash::binary-size(28)>>
    {:ok, addr_raw, rest}
  end

  defp read_addr28_extra(_, _), do: {:error, :truncated_addr28_extra}

  defp can_use_addr28?(%{type: :base}), do: true
  defp can_use_addr28?(_), do: false

  defp encode_addr28(%{
         network_id: net,
         payment_cred: {pay_tag, <<w0::64-big, w1::64-big, w2::64-big, tail::32-big>>},
         stake_cred: stake_cred
       }) do
    flags = (if pay_tag == 0, do: 1, else: 0) + (if net == 1, do: 2, else: 0)
    d = bor(bsl(tail, 32), flags)
    addr28 = <<w0::64-little, w1::64-little, w2::64-little, d::64-little>>
    {stake_cred, addr28}
  end

  defp read_datum(<<0, rest::binary>>), do: {:ok, nil, rest}

  defp read_datum(<<1, dh::binary-size(32), rest::binary>>) do
    {:ok, {:hash, dh}, rest}
  end

  defp read_datum(<<2, rest::binary>>) do
    read_binary_data(rest)
  end

  defp read_datum(_), do: {:error, :invalid_mempack_datum}

  defp read_binary_data(rest) do
    with {:ok, raw_pd, tail} <- read_sbs(rest),
         {:ok, ann} <- Cbor.decode(raw_pd, max_depth: Cbor.block_max_depth()),
         {:ok, pd} <- Plutus.decode_plutus_data(ann) do
      {:ok, {:inline, pd}, tail}
    end
  end

  defp write_datum(nil), do: <<0>>
  defp write_datum({:hash, dh}), do: <<1, dh::binary-size(32)>>
  defp write_datum({:inline, %{raw: raw}}), do: <<2>> <> write_sbs(raw)

  defp read_script(<<0, rest::binary>>) do
    with {:ok, native_raw, tail} <- read_sbs(rest),
         {:ok, ann} <- Cbor.decode(native_raw, max_depth: Cbor.block_max_depth()),
         {:ok, native} <- Plutus.decode_native_script(ann, :dijkstra) do
      {:ok, {{:native, native}, Cbor.encode({:array, [{:uint, 0}, {:raw, native_raw}]})}, tail}
    end
  end

  defp read_script(<<1, lang::8, rest::binary>>) when lang in [0, 1, 2, 3] do
    with {:ok, bytes, tail} <- read_sbs(rest) do
      tag =
        case lang do
          0 -> :plutus_v1
          1 -> :plutus_v2
          2 -> :plutus_v3
          3 -> :plutus_v4
        end

      {:ok, {{tag, bytes}, Cbor.encode({:array, [{:uint, lang + 1}, {:bytes, bytes}]})}, tail}
    end
  end

  defp read_script(_), do: {:error, :invalid_mempack_script}

  defp write_script({{:native, %{raw: raw}}, _}), do: <<0>> <> write_sbs(raw)
  defp write_script({{:plutus_v1, bytes}, _}), do: <<1, 0>> <> write_sbs(bytes)
  defp write_script({{:plutus_v2, bytes}, _}), do: <<1, 1>> <> write_sbs(bytes)
  defp write_script({{:plutus_v3, bytes}, _}), do: <<1, 2>> <> write_sbs(bytes)
  defp write_script({{:plutus_v4, bytes}, _}), do: <<1, 3>> <> write_sbs(bytes)
end
