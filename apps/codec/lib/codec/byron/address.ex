defmodule Codec.Byron.Address do
  alias Cbor.Annotated
  alias Codec.Conway.Helpers

  @mainnet_magic 764_824_073
  @base58_alphabet ~c"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
                   |> Enum.with_index()
                   |> Map.new()

  def decode(raw_addr) when is_binary(raw_addr) do
    with true <- byte_size(raw_addr) <= 4_096,
         {:ok, ann} <- Cbor.decode(raw_addr, max_depth: 32, max_nodes: 256),
         {:ok, [tag_a, crc_a]} <- Helpers.decode_definite_array(ann),
         %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, payload}}}} <- tag_a,
         {:ok, crc} <- Helpers.decode_uint(crc_a),
         true <- :erlang.crc32(payload) == crc,
         {:ok, inner} <- Cbor.decode(payload, max_depth: 32, max_nodes: 256),
         {:ok, [root_a, attrs_a, type_a]} <- Helpers.decode_definite_array(inner),
         {:ok, root} <- Helpers.decode_fixed_bytes(root_a, 28),
         {:ok, attrs_pairs} <- decode_definite_map(attrs_a),
         {:ok, addr_type} <- Helpers.decode_uint(type_a) do
      attrs = Map.new(attrs_pairs, fn {k_a, v_a} -> {k_a.term, v_a.term} end)

      {:ok,
       %{
         root: root,
         attrs: attrs,
         attrs_raw: attrs_a.raw,
         type: addr_type,
         raw: raw_addr
       }}
    else
      _ -> {:error, :invalid_byron_address}
    end
  end

  defp decode_definite_map(%Annotated{term: {:map, entries}}), do: {:ok, entries}
  defp decode_definite_map(_), do: {:error, :expected_definite_map}

  def encode_address(<<root::binary-size(28)>>, attrs_cbor, addr_type)
      when is_integer(addr_type) and addr_type >= 0 do
    payload = Cbor.encode({:array, [{:bytes, root}, attrs_cbor, {:uint, addr_type}]})
    crc = :erlang.crc32(payload)
    Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, crc}]})
  end

  def key_hash(<<xpub::binary-size(64)>>) do
    Cbor.encode({:bytes, xpub})
    |> Crypto.sha3_256()
    |> Crypto.blake2b_224()
  end

  def key_hash_with_attrs(<<xpub::binary-size(64)>>, attrs_raw \\ <<0xA0>>)
      when is_binary(attrs_raw) do
    hash_abstract_address(0, {:array, [{:uint, 0}, {:bytes, xpub}]}, attrs_raw)
  end

  def redeem_key_hash(<<vk::binary-size(32)>>) do
    redeem_key_hash_with_attrs(vk, <<0xA0>>)
  end

  def redeem_key_hash_with_attrs(<<vk::binary-size(32)>>, attrs_raw) when is_binary(attrs_raw) do
    hash_abstract_address(2, {:array, [{:uint, 2}, {:bytes, vk}]}, attrs_raw)
  end

  def redeem_address(<<vk::binary-size(32)>>, protocol_magic \\ nil) do
    attrs_cbor =
      if protocol_magic == nil or protocol_magic == @mainnet_magic do
        {:map, []}
      else
        {:map, [{{:uint, 2}, {:bytes, Cbor.encode({:uint, protocol_magic})}}]}
      end

    attrs_raw = Cbor.encode(attrs_cbor)
    root = redeem_key_hash_with_attrs(vk, attrs_raw)
    encode_address(root, attrs_cbor, 2)
  end

  def base58_decode(str) when is_binary(str) do
    chars = String.to_charlist(str)

    if chars == [] do
      {:error, :invalid_base58}
    else
      do_base58_decode(chars)
    end
  end

  def base58_decode(_), do: {:error, :invalid_base58}

  defp do_base58_decode(chars) do
    Enum.reduce_while(chars, {:ok, 0}, fn ch, {:ok, acc} ->
      case Map.fetch(@base58_alphabet, ch) do
        {:ok, digit} -> {:cont, {:ok, acc * 58 + digit}}
        :error -> {:halt, {:error, :invalid_base58}}
      end
    end)
    |> case do
      {:ok, n} ->
        bin = if n == 0, do: <<>>, else: :binary.encode_unsigned(n)
        leading_zeros = chars |> Enum.take_while(&(&1 == ?1)) |> length()
        {:ok, :binary.copy(<<0>>, leading_zeros) <> bin}

      {:error, _} = err ->
        err
    end
  end

  defp hash_abstract_address(addr_type, spending_data, attrs_raw) do
    Cbor.encode({:array, [{:uint, addr_type}, spending_data, {:raw, attrs_raw}]})
    |> Crypto.sha3_256()
    |> Crypto.blake2b_224()
  end
end
