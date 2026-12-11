defmodule Cbor.Encoder do
  alias Cbor.Annotated

  @max_uint64 18_446_744_073_709_551_615

  def encode(term) do
    term
    |> encode_iodata()
    |> IO.iodata_to_binary()
  end

  def encode_iodata(%Annotated{term: term}), do: encode_iodata(term)
  def encode_iodata({:raw, bytes}) when is_binary(bytes), do: bytes

  def encode_iodata({:uint, value})
      when is_integer(value) and value >= 0 and value <= @max_uint64 do
    encode_head(0, value)
  end

  def encode_iodata({:nint, value})
      when is_integer(value) and value < 0 and -1 - value <= @max_uint64 do
    encode_head(1, -1 - value)
  end

  def encode_iodata({:int, value}) when is_integer(value) do
    encode_integer(value)
  end

  def encode_iodata({:bytes, bytes}) when is_binary(bytes) do
    [encode_head(2, byte_size(bytes)), bytes]
  end

  def encode_iodata({:bytes_indef, chunks}) when is_list(chunks) do
    [<<0x5F>>, Enum.map(chunks, &encode_iodata({:bytes, &1})), <<0xFF>>]
  end

  def encode_iodata({:text, text}) when is_binary(text) do
    [encode_head(3, byte_size(text)), text]
  end

  def encode_iodata({:text_indef, chunks}) when is_list(chunks) do
    [<<0x7F>>, Enum.map(chunks, &encode_iodata({:text, &1})), <<0xFF>>]
  end

  def encode_iodata({:array, items}) when is_list(items) do
    [encode_head(4, length(items)), Enum.map(items, &encode_iodata/1)]
  end

  def encode_iodata({:array_indef, items}) when is_list(items) do
    [<<0x9F>>, Enum.map(items, &encode_iodata/1), <<0xFF>>]
  end

  def encode_iodata({:map, entries}) when is_list(entries) do
    [
      encode_head(5, length(entries)),
      Enum.map(entries, fn {k, v} -> [encode_iodata(k), encode_iodata(v)] end)
    ]
  end

  def encode_iodata({:map_indef, entries}) when is_list(entries) do
    [
      <<0xBF>>,
      Enum.map(entries, fn {k, v} -> [encode_iodata(k), encode_iodata(v)] end),
      <<0xFF>>
    ]
  end

  def encode_iodata({:tag, tag, inner})
      when is_integer(tag) and tag >= 0 and tag <= @max_uint64 do
    [encode_head(6, tag), encode_iodata(inner)]
  end

  def encode_iodata({:simple, v}) when is_integer(v) and v >= 0 and v <= 23 do
    <<7::3, v::5>>
  end

  def encode_iodata({:simple, v}) when is_integer(v) and v >= 32 and v <= 255 do
    <<0xF8, v::8>>
  end

  def encode_iodata({:float16, <<_::16>> = bits}), do: [<<0xF9>>, bits]
  def encode_iodata({:float32, <<_::32>> = bits}), do: [<<0xFA>>, bits]
  def encode_iodata({:float64, <<_::64>> = bits}), do: [<<0xFB>>, bits]

  def encode_iodata(false), do: <<0xF4>>
  def encode_iodata(true), do: <<0xF5>>
  def encode_iodata(nil), do: <<0xF6>>

  def encode_integer(value) when is_integer(value) and value >= 0 and value <= @max_uint64 do
    encode_head(0, value)
  end

  def encode_integer(value) when is_integer(value) and value > @max_uint64 do
    bytes = :binary.encode_unsigned(value, :big)
    [encode_head(6, 2), encode_head(2, byte_size(bytes)), bytes]
  end

  def encode_integer(value) when is_integer(value) and value < 0 and -1 - value <= @max_uint64 do
    encode_head(1, -1 - value)
  end

  def encode_integer(value) when is_integer(value) and value < 0 do
    bytes = :binary.encode_unsigned(-1 - value, :big)
    [encode_head(6, 3), encode_head(2, byte_size(bytes)), bytes]
  end

  def encode_head(major, value) when value >= 0 and value <= 23 do
    <<major::3, value::5>>
  end

  def encode_head(major, value) when value <= 0xFF do
    <<major::3, 24::5, value::8>>
  end

  def encode_head(major, value) when value <= 0xFFFF do
    <<major::3, 25::5, value::16-big>>
  end

  def encode_head(major, value) when value <= 0xFFFFFFFF do
    <<major::3, 26::5, value::32-big>>
  end

  def encode_head(major, value) when value <= @max_uint64 do
    <<major::3, 27::5, value::64-big>>
  end
end
