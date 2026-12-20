defmodule Cbor do
  alias Cbor.{Decoder, Encoder, Normalize}

  @block_max_depth 131_072

  def block_max_depth, do: @block_max_depth

  def decode(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    Decoder.decode(binary, opts)
  end

  def decode_prefix(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    Decoder.decode_prefix(binary, opts)
  end

  def encode(term) do
    Encoder.encode(term)
  end

  def encode_iodata(term) do
    Encoder.encode_iodata(term)
  end

  def normalize(binary) when is_binary(binary) do
    Normalize.normalize(binary)
  end
end
