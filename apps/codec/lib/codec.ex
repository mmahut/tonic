defmodule Codec do
  alias Codec.Conway

  def decode(rule, binary) when is_binary(rule) and is_binary(binary) do
    Conway.decode(rule, binary)
  end

  def encode(rule, value) when is_binary(rule) do
    Conway.encode(rule, value)
  end

  def byte_exact?(rule) when is_binary(rule) do
    Conway.byte_exact?(rule)
  end

  def rules do
    Conway.rules()
  end
end
