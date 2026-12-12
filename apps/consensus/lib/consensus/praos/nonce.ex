defmodule Consensus.Praos.Nonce do
  @type t :: :neutral | {:nonce, <<_::256>>}

  @spec combine(t(), t()) :: t()
  def combine(:neutral, b), do: b
  def combine(a, :neutral), do: a

  def combine({:nonce, <<a::binary-size(32)>>}, {:nonce, <<b::binary-size(32)>>}) do
    {:nonce, Crypto.blake2b_256(a <> b)}
  end

  @spec from_prev_hash(nil | :genesis | <<_::256>>) :: t()
  def from_prev_hash(nil), do: :neutral
  def from_prev_hash(:genesis), do: :neutral
  def from_prev_hash(<<hash::binary-size(32)>>), do: {:nonce, hash}
end
