defmodule Ledger.NativeScript do
  @spec evaluate(map() | tuple(), MapSet.t(binary()), {non_neg_integer() | nil, non_neg_integer() | nil}) ::
          boolean()
  def evaluate(%{script: inner}, key_hashes, validity) do
    evaluate(inner, key_hashes, validity)
  end

  def evaluate({tag, key_hash}, key_hashes, _validity) when tag in [:pubkey, :script_pubkey] do
    MapSet.member?(key_hashes, key_hash)
  end

  def evaluate({tag, scripts}, key_hashes, validity) when tag in [:all, :script_all] do
    Enum.all?(scripts, &evaluate(&1, key_hashes, validity))
  end

  def evaluate({tag, scripts}, key_hashes, validity) when tag in [:any, :script_any] do
    Enum.any?(scripts, &evaluate(&1, key_hashes, validity))
  end

  def evaluate({tag, n, _scripts}, _key_hashes, _validity)
      when tag in [:n_of_k, :script_n_of_k] and n <= 0 do
    true
  end

  def evaluate({tag, n, scripts}, key_hashes, validity) when tag in [:n_of_k, :script_n_of_k] do
    Enum.count(scripts, &evaluate(&1, key_hashes, validity)) >= n
  end

  def evaluate({:invalid_before, start_slot}, _key_hashes, {tx_start, _tx_end}) do
    is_integer(tx_start) and start_slot <= tx_start
  end

  def evaluate({:invalid_hereafter, expire_slot}, _key_hashes, {_tx_start, tx_end}) do
    is_integer(tx_end) and tx_end <= expire_slot
  end

  @spec script_hash(binary()) :: <<_::224>>
  def script_hash(raw_script_cbor) when is_binary(raw_script_cbor) do
    Crypto.blake2b_224(<<0>> <> raw_script_cbor)
  end
end
