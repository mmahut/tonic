defmodule Consensus.Praos.Vrf do
  @leader_tag <<0x4C>>
  @nonce_tag <<0x4E>>

  @spec input_vrf(non_neg_integer(), Consensus.Praos.Nonce.t()) :: <<_::256>>
  def input_vrf(slot, :neutral) when is_integer(slot) and slot >= 0 do
    Crypto.blake2b_256(<<slot::64-big>>)
  end

  def input_vrf(slot, {:nonce, <<nonce::binary-size(32)>>})
      when is_integer(slot) and slot >= 0 do
    Crypto.blake2b_256(<<slot::64-big, nonce::binary-size(32)>>)
  end

  @spec verify_vrf(
          <<_::256>>,
          non_neg_integer(),
          Consensus.Praos.Nonce.t(),
          binary(),
          binary()
        ) :: {:ok, <<_::512>>} | {:error, :invalid_vrf_proof | :vrf_output_mismatch}
  def verify_vrf(vrf_vkey, slot, epoch_nonce, expected_output, proof)
      when byte_size(vrf_vkey) == 32 and byte_size(proof) == 80 and is_binary(expected_output) do
    input = input_vrf(slot, epoch_nonce)

    case Crypto.vrf_verify(vrf_vkey, input, proof, :vrf03) do
      {:ok, output} when output == expected_output -> {:ok, output}
      {:ok, _other} -> {:error, :vrf_output_mismatch}
      {:error, _reason} -> {:error, :invalid_vrf_proof}
    end
  end

  def verify_vrf(_vrf_vkey, _slot, _epoch_nonce, _expected_output, _proof) do
    {:error, :invalid_vrf_proof}
  end

  @spec prove_vrf(<<_::512>>, non_neg_integer(), Consensus.Praos.Nonce.t()) ::
          {:ok, {<<_::512>>, <<_::640>>}} | {:error, term()}
  def prove_vrf(<<vrf_skey::binary-size(64)>>, slot, epoch_nonce)
      when is_integer(slot) and slot >= 0 do
    input = input_vrf(slot, epoch_nonce)

    with {:ok, proof} <- Crypto.vrf_prove(vrf_skey, input, :vrf03),
         {:ok, output} <- Crypto.vrf_proof_to_hash(proof, :vrf03) do
      {:ok, {output, proof}}
    end
  end

  def prove_vrf(_vrf_skey, _slot, _epoch_nonce), do: {:error, :invalid_vrf_args}

  @spec leader_value(<<_::512>>) :: non_neg_integer()
  def leader_value(<<vrf_output::binary-size(64)>>) do
    vrf_output
    |> leader_hash()
    |> :binary.decode_unsigned(:big)
  end

  @spec leader_hash(<<_::512>>) :: <<_::256>>
  def leader_hash(<<vrf_output::binary-size(64)>>) do
    Crypto.blake2b_256(@leader_tag <> vrf_output)
  end

  @spec nonce_value(<<_::512>>) :: Consensus.Praos.Nonce.t()
  def nonce_value(<<vrf_output::binary-size(64)>>) do
    range_extended = Crypto.blake2b_256(@nonce_tag <> vrf_output)
    {:nonce, Crypto.blake2b_256(range_extended)}
  end
end
