defmodule Consensus.Tpraos.Vrf do
  @seed_eta Crypto.blake2b_256(<<0::64-big>>)
  @seed_l Crypto.blake2b_256(<<1::64-big>>)

  @spec seed_eta() :: <<_::256>>
  def seed_eta, do: @seed_eta

  @spec seed_leader() :: <<_::256>>
  def seed_leader, do: @seed_l

  @spec mk_seed(<<_::256>>, non_neg_integer(), Consensus.Praos.Nonce.t()) :: <<_::256>>
  def mk_seed(<<uc::binary-size(32)>>, slot, :neutral) when is_integer(slot) and slot >= 0 do
    Crypto.blake2b_256(<<slot::64-big>>)
    |> xor32(uc)
  end

  def mk_seed(<<uc::binary-size(32)>>, slot, {:nonce, <<eta0::binary-size(32)>>})
      when is_integer(slot) and slot >= 0 do
    Crypto.blake2b_256(<<slot::64-big, eta0::binary-size(32)>>)
    |> xor32(uc)
  end

  defp xor32(<<a::256-big>>, <<b::256-big>>) do
    <<Bitwise.bxor(a, b)::256-big>>
  end

  @spec verify_nonce_vrf(
          <<_::256>>,
          non_neg_integer(),
          Consensus.Praos.Nonce.t(),
          binary(),
          binary()
        ) :: {:ok, <<_::512>>} | {:error, :invalid_vrf_proof | :vrf_output_mismatch}
  def verify_nonce_vrf(vrf_vkey, slot, epoch_nonce, expected_output, proof) do
    verify_seeded(@seed_eta, vrf_vkey, slot, epoch_nonce, expected_output, proof)
  end

  @spec verify_leader_vrf(
          <<_::256>>,
          non_neg_integer(),
          Consensus.Praos.Nonce.t(),
          binary(),
          binary()
        ) :: {:ok, <<_::512>>} | {:error, :invalid_vrf_proof | :vrf_output_mismatch}
  def verify_leader_vrf(vrf_vkey, slot, epoch_nonce, expected_output, proof) do
    verify_seeded(@seed_l, vrf_vkey, slot, epoch_nonce, expected_output, proof)
  end

  @spec prove_nonce_vrf(<<_::512>>, non_neg_integer(), Consensus.Praos.Nonce.t()) ::
          {:ok, {<<_::512>>, <<_::640>>}} | {:error, term()}
  def prove_nonce_vrf(vrf_skey, slot, epoch_nonce) do
    prove_seeded(@seed_eta, vrf_skey, slot, epoch_nonce)
  end

  @spec prove_leader_vrf(<<_::512>>, non_neg_integer(), Consensus.Praos.Nonce.t()) ::
          {:ok, {<<_::512>>, <<_::640>>}} | {:error, term()}
  def prove_leader_vrf(vrf_skey, slot, epoch_nonce) do
    prove_seeded(@seed_l, vrf_skey, slot, epoch_nonce)
  end

  @spec leader_value_512(<<_::512>>) :: non_neg_integer()
  def leader_value_512(<<vrf_output::binary-size(64)>>) do
    :binary.decode_unsigned(vrf_output, :big)
  end

  @spec nonce_value(<<_::512>>) :: Consensus.Praos.Nonce.t()
  def nonce_value(<<vrf_output::binary-size(64)>>) do
    {:nonce, Crypto.blake2b_256(vrf_output)}
  end

  defp verify_seeded(uc, vrf_vkey, slot, epoch_nonce, expected_output, proof)
       when byte_size(vrf_vkey) == 32 and byte_size(proof) == 80 and is_binary(expected_output) do
    input = mk_seed(uc, slot, epoch_nonce)

    case Crypto.vrf_verify(vrf_vkey, input, proof, :vrf03) do
      {:ok, output} when output == expected_output -> {:ok, output}
      {:ok, _other} -> {:error, :vrf_output_mismatch}
      {:error, _reason} -> {:error, :invalid_vrf_proof}
    end
  end

  defp verify_seeded(_uc, _vrf_vkey, _slot, _epoch_nonce, _expected_output, _proof) do
    {:error, :invalid_vrf_proof}
  end

  defp prove_seeded(uc, <<vrf_skey::binary-size(64)>>, slot, epoch_nonce)
       when is_integer(slot) and slot >= 0 do
    input = mk_seed(uc, slot, epoch_nonce)

    with {:ok, proof} <- Crypto.vrf_prove(vrf_skey, input, :vrf03),
         {:ok, output} <- Crypto.vrf_proof_to_hash(proof, :vrf03) do
      {:ok, {output, proof}}
    end
  end

  defp prove_seeded(_uc, _vrf_skey, _slot, _epoch_nonce), do: {:error, :invalid_vrf_args}
end
