defmodule Consensus.Leios.BlsCert do
  import Bitwise

  alias Consensus.Leios.Committee
  alias Crypto.Pure.Bls12381.{G1, G2, HashToCurve, Pairing}

  @dst "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
  @g2_gen_hex "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
  @g2_gen_compressed Base.decode16!(@g2_gen_hex, case: :lower)

  def dst, do: @dst

  @spec verify(binary(), map(), Committee.t(), keyword()) :: :ok | {:error, term()}
  def verify(rb_hash, cert, committee, opts \\ [])

  def verify(
        rb_hash,
        %{bitmap: bitmap, agg_sig: agg_sig},
        %Committee{size: size} = committee,
        opts
      )
      when is_binary(rb_hash) and byte_size(rb_hash) == 32 and is_binary(bitmap) and
             is_binary(agg_sig) do
    tau = Keyword.get(opts, :tau, {3, 4})
    expected_bitmap_len = div(size + 7, 8)

    cond do
      size == 0 ->
        {:error, :empty_committee}

      byte_size(agg_sig) != 48 ->
        {:error, :invalid_bls_signature_size}

      byte_size(bitmap) != expected_bitmap_len ->
        {:error, {:invalid_bitmap_length, byte_size(bitmap), expected_bitmap_len}}

      trailing_bits_set?(bitmap, size) ->
        {:error, :trailing_bitmap_bits_set}

      true ->
        voter_indices = extract_voter_indices(bitmap, size)

        cond do
          voter_indices == [] ->
            {:error, :empty_voters}

          not Committee.quorum_met?(committee, voter_indices, tau) ->
            {:error, :insufficient_quorum}

          true ->
            with {:ok, agg_pk} <- aggregate_voter_keys(committee, voter_indices),
                 {:ok, sig_pt} <- G1.uncompress(agg_sig),
                 {:ok, g2_gen} <- g2_generator(),
                 {:ok, hm} <- HashToCurve.hash_to_g1_point(rb_hash, @dst),
                 {:ok, ml1} <- Pairing.miller_loop(sig_pt, g2_gen),
                 {:ok, ml2} <- Pairing.miller_loop(hm, agg_pk),
                 {:ok, true} <- Pairing.final_verify(ml1, ml2) do
              :ok
            else
              {:ok, false} -> {:error, :invalid_bls_signature}
              {:error, _} = err -> err
            end
        end
    end
  end

  def verify(_rb_hash, _cert, _committee, _opts), do: {:error, :invalid_leios_cert_args}

  @spec verify_single_vote(binary(), non_neg_integer(), binary(), Committee.t()) ::
          :ok | {:error, term()}
  def verify_single_vote(rb_hash, voter_id, sig_bytes, %Committee{} = committee)
      when is_binary(rb_hash) and byte_size(rb_hash) == 32 and is_integer(voter_id) and
             voter_id >= 0 and is_binary(sig_bytes) and byte_size(sig_bytes) == 48 do
    case Committee.g2_point_for(committee, voter_id) do
      nil ->
        {:error, :missing_voter_key}

      pk_pt ->
        with {:ok, sig_pt} <- G1.uncompress(sig_bytes),
             {:ok, g2_gen} <- g2_generator(),
             {:ok, hm} <- HashToCurve.hash_to_g1_point(rb_hash, @dst),
             {:ok, ml1} <- Pairing.miller_loop(sig_pt, g2_gen),
             {:ok, ml2} <- Pairing.miller_loop(hm, pk_pt),
             {:ok, true} <- Pairing.final_verify(ml1, ml2) do
          :ok
        else
          {:ok, false} -> {:error, :invalid_vote_signature}
          {:error, _} = err -> err
        end
    end
  end

  def verify_single_vote(_rb_hash, _voter_id, _sig_bytes, _committee),
    do: {:error, :invalid_vote_args}

  defp trailing_bits_set?(bitmap, size) do
    rem_bits = rem(size, 8)

    if rem_bits == 0 do
      false
    else
      last_byte = :binary.at(bitmap, byte_size(bitmap) - 1)
      unused_mask = bsl(1, 8 - rem_bits) - 1
      band(last_byte, unused_mask) != 0
    end
  end

  defp extract_voter_indices(bitmap, size) do
    for idx <- 0..(size - 1),
        band(:binary.at(bitmap, div(idx, 8)), bsl(1, 7 - rem(idx, 8))) != 0 do
      idx
    end
  end

  defp aggregate_voter_keys(committee, voter_indices) do
    voter_indices
    |> Enum.reduce_while({:ok, nil}, fn idx, {:ok, acc} ->
      case Committee.g2_point_for(committee, idx) do
        nil -> {:halt, {:error, {:missing_voter_key, idx}}}
        pt when acc == nil -> {:cont, {:ok, pt}}
        pt -> {:cont, {:ok, G2.add(acc, pt)}}
      end
    end)
  end

  defp g2_generator do
    case :persistent_term.get({__MODULE__, :g2_gen}, nil) do
      nil ->
        with {:ok, pt} <- G2.uncompress(@g2_gen_compressed) do
          :persistent_term.put({__MODULE__, :g2_gen}, pt)
          {:ok, pt}
        end

      pt ->
        {:ok, pt}
    end
  end
end
