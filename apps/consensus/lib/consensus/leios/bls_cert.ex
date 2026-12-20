defmodule Consensus.Leios.BlsCert do
  import Bitwise

  alias Consensus.Leios.Committee
  alias Crypto.Pure.Bls12381.{G1, G2, HashToCurve, Pairing}

  @dst "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
  @pop_dst "BLS_POP_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_"
  @g2_gen_hex "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
  @g2_gen_compressed Base.decode16!(@g2_gen_hex, case: :lower)

  def dst, do: @dst
  def pop_dst, do: @pop_dst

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
                 :ok <- ensure_non_zero_g2(agg_pk, :invalid_bls_key),
                 {:ok, sig_pt} <- decode_g1_sig(agg_sig, :invalid_bls_signature),
                 :ok <- verify_pairing_eq(rb_hash, @dst, agg_pk, sig_pt, :invalid_bls_signature) do
              :ok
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
        if G2.is_zero?(pk_pt) do
          {:error, :invalid_bls_key}
        else
          with {:ok, sig_pt} <- decode_g1_sig(sig_bytes, :invalid_vote_signature) do
            verify_pairing_eq(rb_hash, @dst, pk_pt, sig_pt, :invalid_vote_signature)
          end
        end
    end
  end

  def verify_single_vote(_rb_hash, _voter_id, _sig_bytes, _committee),
    do: {:error, :invalid_vote_args}

  @spec verify_pop(binary(), binary()) :: :ok | {:error, term()}
  def verify_pop(pk_bytes, pop_bytes) when is_binary(pk_bytes) and is_binary(pop_bytes) do
    with {:ok, pk_pt} <- decode_g2_pubkey(pk_bytes),
         {:ok, pop_pt} <- decode_g1_sig(pop_bytes, :invalid_bls_pop) do
      compressed_pk = G2.compress(pk_pt)
      verify_pairing_eq(compressed_pk, @pop_dst, pk_pt, pop_pt, :invalid_bls_pop)
    end
  end

  def verify_pop(_pk_bytes, _pop_bytes), do: {:error, :invalid_bls_pop}

  @spec key_hash(binary()) :: {:ok, <<_::224>>} | {:error, term()}
  def key_hash(pk_bytes) when is_binary(pk_bytes) do
    with {:ok, pk_pt} <- decode_g2_pubkey(pk_bytes) do
      {:ok, pk_pt |> G2.compress() |> Crypto.blake2b_224()}
    end
  end

  def key_hash(_), do: {:error, :invalid_bls_key}

  @spec derive_vkey(non_neg_integer() | <<_::256>>) :: {:ok, <<_::1536>>} | {:error, term()}
  def derive_vkey(<<sk_bytes::binary-size(32)>>) do
    derive_vkey(:binary.decode_unsigned(sk_bytes, :big))
  end

  def derive_vkey(scalar) when is_integer(scalar) and scalar >= 0 do
    with {:ok, g2_gen} <- g2_generator() do
      {:ok, g2_gen |> G2.scalar_mul(scalar) |> G2.serialize()}
    end
  end

  def derive_vkey(_), do: {:error, :invalid_bls_skey}

  @spec sign_pop(non_neg_integer() | <<_::256>>) :: {:ok, <<_::384>>} | {:error, term()}
  def sign_pop(<<sk_bytes::binary-size(32)>>) do
    sign_pop(:binary.decode_unsigned(sk_bytes, :big))
  end

  def sign_pop(scalar) when is_integer(scalar) and scalar > 0 do
    with {:ok, g2_gen} <- g2_generator(),
         compressed_pk = g2_gen |> G2.scalar_mul(scalar) |> G2.compress(),
         {:ok, hm} <- HashToCurve.hash_to_g1_point(compressed_pk, @pop_dst) do
      {:ok, hm |> G1.scalar_mul(scalar) |> G1.compress()}
    end
  end

  def sign_pop(_sk), do: {:error, :invalid_bls_skey}

  @spec sign_vote(binary(), non_neg_integer() | <<_::256>>) :: {:ok, <<_::384>>} | {:error, term()}
  def sign_vote(rb_hash, <<sk_bytes::binary-size(32)>>) do
    sign_vote(rb_hash, :binary.decode_unsigned(sk_bytes, :big))
  end

  def sign_vote(rb_hash, scalar)
      when is_binary(rb_hash) and byte_size(rb_hash) == 32 and is_integer(scalar) and scalar >= 0 do
    with {:ok, hm} <- HashToCurve.hash_to_g1_point(rb_hash, @dst) do
      {:ok, hm |> G1.scalar_mul(scalar) |> G1.compress()}
    end
  end

  def sign_vote(_rb_hash, _sk), do: {:error, :invalid_vote_sign_args}

  @spec aggregate_cert(map() | [{non_neg_integer(), binary()}], Committee.t(), keyword()) ::
          {:ok, %{bitmap: binary(), agg_sig: <<_::384>>}} | {:error, term()}
  def aggregate_cert(votes_by_voter_id, committee, opts \\ [])

  def aggregate_cert(votes, %Committee{size: size} = committee, opts)
      when (is_map(votes) or is_list(votes)) and is_list(opts) do
    tau = Keyword.get(opts, :tau, {3, 4})

    if size == 0 do
      {:error, :empty_committee}
    else
      valid_votes =
        votes
        |> Enum.filter(fn
          {idx, sig} ->
            is_integer(idx) and idx >= 0 and idx < size and is_binary(sig) and byte_size(sig) == 48

          _ ->
            false
        end)
        |> Map.new()

      voter_indices = valid_votes |> Map.keys() |> Enum.sort()

      cond do
        voter_indices == [] ->
          {:error, :empty_voters}

        not Committee.quorum_met?(committee, voter_indices, tau) ->
          {:error, :insufficient_quorum}

        true ->
          with {:ok, agg_pt} <- aggregate_sig_points(valid_votes, voter_indices) do
            {:ok,
             %{
               bitmap: encode_bitmap(voter_indices, size),
               agg_sig: G1.compress(agg_pt)
             }}
          end
      end
    end
  end

  def aggregate_cert(_votes, _committee, _opts), do: {:error, :invalid_aggregate_args}

  @spec encode_bitmap([non_neg_integer()], pos_integer()) :: binary()
  def encode_bitmap(voter_indices, size) when is_list(voter_indices) and size > 0 do
    byte_len = div(size + 7, 8)
    acc = :binary.copy(<<0>>, byte_len)

    bytes =
      Enum.reduce(voter_indices, :binary.bin_to_list(acc), fn idx, list ->
        byte_idx = div(idx, 8)
        bit_mask = bsl(1, 7 - rem(idx, 8))
        List.update_at(list, byte_idx, &bor(&1, bit_mask))
      end)

    :binary.list_to_bin(bytes)
  end

  defp aggregate_sig_points(valid_votes, voter_indices) do
    Enum.reduce_while(voter_indices, {:ok, nil}, fn idx, {:ok, acc} ->
      case G1.uncompress(Map.fetch!(valid_votes, idx)) do
        {:ok, pt} when acc == nil -> {:cont, {:ok, pt}}
        {:ok, pt} -> {:cont, {:ok, G1.add(acc, pt)}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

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

  defp decode_g2_pubkey(bytes) when byte_size(bytes) == 96 do
    with {:ok, pt} <- G2.uncompress(bytes),
         :ok <- ensure_non_zero_g2(pt, :invalid_bls_key) do
      {:ok, pt}
    else
      _ -> {:error, :invalid_bls_key}
    end
  end

  defp decode_g2_pubkey(bytes) when byte_size(bytes) == 192 do
    with {:ok, pt} <- G2.deserialize(bytes),
         :ok <- ensure_non_zero_g2(pt, :invalid_bls_key) do
      {:ok, pt}
    else
      _ -> {:error, :invalid_bls_key}
    end
  end

  defp decode_g2_pubkey(_), do: {:error, :invalid_bls_key}

  defp ensure_non_zero_g2(pt, err_reason) do
    if G2.is_zero?(pt), do: {:error, err_reason}, else: :ok
  end

  defp decode_g1_sig(bytes, err_reason) when byte_size(bytes) == 48 do
    case G1.uncompress(bytes) do
      {:ok, pt} -> if G1.is_zero?(pt), do: {:error, err_reason}, else: {:ok, pt}
      _ -> {:error, err_reason}
    end
  end

  defp decode_g1_sig(bytes, err_reason) when byte_size(bytes) == 96 do
    case G1.deserialize(bytes) do
      {:ok, pt} -> if G1.is_zero?(pt), do: {:error, err_reason}, else: {:ok, pt}
      _ -> {:error, err_reason}
    end
  end

  defp decode_g1_sig(_bytes, err_reason), do: {:error, err_reason}

  defp verify_pairing_eq(msg, dst, pk_pt, sig_pt, mismatch_err) do
    with {:ok, g2_gen} <- g2_generator(),
         {:ok, hm} <- HashToCurve.hash_to_g1_point(msg, dst),
         {:ok, ml1} <- Pairing.miller_loop(sig_pt, g2_gen),
         {:ok, ml2} <- Pairing.miller_loop(hm, pk_pt),
         {:ok, true} <- Pairing.final_verify(ml1, ml2) do
      :ok
    else
      {:ok, false} -> {:error, mismatch_err}
      {:error, _} = err -> err
    end
  end
end
