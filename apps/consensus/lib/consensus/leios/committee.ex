defmodule Consensus.Leios.Committee do
  alias Consensus.Leios.BlsCert
  alias Crypto.Pure.Bls12381.G2

  defstruct seats: {}, g2_points: {}, size: 0

  @type rational :: {non_neg_integer(), pos_integer()}
  @type seat :: %{bls_vkey: binary() | nil, weight: rational()}
  @type t :: %__MODULE__{
          seats: tuple(),
          g2_points: tuple(),
          size: non_neg_integer()
        }

  @spec from_seats([seat()]) :: {:ok, t()} | {:error, term()}
  def from_seats(seats) when is_list(seats) do
    parsed =
      Enum.reduce_while(seats, {:ok, {[], MapSet.new()}}, fn seat, {:ok, {acc, seen}} ->
        vkey = Map.get(seat, :bls_vkey)
        pop = Map.get(seat, :bls_pop)

        with {:ok, pt} <- decode_bls_vkey(vkey),
             :ok <- maybe_verify_seat_pop(vkey, pop),
             {:ok, next_seen} <- check_unique_bls_vkey(pt, seen) do
          {:cont, {:ok, {[pt | acc], next_seen}}}
        else
          {:error, _} = err -> {:halt, err}
        end
      end)

    case parsed do
      {:ok, {rev_pts, _seen}} ->
        {:ok,
         %__MODULE__{
           seats: List.to_tuple(seats),
           g2_points: rev_pts |> Enum.reverse() |> List.to_tuple(),
           size: length(seats)
         }}

      {:error, _} = err ->
        err
    end
  end

  @spec select([{binary(), non_neg_integer(), binary()}], pos_integer(), keyword()) ::
          {:ok, t()} | {:error, term()}
  def select(pools_with_bls, total_stake, opts \\ [])
      when is_list(pools_with_bls) and is_integer(total_stake) and total_stake > 0 do
    max_seats = Keyword.get(opts, :committee_size)

    sorted =
      pools_with_bls
      |> Enum.filter(fn {_pool_id, stake, vkey} ->
        is_integer(stake) and stake > 0 and is_binary(vkey)
      end)
      |> Enum.sort(fn {id_a, stake_a, _}, {id_b, stake_b, _} ->
        if stake_a != stake_b do
          stake_a > stake_b
        else
          id_a <= id_b
        end
      end)

    selected =
      if is_integer(max_seats) and max_seats > 0 do
        Enum.take(sorted, max_seats)
      else
        sorted
      end

    seats =
      Enum.map(selected, fn {_pool_id, stake, vkey} ->
        %{bls_vkey: vkey, weight: reduce_rational(stake, total_stake)}
      end)

    from_seats(seats)
  end

  @spec seat_for(t(), non_neg_integer()) :: seat() | nil
  def seat_for(%__MODULE__{seats: seats, size: size}, idx)
      when is_integer(idx) and idx >= 0 and idx < size do
    elem(seats, idx)
  end

  def seat_for(%__MODULE__{}, _idx), do: nil

  @spec g2_point_for(t(), non_neg_integer()) :: term() | nil
  def g2_point_for(%__MODULE__{g2_points: g2_points, size: size}, idx)
      when is_integer(idx) and idx >= 0 and idx < size do
    elem(g2_points, idx)
  end

  def g2_point_for(%__MODULE__{}, _idx), do: nil

  @spec quorum_met?(t(), [non_neg_integer()], rational()) :: boolean()
  def quorum_met?(
        %__MODULE__{seats: seats, size: size},
        voter_indices,
        {tau_num, tau_den} \\ {3, 4}
      )
      when is_list(voter_indices) and is_integer(tau_num) and is_integer(tau_den) and tau_den > 0 do
    {wn, wd} =
      Enum.reduce(voter_indices, {0, 1}, fn idx, acc ->
        if idx >= 0 and idx < size do
          add_rational(acc, elem(seats, idx).weight)
        else
          acc
        end
      end)

    wn * tau_den >= wd * tau_num
  end

  defp decode_bls_vkey(nil), do: {:ok, nil}

  defp decode_bls_vkey(bin) when is_binary(bin) and byte_size(bin) == 96 do
    with {:ok, pt} <- G2.uncompress(bin) do
      if G2.is_zero?(pt), do: {:error, :invalid_bls_vkey}, else: {:ok, pt}
    end
  end

  defp decode_bls_vkey(bin) when is_binary(bin) and byte_size(bin) == 192 do
    with {:ok, pt} <- G2.deserialize(bin) do
      if G2.is_zero?(pt), do: {:error, :invalid_bls_vkey}, else: {:ok, pt}
    end
  end

  defp decode_bls_vkey(_), do: {:error, :invalid_bls_vkey_size}

  defp maybe_verify_seat_pop(_vkey, nil), do: :ok
  defp maybe_verify_seat_pop(nil, _pop), do: {:error, :invalid_bls_pop}
  defp maybe_verify_seat_pop(vkey, pop), do: BlsCert.verify_pop(vkey, pop)

  defp check_unique_bls_vkey(nil, seen), do: {:ok, seen}

  defp check_unique_bls_vkey(pt, seen) do
    compressed = G2.compress(pt)

    if MapSet.member?(seen, compressed) do
      {:error, :duplicate_bls_vkey}
    else
      {:ok, MapSet.put(seen, compressed)}
    end
  end

  defp add_rational({n1, d1}, {n2, d2}) do
    reduce_rational(n1 * d2 + n2 * d1, d1 * d2)
  end

  defp reduce_rational(0, _d), do: {0, 1}

  defp reduce_rational(n, d) do
    g = Integer.gcd(n, d)
    {div(n, g), div(d, g)}
  end
end
