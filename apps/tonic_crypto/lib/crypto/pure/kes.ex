defmodule Crypto.Pure.Kes do
  import Bitwise

  alias Crypto.Pure.{Blake2b, Ed25519}

  @depth 6
  @max_periods 64
  @sk_body_size 608
  @sig_size 448

  def keygen(seed) when byte_size(seed) == 32 do
    {body, pk} = keygen_tree(@depth, seed)
    {:ok, {<<body::binary, 0::big-unsigned-size(32)>>, pk}}
  end

  def keygen(_), do: {:error, :invalid_length}

  def sign(<<body::binary-size(@sk_body_size), period::big-unsigned-size(32)>>, msg)
      when is_binary(msg) do
    if period >= @max_periods do
      {:error, :invalid_key}
    else
      {:ok, sign_tree(@depth, body, msg)}
    end
  end

  def sign(_, _), do: {:error, :invalid_length}

  def update(<<body::binary-size(@sk_body_size), period::big-unsigned-size(32)>>) do
    cond do
      period >= @max_periods ->
        {:error, :invalid_key}

      period + 1 == @max_periods ->
        :expired

      true ->
        next_body = update_tree(@depth, body, period)
        {:ok, <<next_body::binary, period + 1::big-unsigned-size(32)>>}
    end
  end

  def update(_), do: {:error, :invalid_length}

  def verify(pk, period, msg, sig)
      when byte_size(pk) == 32 and is_integer(period) and period >= 0 and period < @max_periods and
             is_binary(msg) and byte_size(sig) == @sig_size do
    verify_tree(@depth, pk, period, msg, sig)
  end

  def verify(_, _, _, _), do: false

  defp keygen_tree(0, seed) do
    {:ok, pk} = Ed25519.derive_public(seed)
    {seed, pk}
  end

  defp keygen_tree(d, seed) when d > 0 do
    {left_seed, right_seed} = split_seed(seed)
    {sub_sk, pk0} = keygen_tree(d - 1, left_seed)
    {_unused_sk1, pk1} = keygen_tree(d - 1, right_seed)
    pk = Blake2b.blake2b_256(<<pk0::binary, pk1::binary>>)
    {<<sub_sk::binary, right_seed::binary, pk0::binary, pk1::binary>>, pk}
  end

  defp sign_tree(0, seed, msg) do
    {:ok, sig} = Ed25519.sign(seed, msg)
    sig
  end

  defp sign_tree(d, body, msg) when d > 0 do
    sub_size = tree_sk_size(d - 1)

    <<sub_sk::binary-size(sub_size), _right_seed::binary-size(32), pk0::binary-size(32),
      pk1::binary-size(32)>> = body

    sigma = sign_tree(d - 1, sub_sk, msg)
    <<sigma::binary, pk0::binary, pk1::binary>>
  end

  defp update_tree(d, body, period) when d > 0 do
    sub_size = tree_sk_size(d - 1)
    half = 1 <<< (d - 1)

    <<sub_sk::binary-size(sub_size), right_seed::binary-size(32), pk0::binary-size(32),
      pk1::binary-size(32)>> = body

    next_period = period + 1

    cond do
      next_period < half ->
        next_sub = update_tree(d - 1, sub_sk, period)
        <<next_sub::binary, right_seed::binary, pk0::binary, pk1::binary>>

      next_period == half ->
        {next_sub, _} = keygen_tree(d - 1, right_seed)
        zero32 = :binary.copy(<<0>>, 32)
        <<next_sub::binary, zero32::binary, pk0::binary, pk1::binary>>

      true ->
        next_sub = update_tree(d - 1, sub_sk, period - half)
        <<next_sub::binary, right_seed::binary, pk0::binary, pk1::binary>>
    end
  end

  defp verify_tree(0, pk, 0, msg, sig) do
    Ed25519.verify(pk, msg, sig)
  end

  defp verify_tree(d, pk, period, msg, sig) when d > 0 do
    sub_sig_size = tree_sig_size(d - 1)
    half = 1 <<< (d - 1)

    <<sigma::binary-size(sub_sig_size), pk0::binary-size(32), pk1::binary-size(32)>> = sig

    if Blake2b.blake2b_256(<<pk0::binary, pk1::binary>>) == pk do
      if period < half do
        verify_tree(d - 1, pk0, period, msg, sigma)
      else
        verify_tree(d - 1, pk1, period - half, msg, sigma)
      end
    else
      false
    end
  end

  defp split_seed(seed) do
    left = Blake2b.blake2b_256(<<1, seed::binary>>)
    right = Blake2b.blake2b_256(<<2, seed::binary>>)
    {left, right}
  end

  defp tree_sk_size(d), do: 32 + d * 96
  defp tree_sig_size(d), do: 64 + d * 64
end
