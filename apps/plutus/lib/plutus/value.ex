defmodule Plutus.Value do
  import Bitwise

  @min_qty -(1 <<< 127)
  @max_qty (1 <<< 127) - 1
  @max_key_len 32
  @max_value_data_size 40_000

  def empty, do: {:value, [], 0, 0}

  def from_entries(entries) when is_list(entries) do
    with {:ok, validated} <- validate_currencies(entries, nil, []) do
      {size, neg_count} = count_stats(validated)
      {:ok, {:value, validated, size, neg_count}}
    end
  end

  def check_quantity_range(qty) when is_integer(qty) do
    if qty >= @min_qty and qty <= @max_qty do
      :ok
    else
      {:error, :quantity_out_of_bounds}
    end
  end

  def size_log({:value, entries, _size, _neg_count}) do
    outer_size = length(entries)

    max_inner =
      Enum.reduce(entries, 0, fn {_ccy, tokens}, acc ->
        max(acc, length(tokens))
      end)

    log_size(outer_size) + log_size(max_inner)
  end

  def total_size({:value, _entries, size, _neg_count}), do: size

  def lookup_coin({:value, entries, _size, _neg_count}, ccy, tok)
      when is_binary(ccy) and is_binary(tok) do
    lookup_ccy(entries, ccy, tok)
  end

  def insert_coin(ccy, tok, qty, {:value, entries, _size, _neg_count} = val)
      when is_binary(ccy) and is_binary(tok) and is_integer(qty) do
    with :ok <- if(qty == 0, do: :ok, else: check_quantity_range(qty)) do
      cond do
        byte_size(ccy) > @max_key_len or byte_size(tok) > @max_key_len ->
          if qty == 0 do
            {:ok, val}
          else
            {:error, :invalid_key}
          end

        true ->
          new_entries = insert_ccy(entries, ccy, tok, qty)
          {size, neg_count} = count_stats(new_entries)
          {:ok, {:value, new_entries, size, neg_count}}
      end
    end
  end

  def union_value({:value, e1, _s1, _n1}, {:value, e2, _s2, _n2}) do
    with {:ok, merged} <- merge_currencies(e1, e2, []) do
      {size, neg_count} = count_stats(merged)
      {:ok, {:value, merged, size, neg_count}}
    end
  end

  def value_contains({:value, _e1, _s1, n1}, _v2) when n1 > 0 do
    {:error, :first_value_negative}
  end

  def value_contains(_v1, {:value, _e2, _s2, n2}) when n2 > 0 do
    {:error, :second_value_negative}
  end

  def value_contains({:value, _e1, s1, _n1}, {:value, _e2, s2, _n2}) when s1 < s2 do
    {:ok, false}
  end

  def value_contains({:value, e1, _s1, _n1}, {:value, e2, _s2, _n2}) do
    {:ok, currencies_contain?(e1, e2)}
  end

  def scale_value(0, _val), do: {:ok, empty()}

  def scale_value(scalar, {:value, entries, _size, _neg_count}) when is_integer(scalar) do
    with {:ok, scaled} <- scale_currencies(entries, scalar, []) do
      {size, neg_count} = count_stats(scaled)
      {:ok, {:value, scaled, size, neg_count}}
    end
  end

  def value_data({:value, _entries, size, _neg_count}) when size > @max_value_data_size do
    {:error, :value_data_max_size_exceeded}
  end

  def value_data({:value, entries, _size, _neg_count}) do
    outer =
      Enum.map(entries, fn {ccy, tokens} ->
        inner =
          Enum.map(tokens, fn {tok, qty} ->
            {{:b, tok}, {:i, qty}}
          end)

        {{:b, ccy}, {:map, inner}}
      end)

    {:ok, {:map, outer}}
  end

  def un_value_data({:map, outer_pairs}) do
    with {:ok, entries} <- un_value_currencies(outer_pairs, nil, []) do
      {size, neg_count} = count_stats(entries)
      {:ok, {:value, entries, size, neg_count}}
    end
  end

  def un_value_data(_), do: {:error, :non_map_constructor}

  def count_stats(entries) do
    Enum.reduce(entries, {0, 0}, fn {_ccy, tokens}, {sz, neg} ->
      Enum.reduce(tokens, {sz, neg}, fn {_tok, qty}, {s, n} ->
        {s + 1, if(qty < 0, do: n + 1, else: n)}
      end)
    end)
  end

  defp log_size(0), do: 0
  defp log_size(n), do: Plutus.Data.bit_length(n)

  defp validate_currencies([], _prev, acc), do: {:ok, Enum.reverse(acc)}

  defp validate_currencies([{ccy, tokens} | rest], prev, acc)
       when is_binary(ccy) and is_list(tokens) do
    cond do
      byte_size(ccy) > @max_key_len ->
        {:error, :invalid_key}

      prev != nil and prev >= ccy ->
        {:error, :currency_not_ascending}

      tokens == [] ->
        {:error, :empty_inner_map}

      true ->
        with {:ok, valid_tokens} <- validate_tokens(tokens, nil, []) do
          validate_currencies(rest, ccy, [{ccy, valid_tokens} | acc])
        end
    end
  end

  defp validate_currencies(_, _, _), do: {:error, :invalid_value}

  defp validate_tokens([], _prev, acc), do: {:ok, Enum.reverse(acc)}

  defp validate_tokens([{tok, qty} | rest], prev, acc)
       when is_binary(tok) and is_integer(qty) do
    cond do
      byte_size(tok) > @max_key_len ->
        {:error, :invalid_key}

      prev != nil and prev >= tok ->
        {:error, :token_not_ascending}

      qty == 0 ->
        {:error, :zero_quantity}

      true ->
        with :ok <- check_quantity_range(qty) do
          validate_tokens(rest, tok, [{tok, qty} | acc])
        end
    end
  end

  defp validate_tokens(_, _, _), do: {:error, :invalid_value}

  defp lookup_ccy([], _ccy, _tok), do: 0

  defp lookup_ccy([{c, tokens} | _rest], ccy, tok) when c == ccy do
    lookup_tok(tokens, tok)
  end

  defp lookup_ccy([{c, _} | _rest], ccy, _tok) when c > ccy, do: 0
  defp lookup_ccy([_ | rest], ccy, tok), do: lookup_ccy(rest, ccy, tok)

  defp lookup_tok([], _tok), do: 0
  defp lookup_tok([{t, qty} | _rest], tok) when t == tok, do: qty
  defp lookup_tok([{t, _} | _rest], tok) when t > tok, do: 0
  defp lookup_tok([_ | rest], tok), do: lookup_tok(rest, tok)

  defp insert_ccy([], _ccy, _tok, 0), do: []
  defp insert_ccy([], ccy, tok, qty), do: [{ccy, [{tok, qty}]}]

  defp insert_ccy([{c, tokens} | rest], ccy, tok, qty) when c < ccy do
    [{c, tokens} | insert_ccy(rest, ccy, tok, qty)]
  end

  defp insert_ccy([{c, tokens} | rest], ccy, tok, qty) when c == ccy do
    case insert_tok(tokens, tok, qty) do
      [] -> rest
      new_tokens -> [{c, new_tokens} | rest]
    end
  end

  defp insert_ccy(entries, _ccy, _tok, 0), do: entries
  defp insert_ccy(entries, ccy, tok, qty), do: [{ccy, [{tok, qty}]} | entries]

  defp insert_tok([], _tok, 0), do: []
  defp insert_tok([], tok, qty), do: [{tok, qty}]

  defp insert_tok([{t, q} | rest], tok, qty) when t < tok do
    [{t, q} | insert_tok(rest, tok, qty)]
  end

  defp insert_tok([{t, _q} | rest], tok, 0) when t == tok, do: rest
  defp insert_tok([{t, _q} | rest], tok, qty) when t == tok, do: [{tok, qty} | rest]
  defp insert_tok(tokens, _tok, 0), do: tokens
  defp insert_tok(tokens, tok, qty), do: [{tok, qty} | tokens]

  defp merge_currencies([], e2, acc), do: {:ok, Enum.reverse(acc, e2)}
  defp merge_currencies(e1, [], acc), do: {:ok, Enum.reverse(acc, e1)}

  defp merge_currencies([{c1, t1} | r1], [{c2, _} | _] = e2, acc) when c1 < c2 do
    merge_currencies(r1, e2, [{c1, t1} | acc])
  end

  defp merge_currencies([{c1, _} | _] = e1, [{c2, t2} | r2], acc) when c1 > c2 do
    merge_currencies(e1, r2, [{c2, t2} | acc])
  end

  defp merge_currencies([{c, t1} | r1], [{c, t2} | r2], acc) do
    with {:ok, merged_tokens} <- merge_tokens(t1, t2, []) do
      next_acc = if merged_tokens == [], do: acc, else: [{c, merged_tokens} | acc]
      merge_currencies(r1, r2, next_acc)
    end
  end

  defp merge_tokens([], t2, acc), do: {:ok, Enum.reverse(acc, t2)}
  defp merge_tokens(t1, [], acc), do: {:ok, Enum.reverse(acc, t1)}

  defp merge_tokens([{n1, q1} | r1], [{n2, _} | _] = t2, acc) when n1 < n2 do
    merge_tokens(r1, t2, [{n1, q1} | acc])
  end

  defp merge_tokens([{n1, _} | _] = t1, [{n2, q2} | r2], acc) when n1 > n2 do
    merge_tokens(t1, r2, [{n2, q2} | acc])
  end

  defp merge_tokens([{n, q1} | r1], [{n, q2} | r2], acc) do
    sum = q1 + q2

    with :ok <- check_quantity_range(sum) do
      next_acc = if sum == 0, do: acc, else: [{n, sum} | acc]
      merge_tokens(r1, r2, next_acc)
    end
  end

  defp currencies_contain?(_e1, []), do: true
  defp currencies_contain?([], _e2), do: false

  defp currencies_contain?([{c1, _} | r1], [{c2, _} | _] = e2) when c1 < c2 do
    currencies_contain?(r1, e2)
  end

  defp currencies_contain?([{c1, _} | _], [{c2, _} | _]) when c1 > c2, do: false

  defp currencies_contain?([{c, t1} | r1], [{c, t2} | r2]) do
    tokens_contain?(t1, t2) and currencies_contain?(r1, r2)
  end

  defp tokens_contain?(_t1, []), do: true
  defp tokens_contain?([], _t2), do: false

  defp tokens_contain?([{n1, _} | r1], [{n2, _} | _] = t2) when n1 < n2 do
    tokens_contain?(r1, t2)
  end

  defp tokens_contain?([{n1, _} | _], [{n2, _} | _]) when n1 > n2, do: false

  defp tokens_contain?([{n, q1} | r1], [{n, q2} | r2]) do
    q1 >= q2 and tokens_contain?(r1, r2)
  end

  defp scale_currencies([], _scalar, acc), do: {:ok, Enum.reverse(acc)}

  defp scale_currencies([{ccy, tokens} | rest], scalar, acc) do
    with {:ok, scaled_tokens} <- scale_tokens(tokens, scalar, []) do
      next_acc = if scaled_tokens == [], do: acc, else: [{ccy, scaled_tokens} | acc]
      scale_currencies(rest, scalar, next_acc)
    end
  end

  defp scale_tokens([], _scalar, acc), do: {:ok, Enum.reverse(acc)}

  defp scale_tokens([{tok, qty} | rest], scalar, acc) do
    prod = qty * scalar

    with :ok <- check_quantity_range(prod) do
      next_acc = if prod == 0, do: acc, else: [{tok, prod} | acc]
      scale_tokens(rest, scalar, next_acc)
    end
  end

  defp un_value_currencies([], _prev, acc), do: {:ok, Enum.reverse(acc)}

  defp un_value_currencies([{{:b, ccy}, {:map, inner}} | rest], prev, acc) do
    cond do
      byte_size(ccy) > @max_key_len ->
        {:error, :invalid_key}

      prev != nil and prev >= ccy ->
        {:error, :currency_not_ascending}

      inner == [] ->
        {:error, :empty_inner_map}

      true ->
        with {:ok, tokens} <- un_value_tokens(inner, nil, []) do
          un_value_currencies(rest, ccy, [{ccy, tokens} | acc])
        end
    end
  end

  defp un_value_currencies([{{:b, _}, _} | _], _prev, _acc), do: {:error, :non_map_constructor}
  defp un_value_currencies([{_, _} | _], _prev, _acc), do: {:error, :non_bytestring_constructor}

  defp un_value_tokens([], _prev, acc), do: {:ok, Enum.reverse(acc)}

  defp un_value_tokens([{{:b, tok}, {:i, qty}} | rest], prev, acc) do
    cond do
      byte_size(tok) > @max_key_len ->
        {:error, :invalid_key}

      prev != nil and prev >= tok ->
        {:error, :token_not_ascending}

      qty == 0 ->
        {:error, :invalid_quantity}

      true ->
        with :ok <- check_quantity_range(qty) do
          un_value_tokens(rest, tok, [{tok, qty} | acc])
        end
    end
  end

  defp un_value_tokens([{{:b, _}, _} | _], _prev, _acc), do: {:error, :non_integer_constructor}
  defp un_value_tokens([{_, _} | _], _prev, _acc), do: {:error, :non_bytestring_constructor}
end
