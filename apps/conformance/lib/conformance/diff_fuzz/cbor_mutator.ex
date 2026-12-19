defmodule Conformance.DiffFuzz.CborMutator do
  alias Cbor.Annotated
  alias Ledger.{PParams, ScriptIntegrity}

  def decode_tx_ast(raw_cbor) when is_binary(raw_cbor) do
    with {:ok, %Annotated{term: {arr_kind, items}}} when arr_kind in [:array, :array_indef] <-
           Cbor.decode(raw_cbor, max_depth: Cbor.block_max_depth()) do
      terms = Enum.map(items, &annotated_to_term/1)

      case terms do
        [{:map, body_pairs}, {:map, wits_pairs}, {:simple, v}, aux] when v in [20, 21] ->
          {:ok,
           %{
             body: body_pairs,
             wits: wits_pairs,
             is_valid: v == 21,
             aux: aux,
             wire_mode: :four
           }}

        [{:map, body_pairs}, {:map, wits_pairs}, aux] ->
          {:ok,
           %{
             body: body_pairs,
             wits: wits_pairs,
             is_valid: true,
             aux: aux,
             wire_mode: :three
           }}

        _ ->
          {:error, :unexpected_tx_shape}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :not_an_array}
    end
  end

  def annotated_to_term(%Annotated{term: term}), do: term_to_encodable(term)

  defp term_to_encodable({:array, xs}), do: {:array, Enum.map(xs, &annotated_to_term/1)}

  defp term_to_encodable({:array_indef, xs}),
    do: {:array_indef, Enum.map(xs, &annotated_to_term/1)}

  defp term_to_encodable({:map, kvs}) do
    {:map, Enum.map(kvs, fn {k, v} -> {annotated_to_term(k), annotated_to_term(v)} end)}
  end

  defp term_to_encodable({:map_indef, kvs}) do
    {:map_indef, Enum.map(kvs, fn {k, v} -> {annotated_to_term(k), annotated_to_term(v)} end)}
  end

  defp term_to_encodable({:tag, t, inner}), do: {:tag, t, annotated_to_term(inner)}

  defp term_to_encodable({:bytes_indef, chunks}) do
    {:bytes_indef,
     Enum.map(chunks, fn
       %Annotated{term: {:bytes, b}} -> b
       b when is_binary(b) -> b
     end)}
  end

  defp term_to_encodable({:text_indef, chunks}) do
    {:text_indef,
     Enum.map(chunks, fn
       %Annotated{term: {:text, t}} -> t
       t when is_binary(t) -> t
     end)}
  end

  defp term_to_encodable(other), do: other

  def encode_and_resign(ast, skey_seeds, opts \\ []) do
    resign? = Keyword.get(opts, :resign, true)
    recompute_sdh? = Keyword.get(opts, :recompute_sdh, false)
    used_langs = Keyword.get(opts, :used_langs, [])
    pparams = Keyword.get(opts, :pparams, %PParams{})
    indef_body? = Keyword.get(opts, :indef_body, false)
    indef_outer? = Keyword.get(opts, :indef_outer, false)
    wire_mode = Keyword.get(opts, :wire_mode, Map.get(ast, :wire_mode, :four))
    trailing = Keyword.get(opts, :trailing_bytes, <<>>)

    wits_with_sdh = ast.wits

    body_pairs =
      if recompute_sdh? do
        recompute_script_data_hash(ast.body, wits_with_sdh, used_langs, pparams)
      else
        ast.body
      end

    body_term = if indef_body?, do: {:map_indef, body_pairs}, else: {:map, body_pairs}
    body_raw = Cbor.encode(body_term)
    tx_id = Crypto.blake2b_256(body_raw)

    final_wits_pairs =
      if resign? and skey_seeds != [] do
        vkey_wits =
          Enum.map(skey_seeds, fn seed ->
            vkey = pub_key!(seed)
            {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)
            {:array, [{:bytes, vkey}, {:bytes, sig}]}
          end)

        put_map_entry(wits_with_sdh, {:uint, 0}, {:array, vkey_wits})
      else
        wits_with_sdh
      end

    is_valid_term = if ast.is_valid, do: {:simple, 21}, else: {:simple, 20}

    outer_items =
      case wire_mode do
        :three ->
          [{:raw, body_raw}, {:map, final_wits_pairs}, ast.aux]

        _ ->
          [{:raw, body_raw}, {:map, final_wits_pairs}, is_valid_term, ast.aux]
      end

    outer_term = if indef_outer?, do: {:array_indef, outer_items}, else: {:array, outer_items}
    raw_tx = Cbor.encode(outer_term) <> trailing
    {raw_tx, tx_id}
  end

  def recompute_script_data_hash(body_pairs, wits_pairs, used_langs, %PParams{} = pp) do
    redeemers_raw =
      case find_map_entry(wits_pairs, {:uint, 5}) do
        nil -> nil
        val -> Cbor.encode(val)
      end

    datums_raw =
      case find_map_entry(wits_pairs, {:uint, 4}) do
        nil -> nil
        val -> Cbor.encode(val)
      end

    case ScriptIntegrity.compute(redeemers_raw, datums_raw, used_langs, pp) do
      {:ok, nil} ->
        delete_map_entry(body_pairs, {:uint, 11})

      {:ok, hash} ->
        put_map_entry(body_pairs, {:uint, 11}, {:bytes, hash})

      {:error, _} ->
        body_pairs
    end
  end

  def find_map_entry(pairs, target_key) do
    case Enum.find(pairs, fn {k, _v} -> k == target_key end) do
      {_, v} -> v
      nil -> nil
    end
  end

  def put_map_entry(pairs, key, val) do
    if Enum.any?(pairs, fn {k, _} -> k == key end) do
      Enum.map(pairs, fn
        {^key, _} -> {key, val}
        other -> other
      end)
    else
      pairs ++ [{key, val}]
    end
  end

  def delete_map_entry(pairs, key) do
    Enum.reject(pairs, fn {k, _} -> k == key end)
  end

  def update_body_uint(ast, key, fun) when is_integer(key) do
    k = {:uint, key}
    cur = find_map_entry(ast.body, k)
    %{ast | body: put_map_entry(ast.body, k, fun.(cur))}
  end

  def update_wits_uint(ast, key, fun) when is_integer(key) do
    k = {:uint, key}
    cur = find_map_entry(ast.wits, k)
    %{ast | wits: put_map_entry(ast.wits, k, fun.(cur))}
  end

  def put_body_uint(ast, key, val) when is_integer(key) do
    %{ast | body: put_map_entry(ast.body, {:uint, key}, val)}
  end

  def put_wits_uint(ast, key, val) when is_integer(key) do
    %{ast | wits: put_map_entry(ast.wits, {:uint, key}, val)}
  end

  def get_body_uint(ast, key) when is_integer(key) do
    find_map_entry(ast.body, {:uint, key})
  end

  def get_wits_uint(ast, key) when is_integer(key) do
    find_map_entry(ast.wits, {:uint, key})
  end

  def parse_txin_tuple(txin_str) when is_binary(txin_str) do
    [txid_hex, idx_str] = String.split(txin_str, "#")
    {Base.decode16!(txid_hex, case: :mixed), String.to_integer(idx_str)}
  end

  def txin_cbor({txid_bytes, idx}) when is_binary(txid_bytes) and is_integer(idx) do
    {:array, [{:bytes, txid_bytes}, {:uint, idx}]}
  end

  def swap_input_utxo(
        ast,
        {old_id, old_idx},
        {new_id, new_idx},
        new_input_lovelace,
        old_input_lovelace
      ) do
    delta = new_input_lovelace - old_input_lovelace

    ast =
      update_body_uint(ast, 0, fn inputs_term ->
        replace_in_set(inputs_term, fn
          {:array, [{:bytes, ^old_id}, {:uint, ^old_idx}]} ->
            {:array, [{:bytes, new_id}, {:uint, new_idx}]}

          other ->
            other
        end)
      end)

    if delta == 0 do
      ast
    else
      adjust_last_output_lovelace(ast, delta)
    end
  end

  def adjust_last_output_lovelace(ast, delta) do
    update_body_uint(ast, 1, fn
      {:array, outputs} when outputs != [] ->
        {prefix, [last]} = Enum.split(outputs, length(outputs) - 1)
        {:array, prefix ++ [adjust_output_lovelace(last, delta)]}

      other ->
        other
    end)
  end

  def adjust_output_lovelace({:map, kvs}, delta) do
    next_kvs =
      Enum.map(kvs, fn
        {{:uint, 1}, {:uint, coin}} ->
          {{:uint, 1}, {:uint, max(coin + delta, 0)}}

        {{:uint, 1}, {:array, [{:uint, coin} | rest]}} ->
          {{:uint, 1}, {:array, [{:uint, max(coin + delta, 0)} | rest]}}

        other ->
          other
      end)

    {:map, next_kvs}
  end

  def adjust_output_lovelace({:array, [addr, {:uint, coin}]}, delta) do
    {:array, [addr, {:uint, max(coin + delta, 0)}]}
  end

  def adjust_output_lovelace({:array, [addr, {:array, [{:uint, coin} | rest]}]}, delta) do
    {:array, [addr, {:array, [{:uint, max(coin + delta, 0)} | rest]}]}
  end

  def adjust_output_lovelace(other, _delta), do: other

  def replace_in_set({:tag, 258, {:array, items}}, fun) do
    {:tag, 258, {:array, Enum.map(items, fun)}}
  end

  def replace_in_set({:array, items}, fun) do
    {:array, Enum.map(items, fun)}
  end

  def replace_in_set(other, _fun), do: other

  def unwrap_set_items({:tag, 258, {:array, items}}), do: {true, items}
  def unwrap_set_items({:array, items}), do: {false, items}
  def unwrap_set_items({:array_indef, items}), do: {false, items}
  def unwrap_set_items(_), do: {false, []}

  def pub_key!(seed) when byte_size(seed) == 32 do
    {:ok, vk} = Crypto.ed25519_derive_public(seed)
    vk
  end
end
