defmodule Conformance.DiffFuzz.PlutusProbes do
  alias Conformance.DiffFuzz.CborMutator
  alias Ledger.Rules.Utxow
  alias Ledger.TxDecoder
  alias Plutus.{Data, Flat, Syntax}

  def write_v1_ctx_parity_file!(path) do
    src = build_v1_v2_source(:v1)
    compile_and_write!(src, :v1, "PlutusScriptV1", path)
  end

  def write_v2_ctx_parity_file!(path) do
    src = build_v1_v2_source(:v2)
    compile_and_write!(src, :v2, "PlutusScriptV2", path)
  end

  def write_v3_ctx_parity_file!(path) do
    src = build_v3_source()
    compile_and_write!(src, :v3, "PlutusScriptV3", path)
  end

  def compile_parity_program(version) when version in [:v1, :v2, :v3] do
    src =
      case version do
        :v3 -> build_v3_source()
        _ -> build_v1_v2_source(version)
      end

    {:ok, prog} = Syntax.parse(src, plutus_version: version, protocol_version: 10)
    prog
  end

  def expected_redeemer_cbor(:v1, {:constr, 0, [{:constr, 0, ti_fields}, purpose]}) do
    kept = [purpose | Enum.take(ti_fields, 9)]
    {:raw, Data.to_cbor({:constr, 0, kept})}
  end

  def expected_redeemer_cbor(:v2, {:constr, 0, [{:constr, 0, ti_fields}, purpose]}) do
    kept = [purpose | Enum.take(ti_fields, 9) ++ [Enum.at(ti_fields, 10)]]
    {:bytes, Crypto.blake2b_256(Data.to_cbor({:constr, 0, kept}))}
  end

  def expected_redeemer_cbor(:v3, {:constr, 0, [{:constr, 0, ti_fields}, _r, script_info]}) do
    kept = [
      script_info
      | Enum.take(ti_fields, 9) ++ [Enum.at(ti_fields, 10)] ++ Enum.slice(ti_fields, 12, 4)
    ]

    {:bytes, Crypto.blake2b_256(Data.to_cbor({:constr, 0, kept}))}
  end

  def inspect_raw_tx!(raw_tx, ledger_state, clock, era_history, tip_slot) do
    {:ok, tx} = TxDecoder.decode_tx(raw_tx)
    ctx = %{slot: tip_slot, era_history: era_history, slot_config: clock}
    {:ok, results} = Utxow.inspect_plutus_scripts(tx, ledger_state, ctx)
    results
  end

  def finalize_ctx_parity_seed!(
        raw_tx,
        skey_seeds,
        plutus_v,
        pparams,
        ledger_state,
        clock,
        era_history,
        tip_slot
      ) do
    [%{redeemer_key: target_rk, context_data: ctx_data} | _] =
      inspect_raw_tx!(raw_tx, ledger_state, clock, era_history, tip_slot)
      |> filter_version(plutus_v)

    {:ok, ast0} = CborMutator.decode_tx_ast(raw_tx)
    expected_r = expected_redeemer_cbor(plutus_v, ctx_data)

    ast1 = update_redeemer_entry(ast0, target_rk, expected_r, {10_000_000, 3_000_000_000})

    {mid_raw, _} =
      CborMutator.encode_and_resign(ast1, skey_seeds,
        recompute_sdh: true,
        used_langs: [plutus_v],
        pparams: pparams
      )

    [%{passed?: true, spent_mem: spent_mem, spent_steps: spent_steps} | _] =
      inspect_raw_tx!(mid_raw, ledger_state, clock, era_history, tip_slot)
      |> filter_version(plutus_v)

    {:ok, ast2} = CborMutator.decode_tx_ast(mid_raw)
    ast3 = update_redeemer_entry(ast2, target_rk, expected_r, {spent_mem, spent_steps})

    {final_raw, final_txid} =
      CborMutator.encode_and_resign(ast3, skey_seeds,
        recompute_sdh: true,
        used_langs: [plutus_v],
        pparams: pparams
      )

    [%{passed?: true} | _] =
      inspect_raw_tx!(final_raw, ledger_state, clock, era_history, tip_slot)
      |> filter_version(plutus_v)

    {:ok, final_ast} = CborMutator.decode_tx_ast(final_raw)
    {final_raw, final_ast, final_txid, %{mem: spent_mem, steps: spent_steps}}
  end

  def measure_seed_ex_units!(raw_tx, ledger_state, clock, era_history, tip_slot) do
    [%{passed?: true, spent_mem: mem, spent_steps: steps} | _] =
      inspect_raw_tx!(raw_tx, ledger_state, clock, era_history, tip_slot)

    %{mem: mem, steps: steps}
  end

  def update_redeemer_entry(ast, {target_tag, target_ix}, new_data_term, {new_mem, new_steps}) do
    ex_term = {:array, [{:uint, new_mem}, {:uint, new_steps}]}

    CborMutator.update_wits_uint(ast, 5, fn
      {:map, entries} ->
        updated =
          Enum.map(entries, fn
            {{:array, [{:uint, ^target_tag}, {:uint, ^target_ix}]} = k, {:array, [_d, _ex]}} ->
              {k, {:array, [new_data_term, ex_term]}}

            other ->
              other
          end)

        {:map, updated}

      {:array, entries} ->
        updated =
          Enum.map(entries, fn
            {:array, [{:uint, ^target_tag}, {:uint, ^target_ix}, _d, _ex]} ->
              {:array, [{:uint, target_tag}, {:uint, target_ix}, new_data_term, ex_term]}

            other ->
              other
          end)

        {:array, updated}
    end)
  end

  defp filter_version(results, plutus_v) do
    Enum.filter(results, &(&1.plutus_v == plutus_v))
  end

  defp compile_and_write!(src, version, type_str, path) do
    {:ok, prog} = Syntax.parse(src, plutus_version: version, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    cbor_bytes = Cbor.encode({:bytes, flat})

    env = %{
      "type" => type_str,
      "description" => "",
      "cborHex" => Base.encode16(cbor_bytes, case: :lower)
    }

    File.write!(path, JSON.encode!(env))
  end

  defp build_v1_v2_source(version) do
    tx_id_idx = if version == :v1, do: 9, else: 11

    tx_id_bytes =
      "[ (builtin unBData) [ (force (builtin headList)) [ (force (force (builtin sndPair))) [ (builtin unConstrData) #{uplc_nth("ti_fields", tx_id_idx)} ] ] ] ]"

    tx_id_ok =
      "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) #{tx_id_bytes} ] ] (con integer 32) ]"

    indices =
      if version == :v1 do
        Enum.to_list(0..8)
      else
        Enum.to_list(0..8) ++ [10]
      end

    kept_exprs = [uplc_nth("ctx_fields", 1) | Enum.map(indices, &uplc_nth("ti_fields", &1))]
    packed = "[ [ (builtin constrData) (con integer 0) ] #{uplc_list(kept_exprs)} ]"

    match_ok =
      if version == :v1 do
        "[ [ (builtin equalsData) #{packed} ] r ]"
      else
        digest = "[ (builtin blake2b_256) [ (builtin serialiseData) #{packed} ] ]"
        "[ [ (builtin equalsByteString) #{digest} ] [ (builtin unBData) r ] ]"
      end

    cond_expr = uplc_and(tx_id_ok, match_ok)

    """
    (program 1.0.0
      (lam d
        (lam r
          (lam ctx
            [ (lam ctx_fields
                [ (lam ti_fields
                    (force
                      [ [ [ (force (builtin ifThenElse))
                            #{cond_expr}
                          ]
                          (delay (con unit ()))
                        ]
                        (delay (error))
                      ]
                    )
                  )
                  [ (force (force (builtin sndPair)))
                    [ (builtin unConstrData) #{uplc_nth("ctx_fields", 0)} ]
                  ]
                ]
              )
              [ (force (force (builtin sndPair))) [ (builtin unConstrData) ctx ] ]
            ]
          )
        )
      )
    )
    """
  end

  defp build_v3_source do
    r_expr = uplc_nth("ctx_fields", 1)
    script_info_expr = uplc_nth("ctx_fields", 2)
    tx_id_bytes = "[ (builtin unBData) #{uplc_nth("ti_fields", 11)} ]"

    tx_id_ok =
      "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) #{tx_id_bytes} ] ] (con integer 32) ]"

    indices = Enum.to_list(0..8) ++ [10, 12, 13, 14, 15]
    kept_exprs = [script_info_expr | Enum.map(indices, &uplc_nth("ti_fields", &1))]
    packed = "[ [ (builtin constrData) (con integer 0) ] #{uplc_list(kept_exprs)} ]"
    digest = "[ (builtin blake2b_256) [ (builtin serialiseData) #{packed} ] ]"
    hash_ok = "[ [ (builtin equalsByteString) #{digest} ] [ (builtin unBData) #{r_expr} ] ]"
    cond_expr = uplc_and(tx_id_ok, hash_ok)

    """
    (program 1.1.0
      (lam ctx
        [ (lam ctx_fields
            [ (lam ti_fields
                (force
                  [ [ [ (force (builtin ifThenElse))
                        #{cond_expr}
                      ]
                      (delay (con unit ()))
                    ]
                    (delay (error))
                  ]
                )
              )
              [ (force (force (builtin sndPair)))
                [ (builtin unConstrData) #{uplc_nth("ctx_fields", 0)} ]
              ]
            ]
          )
          [ (force (force (builtin sndPair))) [ (builtin unConstrData) ctx ] ]
        ]
      )
    )
    """
  end

  defp uplc_tail_nth(var, 0), do: var
  defp uplc_tail_nth(var, n), do: "[ (force (builtin tailList)) #{uplc_tail_nth(var, n - 1)} ]"
  defp uplc_nth(var, n), do: "[ (force (builtin headList)) #{uplc_tail_nth(var, n)} ]"

  defp uplc_list(exprs) do
    Enum.reduce(Enum.reverse(exprs), "(con (list data) [])", fn el, acc ->
      "[ [ (force (builtin mkCons)) #{el} ] #{acc} ]"
    end)
  end

  defp uplc_and(a, b) do
    "(force [ [ [ (force (builtin ifThenElse)) #{a} ] (delay #{b}) ] (delay (con bool False)) ])"
  end
end
