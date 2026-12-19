defmodule Conformance.DiffFuzz.Mutators do
  alias Codec.Conway.Certificates
  alias Conformance.DiffFuzz.{CborMutator, LedgerGovMutators, WireCryptoMutators}
  alias Ledger.{Fee, TxDecoder}
  alias Ledger.Rules.Utxo

  def wire_crypto_matrix_cases(seeds, devnet) do
    WireCryptoMutators.cases(seeds, devnet)
  end

  def ledger_gov_cases(seeds, devnet) do
    LedgerGovMutators.cases(seeds, devnet)
  end

  def boundary_cases(seeds, devnet) do
    pparams = devnet.pparams
    tip_slot = Map.get(devnet.frozen_tip || %{}, "slot", 10)
    extra_seed = devnet.keys.extra_skey.seed
    utxo1_vkh = devnet.keys.utxo1_vkh
    v1_utxo_tuple = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.v1_utxos, 0))
    ma_utxo_tuple = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.ma_utxos, 1))

    [
      case_ast("wire_3elem_valid", :plain_ada, fn ast ->
        {ast, [wire_mode: :three]}
      end),
      case_ast("wire_3elem_with_meta", :plain_with_metadata, fn ast ->
        {ast, [wire_mode: :three]}
      end),
      case_ast("indef_outer_array", :plain_ada, fn ast ->
        {ast, [indef_outer: true]}
      end),
      case_ast("indef_body_map", :plain_ada, fn ast ->
        {ast, [indef_body: true]}
      end),
      case_ast("untagged_inputs_list", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {_, items} = CborMutator.unwrap_set_items(t)
            {:array, items}
          end)

        {ast, []}
      end),
      case_ast("tagged258_inputs_set", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {_, items} = CborMutator.unwrap_set_items(t)
            {:tag, 258, {:array, items}}
          end)

        {ast, []}
      end),
      case_raw("wire_2elem", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        {:ok, Cbor.encode({:array, [{:raw, body_raw}, {:map, wits_pairs}]})}
      end),
      case_raw("wire_5elem", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)

        {:ok,
         Cbor.encode(
           {:array, [{:raw, body_raw}, {:map, wits_pairs}, {:simple, 21}, ast.aux, {:uint, 0}]}
         )}
      end),
      case_raw("trailing_bytes_1", :plain_ada, fn ast, seed ->
        {raw, _} = CborMutator.encode_and_resign(ast, seed.skey_seeds, trailing_bytes: <<0x00>>)
        {:ok, raw}
      end),
      case_raw("non_canonical_empty_bytes", :plain_ada, fn _ast, _seed ->
        {:ok, <<0x69, 0x6E, 0x76, 0x61, 0x6C, 0x69, 0x64>>}
      end),
      case_raw("duplicate_body_key_2", :plain_ada, fn ast, seed ->
        dup_body = ast.body ++ [{{:uint, 2}, {:uint, 999_999}}]
        {raw, _} = CborMutator.encode_and_resign(%{ast | body: dup_body}, seed.skey_seeds)
        {:ok, raw}
      end),
      case_ast("unknown_body_key_99", :plain_ada, fn ast ->
        {%{ast | body: ast.body ++ [{{:uint, 99}, {:uint, 1}}]}, []}
      end),
      case_ast("shelley_update_key_6_in_conway", :plain_ada, fn ast ->
        {%{ast | body: ast.body ++ [{{:uint, 6}, {:array, [{:map, []}, {:uint, 0}]}}]}, []}
      end),
      case_ast("unknown_wits_key_8", :plain_ada, fn ast ->
        {%{ast | wits: ast.wits ++ [{{:uint, 8}, {:array, [{:uint, 1}]}}]}, []}
      end),
      case_ast("empty_tag258_ref_inputs", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 18, fn _ -> {:tag, 258, {:array, []}} end), []}
      end),
      case_ast("empty_tag258_req_signers", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 14, fn _ -> {:tag, 258, {:array, []}} end), []}
      end),
      case_ast("duplicate_input_in_set", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {tagged?, items} = CborMutator.unwrap_set_items(t)
            dup = items ++ Enum.take(items, 1)
            if tagged?, do: {:tag, 258, {:array, dup}}, else: {:array, dup}
          end)

        {ast, []}
      end),
      case_raw("duplicate_vkey_witness", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        {_, items} = CborMutator.unwrap_set_items(wits_entry)

        next_wits =
          CborMutator.put_map_entry(
            wits_pairs,
            {:uint, 0},
            {:array, items ++ Enum.take(items, 1)}
          )

        {:ok,
         Cbor.encode({:array, [{:raw, body_raw}, {:map, next_wits}, {:simple, 21}, ast.aux]})}
      end),
      case_ast("fee_exact_minus_1", :plain_ada, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)

        ast =
          ast
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, max(fee - 1, 0)} end)
          |> CborMutator.adjust_last_output_lovelace(1)

        {ast, []}
      end),
      case_ast("fee_zero_balanced", :plain_ada, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)

        ast =
          ast
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, 0} end)
          |> CborMutator.adjust_last_output_lovelace(fee)

        {ast, []}
      end),
      case_ast("fee_plus_1_unbalanced", :plain_ada, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)
        {CborMutator.update_body_uint(ast, 2, fn _ -> {:uint, fee + 1} end), []}
      end),
      case_ast("output_plus_1_unbalanced", :plain_ada, fn ast ->
        {CborMutator.adjust_last_output_lovelace(ast, 1), []}
      end),
      case_ast("output_lovelace_zero", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_lovelace(first, 0) | rest]}
          end)

        {ast, []}
      end),
      case_ast("output_below_min_utxo_900k", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_lovelace(first, 900_000) | rest]}
          end)

        {ast, []}
      end),
      case_ast("output_wrong_network_mainnet_addr", :plain_ada, fn ast ->
        mainnet_addr = <<0x61>> <> devnet.keys.utxo1_vkh

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_addr(first, mainnet_addr) | rest]}
          end)

        {ast, []}
      end),
      case_ast("output_short_addr_28b", :plain_ada, fn ast ->
        short_addr = <<0x60>> <> binary_part(devnet.keys.utxo1_vkh, 0, 27)

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_addr(first, short_addr) | rest]}
          end)

        {ast, []}
      end),
      case_ast("output_overlong_addr_58b", :plain_ada, fn ast ->
        over_addr = <<0x00>> <> :binary.copy(<<0x22>>, 57)

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_addr(first, over_addr) | rest]}
          end)

        {ast, []}
      end),
      case_ast("network_id_field_mismatch_mainnet", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 15, fn _ -> {:uint, 1} end), []}
      end),
      case_ast("network_id_field_testnet_valid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 15, fn _ -> {:uint, 0} end), []}
      end),
      case_ast("output_zero_multiasset_qty", :multi_asset, fn ast ->
        pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
        aname = Base.decode16!(devnet.utxos.token_name_hex, case: :lower)

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            zero_ma = {:map, [{{:bytes, pid}, {:map, [{{:bytes, aname}, {:uint, 0}}]}}]}
            {:array, [set_output_multiasset(first, zero_ma) | rest]}
          end)

        {ast, []}
      end),
      case_ast("output_empty_multiasset_map", :multi_asset, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_multiasset(first, {:map, []}) | rest]}
          end)

        {ast, []}
      end),
      case_ast("mint_zero_qty", :multi_asset, fn ast ->
        pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
        aname = Base.decode16!(devnet.utxos.token_name_hex, case: :lower)

        ast =
          CborMutator.update_body_uint(ast, 9, fn _ ->
            {:map, [{{:bytes, pid}, {:map, [{{:bytes, aname}, {:uint, 0}}]}}]}
          end)

        {ast, []}
      end),
      case_ast("empty_inputs", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 0, fn _ -> {:array, []} end), []}
      end),
      case_ast("nonexistent_input_txid", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn _ ->
            {:array, [{:array, [{:bytes, :binary.copy(<<0x99>>, 32)}, {:uint, 0}]}]}
          end)

        {ast, []}
      end),
      case_ast("nonexistent_input_idx", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {_, [first | _]} = CborMutator.unwrap_set_items(t)
            {:array, [txid_b, _]} = first
            {:array, [{:array, [txid_b, {:uint, 999}]}]}
          end)

        {ast, []}
      end),
      case_ast("ref_input_same_as_spend_input_pv10", :plain_ada, fn ast ->
        inp_t = CborMutator.get_body_uint(ast, 0)
        {_, items} = CborMutator.unwrap_set_items(inp_t)
        {CborMutator.update_body_uint(ast, 18, fn _ -> {:tag, 258, {:array, items}} end), []}
      end),
      case_ast("ref_input_nonexistent", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 18, fn _ ->
            {:tag, 258, {:array, [{:array, [{:bytes, :binary.copy(<<0x44>>, 32)}, {:uint, 0}]}]}}
          end)

        {ast, []}
      end),
      case_ast("missing_vkey_witness", :plain_ada, fn ast ->
        ast = CborMutator.update_wits_uint(ast, 0, fn _ -> {:array, []} end)
        {ast, [resign: false]}
      end),
      case_raw("corrupted_signature_1bit", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})

        {_, [{:array, [vk, {:bytes, <<b0, rest::binary>>}]} | more]} =
          CborMutator.unwrap_set_items(wits_entry)

        bad_sig = <<Bitwise.bxor(b0, 1)>> <> rest

        next_wits =
          CborMutator.put_map_entry(
            wits_pairs,
            {:uint, 0},
            {:array, [{:array, [vk, {:bytes, bad_sig}]} | more]}
          )

        {:ok,
         Cbor.encode({:array, [{:raw, body_raw}, {:map, next_wits}, {:simple, 21}, ast.aux]})}
      end),
      case_ast("extra_unrelated_vkey_witness", :plain_ada, fn ast ->
        extra_vkey = CborMutator.pub_key!(extra_seed)
        {ast, [extra_signers: [{extra_seed, extra_vkey}]]}
      end),
      case_raw("vkey_wrong_len_31b", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        {_, [{:array, [{:bytes, vk}, sig]} | _]} = CborMutator.unwrap_set_items(wits_entry)

        bad_wits =
          CborMutator.put_map_entry(
            wits_pairs,
            {:uint, 0},
            {:array, [{:array, [{:bytes, binary_part(vk, 0, 31)}, sig]}]}
          )

        {:ok, Cbor.encode({:array, [{:raw, body_raw}, {:map, bad_wits}, {:simple, 21}, ast.aux]})}
      end),
      case_raw("sig_wrong_len_63b", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        {_, [{:array, [vk, {:bytes, sig}]} | _]} = CborMutator.unwrap_set_items(wits_entry)

        bad_wits =
          CborMutator.put_map_entry(
            wits_pairs,
            {:uint, 0},
            {:array, [{:array, [vk, {:bytes, binary_part(sig, 0, 63)}]}]}
          )

        {:ok, Cbor.encode({:array, [{:raw, body_raw}, {:map, bad_wits}, {:simple, 21}, ast.aux]})}
      end),
      case_ast("required_signer_present_signed", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 14, fn _ ->
           {:tag, 258, {:array, [{:bytes, utxo1_vkh}]}}
         end), []}
      end),
      case_ast("required_signer_missing_witness", :plain_ada, fn ast ->
        extra_vkh = Crypto.blake2b_224(CborMutator.pub_key!(extra_seed))

        {CborMutator.update_body_uint(ast, 14, fn _ ->
           {:tag, 258, {:array, [{:bytes, extra_vkh}]}}
         end), []}
      end),
      case_ast("required_signer_overlong_56b", :plain_ada, fn ast ->
        over = :binary.copy(<<0xAA>>, 56)

        {CborMutator.update_body_uint(ast, 14, fn _ -> {:tag, 258, {:array, [{:bytes, over}]}} end),
         []}
      end),
      case_ast("aux_hash_present_aux_nil", :plain_with_metadata, fn ast ->
        {%{ast | aux: nil}, []}
      end),
      case_ast("aux_present_aux_hash_missing", :plain_with_metadata, fn ast ->
        {%{ast | body: CborMutator.delete_map_entry(ast.body, {:uint, 7})}, []}
      end),
      case_ast("aux_hash_1bit_mismatch", :plain_with_metadata, fn ast ->
        {:bytes, <<b0, rest::binary>>} = CborMutator.get_body_uint(ast, 7)
        bad_h = <<Bitwise.bxor(b0, 1)>> <> rest
        {CborMutator.update_body_uint(ast, 7, fn _ -> {:bytes, bad_h} end), []}
      end),
      case_ast("ttl_zero", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, 0} end), []}
      end),
      case_ast("ttl_before_tip", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, max(tip_slot - 1, 0)} end), []}
      end),
      case_ast("validity_start_far_future", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 8, fn _ -> {:uint, tip_slot + 100_000} end), []}
      end),
      case_ast("validity_start_gt_ttl", :plain_ada, fn ast ->
        ast =
          ast
          |> CborMutator.update_body_uint(8, fn _ -> {:uint, tip_slot + 50} end)
          |> CborMutator.update_body_uint(3, fn _ -> {:uint, tip_slot + 10} end)

        {ast, []}
      end),
      case_ast("ttl_max_uint64", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, 18_446_744_073_709_551_615} end),
         []}
      end),
      case_ast("is_valid_false_on_valid_plutus", :plutus_v3_spend, fn ast ->
        {%{ast | is_valid: false}, []}
      end),
      case_ast("is_valid_false_on_plain_tx", :plain_ada, fn ast ->
        {%{ast | is_valid: false}, []}
      end),
      case_ast("plutus_v3_wrong_redeemer_43", :plutus_v3_spend, fn ast ->
        ast = replace_first_redeemer_data(ast, {:uint, 43})
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_v2_wrong_redeemer_43", :plutus_v2_ref_spend, fn ast ->
        ast = replace_first_redeemer_data(ast, {:uint, 43})
        {ast, [recompute_sdh: true, used_langs: [:v2], pparams: pparams]}
      end),
      case_ast("plutus_v3_mint_wrong_redeemer_43", :plutus_v3_mint, fn ast ->
        ast = replace_first_redeemer_data(ast, {:uint, 43})
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_ex_units_mem_zero", :plutus_v3_spend, fn ast ->
        ast = replace_first_redeemer_ex_units(ast, 0, 200_000)
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_ex_units_steps_zero", :plutus_v3_spend, fn ast ->
        ast = replace_first_redeemer_ex_units(ast, 10_000, 0)
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_ex_units_mem_over_max", :plutus_v3_spend, fn ast ->
        ast = replace_first_redeemer_ex_units(ast, 100_000_000, 100_000)
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_ex_units_steps_over_max", :plutus_v3_spend, fn ast ->
        ast = replace_first_redeemer_ex_units(ast, 10_000, 100_000_000_000)
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_extra_redeemer", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 5, fn {:map, entries} ->
            {:map,
             entries ++
               [
                 {{:array, [{:uint, 0}, {:uint, 99}]},
                  {:array, [{:uint, 42}, {:array, [{:uint, 10_000}, {:uint, 10_000}]}]}}
               ]}
          end)

        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_missing_redeemer", :plutus_v3_spend, fn ast ->
        ast = CborMutator.update_wits_uint(ast, 5, fn _ -> {:map, []} end)
        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_redeemers_legacy_list_format", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 5, fn
            {:map, entries} ->
              legacy =
                Enum.map(entries, fn {{:array, [tag, ix]}, {:array, [d, ex]}} ->
                  {:array, [tag, ix, d, ex]}
                end)

              {:array, legacy}

            other ->
              other
          end)

        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_script_data_hash_1bit_flip", :plutus_v3_spend, fn ast ->
        {:bytes, <<b0, rest::binary>>} = CborMutator.get_body_uint(ast, 11)

        {CborMutator.update_body_uint(ast, 11, fn _ ->
           {:bytes, <<Bitwise.bxor(b0, 1)>> <> rest}
         end), []}
      end),
      case_ast("plutus_script_data_hash_missing", :plutus_v3_spend, fn ast ->
        {%{ast | body: CborMutator.delete_map_entry(ast.body, {:uint, 11})}, []}
      end),
      case_ast("plutus_script_data_hash_on_plain_tx", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 11, fn _ -> {:bytes, :binary.copy(<<0x11>>, 32)} end),
         []}
      end),
      case_ast("plutus_unused_supplemental_datum", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ -> {:tag, 258, {:array, [{:uint, 999}]}} end)

        {ast, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("plutus_v1_missing_datum_witness", :plutus_v1_spend, fn ast ->
        ast = %{ast | wits: CborMutator.delete_map_entry(ast.wits, {:uint, 4})}
        {ast, [recompute_sdh: true, used_langs: [:v1], pparams: pparams]}
      end),
      case_ast("missing_collateral", :plutus_v3_spend, fn ast ->
        {%{ast | body: CborMutator.delete_map_entry(ast.body, {:uint, 13})}, []}
      end),
      case_ast("duplicate_collateral", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 13, fn t ->
            {_, items} = CborMutator.unwrap_set_items(t)
            {:tag, 258, {:array, items ++ Enum.take(items, 1)}}
          end)

        {ast, []}
      end),
      case_ast("non_ada_collateral_no_return", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 13, fn _ ->
            {:tag, 258, {:array, [CborMutator.txin_cbor(ma_utxo_tuple)]}}
          end)

        {%{
           ast
           | body:
               CborMutator.delete_map_entry(ast.body, {:uint, 16})
               |> CborMutator.delete_map_entry({:uint, 17})
         }, []}
      end),
      case_ast("script_locked_collateral_input", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 13, fn _ ->
            {:tag, 258, {:array, [CborMutator.txin_cbor(v1_utxo_tuple)]}}
          end)

        {ast, []}
      end),
      case_ast("total_collateral_minus_1", :plutus_v3_spend, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)
        min_col = div(fee * pparams.collateral_percentage + 99, 100)

        ast =
          ast
          |> CborMutator.update_body_uint(17, fn _ -> {:uint, max(min_col - 1, 1)} end)
          |> CborMutator.update_body_uint(16, fn _ ->
            {:map,
             [
               {{:uint, 0}, {:bytes, <<0x60>> <> utxo1_vkh}},
               {{:uint, 1}, {:uint, max(5_000_000 - min_col + 1, 1)}}
             ]}
          end)

        {ast, []}
      end),
      case_ast("too_many_collateral_inputs", :plutus_v3_spend, fn ast ->
        cols =
          Enum.take(devnet.utxos.coll_utxos, 4)
          |> Enum.map(&(CborMutator.parse_txin_tuple(&1) |> CborMutator.txin_cbor()))

        {CborMutator.update_body_uint(ast, 13, fn _ -> {:tag, 258, {:array, cols}} end), []}
      end),
      case_ast("native_script_missing_sig_witness", :native_script_spend, fn ast ->
        ast = CborMutator.update_wits_uint(ast, 0, fn _ -> {:array, []} end)
        {ast, [resign: false]}
      end),
      case_ast("cert_overlong_pool_hash_56b", :plain_ada, fn ast ->
        over_pool = :binary.copy(<<0xAB>>, 56)

        cert =
          {:array, [{:uint, 2}, {:array, [{:uint, 0}, {:bytes, utxo1_vkh}]}, {:bytes, over_pool}]}

        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end),
      case_ast("reg_cert_deposit_minus_1", :conway_reg_cert, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 4, fn certs_term ->
            {tagged?, [{:array, [tag, cred, {:uint, dep}]} | rest]} =
              CborMutator.unwrap_set_items(certs_term)

            items = [{:array, [tag, cred, {:uint, max(dep - 1, 0)}]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("drep_reg_deposit_minus_1", :conway_drep_cert, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 4, fn certs_term ->
            {tagged?, [{:array, [tag, drep, {:uint, dep} | tail_cert]} | rest]} =
              CborMutator.unwrap_set_items(certs_term)

            items = [{:array, [tag, drep, {:uint, max(dep - 1, 0)} | tail_cert]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("zero_withdrawal_unregistered_account", :plain_ada, fn ast ->
        reward_addr = <<0xE0>> <> Crypto.blake2b_224(CborMutator.pub_key!(extra_seed))

        {CborMutator.update_body_uint(ast, 5, fn _ ->
           {:map, [{{:bytes, reward_addr}, {:uint, 0}}]}
         end), []}
      end),
      case_ast("nonzero_withdrawal_unregistered_account", :plain_ada, fn ast ->
        reward_addr = <<0xE0>> <> Crypto.blake2b_224(CborMutator.pub_key!(extra_seed))

        {CborMutator.update_body_uint(ast, 5, fn _ ->
           {:map, [{{:bytes, reward_addr}, {:uint, 100}}]}
         end), []}
      end),
      case_ast("treasury_donation_zero", :conway_treasury_donation, fn ast ->
        ast =
          ast
          |> CborMutator.update_body_uint(22, fn _ -> {:uint, 0} end)
          |> CborMutator.adjust_last_output_lovelace(1_000_000)

        {ast, []}
      end),
      case_ast("treasury_donation_wrong_current_treasury", :conway_treasury_donation, fn ast ->
        {CborMutator.update_body_uint(ast, 21, fn _ -> {:uint, 123_456_789} end), []}
      end)
    ]
    |> Enum.filter(fn c -> Map.has_key?(seeds.by_name, c.seed_key) end)
  end

  def deep_cases(seeds, devnet) do
    pparams = devnet.pparams
    utxo1_seed = devnet.keys.utxo1_seed
    extra_vkh = devnet.keys.extra_skey.vkh
    extra_seed = devnet.keys.extra_skey.seed
    active_stake = devnet.keys.active_stake
    active_drep = devnet.keys.active_drep
    fresh_stake = devnet.keys.fresh_stake
    pool1_id_bytes = devnet.pool1.id_bytes
    key_dep = devnet.pparams_json["stakeAddressDeposit"] || 2_000_000
    drep_dep = devnet.pparams_json["dRepDeposit"] || 500_000_000

    parity_wrong_hash_cases =
      [
        {:plutus_v1_ctx_parity, :v1},
        {:plutus_v2_ctx_parity, :v2},
        {:plutus_v3_ctx_parity, :v3}
      ]
      |> Enum.flat_map(fn {seed_key, ver} ->
        if Map.has_key?(seeds.by_name, seed_key) do
          wrong_data =
            case ver do
              :v1 -> {:uint, 999_999}
              _ -> {:bytes, :binary.copy(<<0xEE>>, 32)}
            end

          [
            case_ast("#{seed_key}_wrong_hash", seed_key, fn ast ->
              ast = replace_first_redeemer_data(ast, wrong_data)
              {ast, [recompute_sdh: true, used_langs: [ver], pparams: pparams]}
            end)
          ]
        else
          []
        end
      end)

    cek_cliff_cases =
      [
        :plutus_v3_ref_spend,
        :plutus_v2_ref_spend,
        :plutus_v1_spend,
        :plutus_v3_mint,
        :plutus_v1_ctx_parity,
        :plutus_v2_ctx_parity,
        :plutus_v3_ctx_parity,
        :collateral_return_ma,
        :plutus_v3_spend
      ]
      |> Enum.flat_map(fn seed_key ->
        case Map.get(seeds.by_name, seed_key) do
          %{exact_ex_units: %{mem: mem, steps: steps}, used_langs: langs} ->
            base_opts = [recompute_sdh: true, used_langs: langs, pparams: pparams]

            cliffs = [
              case_ast("#{seed_key}_cek_mem_minus_1", seed_key, fn ast ->
                {replace_first_redeemer_ex_units(ast, max(mem - 1, 0), steps), base_opts}
              end),
              case_ast("#{seed_key}_cek_steps_minus_1", seed_key, fn ast ->
                {replace_first_redeemer_ex_units(ast, mem, max(steps - 1, 0)), base_opts}
              end)
            ]

            if seed_key == :collateral_return_ma do
              cliffs
            else
              cliffs ++
                [
                  case_ast("#{seed_key}_cek_exact", seed_key, fn ast ->
                    {replace_first_redeemer_ex_units(ast, mem, steps), base_opts}
                  end)
                ]
            end

          _ ->
            []
        end
      end)

    gov_cases = [
      case_ast("gov_proposal_deposit_minus_1", :gov_proposal_info, fn ast ->
        {update_first_proposal(ast, fn {:array, [{:uint, dep}, ret, act, anc]} ->
           {:array, [{:uint, max(dep - 1, 0)}, ret, act, anc]}
         end)
         |> CborMutator.adjust_last_output_lovelace(1), []}
      end),
      case_ast("gov_proposal_deposit_plus_1", :gov_proposal_info, fn ast ->
        {update_first_proposal(ast, fn {:array, [{:uint, dep}, ret, act, anc]} ->
           {:array, [{:uint, dep + 1}, ret, act, anc]}
         end)
         |> CborMutator.adjust_last_output_lovelace(-1), []}
      end),
      case_ast("gov_proposal_unregistered_return_account", :gov_proposal_info, fn ast ->
        unreg_reward = <<0xE0>> <> extra_vkh

        {update_first_proposal(ast, fn {:array, [dep, _ret, act, anc]} ->
           {:array, [dep, {:bytes, unreg_reward}, act, anc]}
         end), []}
      end),
      case_ast("gov_proposal_bad_anchor_hash", :gov_proposal_info, fn ast ->
        {update_first_proposal(ast, fn {:array, [dep, ret, act, {:array, [url, _hash]}]} ->
           {:array, [dep, ret, act, {:array, [url, {:bytes, :binary.copy(<<0xAA>>, 31)}]}]}
         end), []}
      end),
      case_ast("gov_proposal_info_valid", :gov_proposal_info, fn ast ->
        {ast, []}
      end),
      case_ast("gov_vote_nonexistent_proposal", :gov_vote_drep_yes, fn ast ->
        fake_gaid = {:array, [{:bytes, :binary.copy(<<0x55>>, 32)}, {:uint, 0}]}

        {update_first_vote(ast, fn voter, _gaid, proc -> {voter, fake_gaid, proc} end), []}
      end),
      case_ast("gov_vote_unregistered_drep", :gov_vote_drep_yes, fn ast ->
        unreg_voter = {:array, [{:uint, 2}, {:bytes, extra_vkh}]}

        {update_first_vote(ast, fn _voter, gaid, proc -> {unreg_voter, gaid, proc} end),
         [sign_seeds: [utxo1_seed, extra_seed]]}
      end),
      case_ast("gov_vote_drep_missing_witness", :gov_vote_drep_yes, fn ast ->
        {ast, [sign_seeds: [utxo1_seed]]}
      end),
      case_ast("gov_vote_spo_missing_witness", :gov_vote_spo_yes, fn ast ->
        {ast, [sign_seeds: [utxo1_seed]]}
      end),
      case_ast("gov_vote_drep_yes_valid", :gov_vote_drep_yes, fn ast ->
        {ast, []}
      end),
      case_ast("gov_vote_spo_yes_valid", :gov_vote_spo_yes, fn ast ->
        {ast, []}
      end),
      case_ast("gov_vote_drep_overwrite_no", :gov_vote_drep_yes, fn ast ->
        {update_first_vote(ast, fn voter, gaid, {:array, [_v, anc]} ->
           {voter, gaid, {:array, [{:uint, 0}, anc]}}
         end), []}
      end),
      case_ast("gov_vote_drep_overwrite_abstain", :gov_vote_drep_yes, fn ast ->
        {update_first_vote(ast, fn voter, gaid, {:array, [_v, anc]} ->
           {voter, gaid, {:array, [{:uint, 2}, anc]}}
         end), []}
      end),
      case_ast("cert_reregister_active_stake", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:reg_deposit, {0, active_stake.vkh}, key_dep})

        {with_certs(ast, [cert], 20_000, key_dep), [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_active_stake_deleg_drep_and_pool", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:deleg_pool_drep, {0, active_stake.vkh}, pool1_id_bytes,
             {:key_hash, active_drep.vkh}}
          )

        {with_certs(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_deleg_unregistered_fresh_stake_fail", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:deleg_drep, {0, fresh_stake.vkh}, {:key_hash, active_drep.vkh}}
          )

        {with_certs(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_multicert_wrong_order_fail", :plain_ada, fn ast ->
        certs = [
          Certificates.encode_certificate(
            {:deleg_drep, {0, fresh_stake.vkh}, {:key_hash, active_drep.vkh}}
          ),
          Certificates.encode_certificate({:reg_deposit, {0, fresh_stake.vkh}, key_dep})
        ]

        {with_certs(ast, certs, 25_000, key_dep), [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_multicert_reg_then_vote_deleg_valid", :plain_ada, fn ast ->
        certs = [
          Certificates.encode_certificate({:reg_deposit, {0, fresh_stake.vkh}, key_dep}),
          Certificates.encode_certificate(
            {:deleg_drep, {0, fresh_stake.vkh}, {:key_hash, active_drep.vkh}}
          )
        ]

        {with_certs(ast, certs, 25_000, key_dep), [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_update_drep_missing_witness_fail", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:update_drep, {0, active_drep.vkh}, nil})
        {with_certs(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed]]}
      end),
      case_ast("cert_update_drep_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:update_drep, {0, active_drep.vkh},
             {"https://tonic.invalid/drep.json", :binary.copy(<<0x22>>, 32)}}
          )

        {with_certs(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, active_drep.seed]]}
      end),
      case_ast("cert_drep_retire_wrong_refund_fail", :plain_ada, fn ast ->
        bad_refund = max(drep_dep - 1, 0)
        cert = Certificates.encode_certificate({:unreg_drep, {0, active_drep.vkh}, bad_refund})

        {with_certs(ast, [cert], 20_000, -bad_refund),
         [sign_seeds: [utxo1_seed, active_drep.seed]]}
      end),
      case_ast("cert_drep_retire_active_drep_valid", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:unreg_drep, {0, active_drep.vkh}, drep_dep})

        {with_certs(ast, [cert], 20_000, -drep_dep), [sign_seeds: [utxo1_seed, active_drep.seed]]}
      end),
      case_ast("cert_active_stake_dereg_wrong_refund_fail", :plain_ada, fn ast ->
        bad_refund = max(key_dep - 1, 0)

        cert =
          Certificates.encode_certificate({:unreg_deposit, {0, active_stake.vkh}, bad_refund})

        {with_certs(ast, [cert], 20_000, -bad_refund),
         [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_active_stake_dereg_with_zero_withdrawal_valid", :plain_ada, fn ast ->
        reward_addr = <<0xE0>> <> active_stake.vkh
        cert = Certificates.encode_certificate({:unreg_deposit, {0, active_stake.vkh}, key_dep})

        ast =
          ast
          |> with_certs([cert], 25_000, -key_dep)
          |> CborMutator.update_body_uint(5, fn _ ->
            {:map, [{{:bytes, reward_addr}, {:uint, 0}}]}
          end)

        {ast, [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end)
    ]

    collateral_ma_cases = [
      case_ast("collateral_return_ma_missing_return_output", :collateral_return_ma, fn ast ->
        {%{ast | body: CborMutator.delete_map_entry(ast.body, {:uint, 16})}, []}
      end),
      case_ast("collateral_return_ma_missing_asset_in_return", :collateral_return_ma, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 16, fn out ->
            strip_output_multiasset(out)
          end)

        {ast, []}
      end),
      case_ast("collateral_return_ma_below_min_utxo", :collateral_return_ma, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 16, fn out ->
            set_output_lovelace(out, 100)
          end)

        {ast, []}
      end),
      case_ast("collateral_return_ma_total_plus_1", :collateral_return_ma, fn ast ->
        {:uint, total} = CborMutator.get_body_uint(ast, 17)
        {CborMutator.update_body_uint(ast, 17, fn _ -> {:uint, total + 1} end), []}
      end),
      case_ast("collateral_return_ma_total_minus_1", :collateral_return_ma, fn ast ->
        {:uint, total} = CborMutator.get_body_uint(ast, 17)
        {CborMutator.update_body_uint(ast, 17, fn _ -> {:uint, max(total - 1, 0)} end), []}
      end),
      case_ast("collateral_return_ma_valid", :collateral_return_ma, fn ast ->
        {ast, []}
      end)
    ]

    (parity_wrong_hash_cases ++ cek_cliff_cases ++ gov_cases ++ collateral_ma_cases)
    |> Enum.filter(fn c -> Map.has_key?(seeds.by_name, c.seed_key) end)
  end

  def semantic_boundary_cases(seeds, devnet) do
    pparams = devnet.pparams
    tip_slot = Map.get(devnet.frozen_tip || %{}, "slot", 10)
    plain_extra = [seed_name: :plain_ada]

    _ = plain_extra

    fee_cliff_cases =
      Enum.flat_map([:plain_ada, :multi_asset, :conway_treasury_donation], fn skey ->
        [
          case_raw("sem_minfee_#{skey}_exact", skey, fn ast, seed ->
            build_exact_fee_raw(ast, seed, pparams, 0)
          end),
          case_raw("sem_minfee_#{skey}_minus_1", skey, fn ast, seed ->
            build_exact_fee_raw(ast, seed, pparams, -1)
          end),
          case_raw("sem_minfee_#{skey}_plus_1", skey, fn ast, seed ->
            build_exact_fee_raw(ast, seed, pparams, 1)
          end)
        ]
      end)

    min_utxo_cases = [
      case_raw("sem_minutxo_plain_exact", :plain_ada, fn ast, seed ->
        build_exact_min_utxo_raw(ast, seed, pparams, 0)
      end),
      case_raw("sem_minutxo_plain_minus_1", :plain_ada, fn ast, seed ->
        build_exact_min_utxo_raw(ast, seed, pparams, -1)
      end),
      case_raw("sem_minutxo_inline_datum_exact", :plutus_v3_spend, fn ast, seed ->
        build_exact_min_utxo_raw(ast, seed, pparams, 0,
          recompute_sdh: true,
          used_langs: [:v3],
          pparams: pparams
        )
      end),
      case_raw("sem_minutxo_inline_datum_minus_1", :plutus_v3_spend, fn ast, seed ->
        build_exact_min_utxo_raw(ast, seed, pparams, -1,
          recompute_sdh: true,
          used_langs: [:v3],
          pparams: pparams
        )
      end)
    ]

    wire_noncanon_cases = [
      case_ast("sem_plutus_wire_3elem_valid", :plutus_v3_spend, fn ast ->
        {ast, [wire_mode: :three, recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("sem_plutus_indef_outer_valid", :plutus_v3_spend, fn ast ->
        {ast, [indef_outer: true, recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("sem_plutus_indef_body_valid", :plutus_v3_spend, fn ast ->
        {ast, [indef_body: true, recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
      end),
      case_ast("sem_plain_untagged_all_sets_valid", :plain_ada, fn ast ->
        ast2 =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {_, items} = CborMutator.unwrap_set_items(t)
            {:array, items}
          end)

        {ast2, []}
      end)
    ]

    collateral_cases =
      case Enum.take(devnet.utxos.coll_utxos, 3) do
        [c1, c2, c3] ->
          c_tuples =
            Enum.map([c1, c2, c3], fn s ->
              CborMutator.txin_cbor(CborMutator.parse_txin_tuple(s))
            end)

          [
            case_ast("sem_max_collateral_3_valid", :plutus_v3_spend, fn ast ->
              {:tag, 258, {:array, existing}} = CborMutator.get_body_uint(ast, 13)
              unique_three = Enum.uniq(existing ++ c_tuples) |> Enum.take(3)

              ast2 =
                ast
                |> CborMutator.update_body_uint(13, fn _ ->
                  {:tag, 258, {:array, unique_three}}
                end)

              {ast2, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
            end),
            case_ast("sem_max_collateral_4_too_many", :plutus_v3_spend, fn ast ->
              {:tag, 258, {:array, existing}} = CborMutator.get_body_uint(ast, 13)
              four = Enum.uniq(existing ++ c_tuples) |> Enum.take(4)

              ast2 =
                ast
                |> CborMutator.update_body_uint(13, fn _ -> {:tag, 258, {:array, four}} end)

              {ast2, [recompute_sdh: true, used_langs: [:v3], pparams: pparams]}
            end)
          ]

        _ ->
          []
      end

    razor_interval_cases = [
      case_ast("sem_validity_start_eq_tip_plus_1_valid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 8, fn _ -> {:uint, tip_slot + 1} end), []}
      end),
      case_ast("sem_validity_start_eq_tip_plus_2_invalid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 8, fn _ -> {:uint, tip_slot + 2} end), []}
      end),
      case_ast("sem_ttl_eq_tip_plus_1_expired", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, tip_slot + 1} end), []}
      end),
      case_ast("sem_ttl_eq_tip_plus_2_valid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, tip_slot + 2} end), []}
      end),
      case_ast("sem_mint_zero_qty_invalid", :multi_asset, fn ast ->
        pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
        aname = Base.decode16!(devnet.utxos.token_name_hex, case: :lower)
        mint = {:map, [{{:bytes, pid}, {:map, [{{:bytes, aname}, {:uint, 0}}]}}]}
        {CborMutator.update_body_uint(ast, 9, fn _ -> mint end), []}
      end)
    ]

    (fee_cliff_cases ++
       min_utxo_cases ++ wire_noncanon_cases ++ collateral_cases ++ razor_interval_cases)
    |> Enum.filter(fn c -> Map.has_key?(seeds.by_name, c.seed_key) end)
  end

  def random_semantic_case(seeds, devnet, rand_state) do
    pool_keys =
      [:plain_ada, :multi_asset, :conway_treasury_donation, :plutus_v3_spend, :gov_vote_drep_yes]
      |> Enum.filter(&Map.has_key?(seeds.by_name, &1))

    {k_idx, r1} = :rand.uniform_s(length(pool_keys), rand_state)
    seed_key = Enum.at(pool_keys, k_idx - 1)
    seed = Map.fetch!(seeds.by_name, seed_key)
    pparams = devnet.pparams
    tip_slot = Map.get(devnet.frozen_tip || %{}, "slot", 10)
    used_langs = Map.get(seed, :used_langs, [])

    sdh_opts =
      if used_langs == [],
        do: [],
        else: [recompute_sdh: true, used_langs: used_langs, pparams: pparams]

    {op_idx, r2} = :rand.uniform_s(9, r1)

    {raw_tx, op_name, r_final} =
      case op_idx do
        1 ->
          {delta_idx, r3} = :rand.uniform_s(5, r2)
          delta = Enum.at([-2, -1, 0, 1, 500], delta_idx - 1)
          {:ok, raw} = build_exact_fee_raw(seed.ast, seed, pparams, delta, sdh_opts)
          {raw, "fee_delta_#{delta}", r3}

        2 ->
          {mode_idx, r3} = :rand.uniform_s(3, r2)

          mode_opts =
            Enum.at([[wire_mode: :three], [indef_outer: true], [indef_body: true]], mode_idx - 1)

          {raw, _} =
            CborMutator.encode_and_resign(seed.ast, seed.skey_seeds, sdh_opts ++ mode_opts)

          {raw, "wire_mode_#{mode_idx}", r3}

        3 ->
          {delta_idx, r3} = :rand.uniform_s(3, r2)
          delta = Enum.at([-1, 0, 1], delta_idx - 1)
          {:ok, raw} = build_exact_min_utxo_raw(seed.ast, seed, pparams, delta, sdh_opts)
          {raw, "min_utxo_#{delta}", r3}

        4 ->
          {ttl_delta, r3} = :rand.uniform_s(3, r2)
          ttl = tip_slot + ttl_delta - 1
          ast2 = CborMutator.update_body_uint(seed.ast, 3, fn _ -> {:uint, ttl} end)
          {:ok, raw} = build_exact_fee_raw(ast2, seed, pparams, 25_000, sdh_opts)
          {raw, "ttl_#{ttl_delta - 1}", r3}

        5 ->
          {vs_delta, r3} = :rand.uniform_s(3, r2)
          vs = tip_slot + vs_delta - 1
          ast2 = CborMutator.update_body_uint(seed.ast, 8, fn _ -> {:uint, vs} end)
          {:ok, raw} = build_exact_fee_raw(ast2, seed, pparams, 25_000, sdh_opts)
          {raw, "vstart_#{vs_delta - 1}", r3}

        6 ->
          ast2 =
            case CborMutator.get_body_uint(seed.ast, 17) do
              {:uint, tc} ->
                {d_idx, _} = :rand.uniform_s(3, r2)
                delta = Enum.at([-1, 0, 1], d_idx - 1)

                seed.ast
                |> CborMutator.update_body_uint(17, fn _ -> {:uint, max(tc + delta, 0)} end)
                |> CborMutator.update_body_uint(16, fn out ->
                  CborMutator.adjust_output_lovelace(out, -delta)
                end)

              _ ->
                seed.ast
            end

          {_, r3} = :rand.uniform_s(3, r2)
          {raw, _} = CborMutator.encode_and_resign(ast2, seed.skey_seeds, sdh_opts)
          {raw, "coll_nudge", r3}

        7 ->
          ast2 = CborMutator.adjust_last_output_lovelace(seed.ast, -1_000)
          {:ok, raw} = build_exact_fee_raw(ast2, seed, pparams, 50_000, sdh_opts)
          {raw, "overpay_fee_balanced", r2}

        8 ->
          {:uint, out_delta} = {:uint, 1}
          _ = out_delta

          ast2 =
            CborMutator.update_body_uint(seed.ast, 14, fn _ ->
              {:tag, 258, {:array, [{:bytes, :binary.copy(<<0xAA>>, 28)}]}}
            end)

          {raw, _} = CborMutator.encode_and_resign(ast2, seed.skey_seeds, sdh_opts)
          {raw, "extra_req_signer", r2}

        _ ->
          {raw, _} = CborMutator.encode_and_resign(seed.ast, seed.skey_seeds, sdh_opts)
          {raw, "clean_resign", r2}
      end

    {%{name: "sem_#{seed_key}_#{op_name}", seed_key: seed_key, op: op_name}, raw_tx, r_final}
  end

  defp build_exact_fee_raw(ast, seed, pparams, delta, opts \\ []) do
    resigned_ast =
      Enum.reduce(1..3, ast, fn _, cur_ast ->
        {draft_raw, _} = CborMutator.encode_and_resign(cur_ast, seed.skey_seeds, opts)
        {:ok, tx} = TxDecoder.decode_tx(draft_raw)

        ex_units =
          tx.witness_set.redeemers
          |> TxDecoder.normalize_redeemers()
          |> Utxo.total_ex_units()

        min_f = Fee.min_fee(byte_size(draft_raw), ex_units, 0, pparams) + max(delta, 0)
        target_f = max(Fee.min_fee(byte_size(draft_raw), ex_units, 0, pparams) + delta, 0)
        _ = min_f
        {:uint, old_f} = CborMutator.get_body_uint(cur_ast, 2)
        diff = target_f - old_f

        if diff == 0 do
          cur_ast
        else
          cur_ast
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, target_f} end)
          |> CborMutator.adjust_last_output_lovelace(-diff)
        end
      end)

    {final_raw, _} = CborMutator.encode_and_resign(resigned_ast, seed.skey_seeds, opts)
    {:ok, final_raw}
  end

  defp build_exact_min_utxo_raw(ast, seed, pparams, delta, opts \\ []) do
    mut_ast =
      Enum.reduce(1..2, ast, fn _, cur_ast ->
        {:array, [first | rest]} = CborMutator.get_body_uint(cur_ast, 1)
        first_cbor = Cbor.encode(first)
        req_min = Fee.min_utxo(byte_size(first_cbor), pparams)
        target_coin = max(req_min + delta, 0)
        cur_coin = get_output_lovelace(first)
        coin_diff = target_coin - cur_coin

        if coin_diff == 0 do
          cur_ast
        else
          updated_first = set_output_lovelace(first, target_coin)

          next_ast =
            CborMutator.update_body_uint(cur_ast, 1, fn _ -> {:array, [updated_first | rest]} end)

          if length(rest) > 0 do
            CborMutator.adjust_last_output_lovelace(next_ast, -coin_diff)
          else
            next_ast
          end
        end
      end)

    build_exact_fee_raw(mut_ast, seed, pparams, 25_000, opts)
  end

  defp get_output_lovelace({:map, kvs}) do
    case List.keyfind(kvs, {:uint, 1}, 0) do
      {{:uint, 1}, {:uint, coin}} -> coin
      {{:uint, 1}, {:array, [{:uint, coin} | _]}} -> coin
      _ -> 0
    end
  end

  defp get_output_lovelace({:array, [_addr, {:uint, coin}]}), do: coin
  defp get_output_lovelace({:array, [_addr, {:array, [{:uint, coin} | _]}]}), do: coin
  defp get_output_lovelace(_), do: 0

  def apply_case(case_def, seed) do
    case case_def.kind do
      :ast ->
        {mut_ast, opts} = case_def.fun.(seed.ast)
        extra_signers = Keyword.get(opts, :extra_signers, [])
        base_seeds = Keyword.get(opts, :sign_seeds, seed.skey_seeds)
        {raw, _txid} = encode_with_extras(mut_ast, base_seeds, extra_signers, opts)
        {:ok, raw}

      :raw ->
        case_def.fun.(seed.ast, seed)
    end
  end

  def random_chaos_case(seeds, devnet, rand_state) do
    available_keys = Map.keys(seeds.by_name)
    {seed_idx, r1} = :rand.uniform_s(length(available_keys), rand_state)
    seed_key = Enum.at(available_keys, seed_idx - 1)
    {op_count, r2} = :rand.uniform_s(3, r1)
    {ops, r3} = pick_ops(op_count, r2, [])
    seed = Map.fetch!(seeds.by_name, seed_key)
    raw = apply_chaos_ops(ops, seed, devnet)
    {%{name: "chaos_#{seed_key}", seed_key: seed_key, ops: ops}, raw, r3}
  end

  def apply_chaos_ops(ops, seed, devnet) do
    {ast, raw_transform, opts} =
      Enum.reduce(ops, {seed.ast, nil, []}, fn op, {cur_ast, cur_raw, cur_opts} ->
        apply_one_chaos_op(op, cur_ast, cur_raw, cur_opts, devnet)
      end)

    {raw, _} = CborMutator.encode_and_resign(ast, seed.skey_seeds, opts)
    if raw_transform, do: raw_transform.(raw), else: raw
  end

  defp pick_ops(0, r, acc), do: {Enum.reverse(acc), r}

  defp pick_ops(n, r, acc) do
    pool = [
      :wire_3elem,
      :indef_outer,
      :indef_body,
      :fee_minus_1,
      :fee_plus_1,
      :output_minus_half,
      :output_zero,
      :ttl_past,
      :validity_future,
      :dup_input,
      :drop_vkey_wits,
      :corrupt_byte,
      :truncate_tail,
      :append_byte,
      :unknown_body_key,
      :unknown_wits_key,
      :flip_is_valid,
      :overlong_req_signer,
      :bump_network_id
    ]

    {ix, r1} = :rand.uniform_s(length(pool), r)
    op = Enum.at(pool, ix - 1)

    detail =
      case op do
        :corrupt_byte ->
          {offset_frac, r2} = :rand.uniform_s(1000, r1)
          {mask, r3} = :rand.uniform_s(255, r2)
          {{:corrupt_byte, offset_frac, mask}, r3}

        :truncate_tail ->
          {drop_bytes, r2} = :rand.uniform_s(32, r1)
          {{:truncate_tail, drop_bytes}, r2}

        :append_byte ->
          {b, r2} = :rand.uniform_s(256, r1)
          {{:append_byte, b - 1}, r2}

        _ ->
          {op, r1}
      end

    {chosen, r_next} = detail
    pick_ops(n - 1, r_next, [chosen | acc])
  end

  defp apply_one_chaos_op(:wire_3elem, ast, rt, opts, _devnet),
    do: {ast, rt, Keyword.put(opts, :wire_mode, :three)}

  defp apply_one_chaos_op(:indef_outer, ast, rt, opts, _devnet),
    do: {ast, rt, Keyword.put(opts, :indef_outer, true)}

  defp apply_one_chaos_op(:indef_body, ast, rt, opts, _devnet),
    do: {ast, rt, Keyword.put(opts, :indef_body, true)}

  defp apply_one_chaos_op(:fee_minus_1, ast, rt, opts, _devnet) do
    next =
      case CborMutator.get_body_uint(ast, 2) do
        {:uint, f} ->
          ast
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, max(f - 1, 0)} end)
          |> CborMutator.adjust_last_output_lovelace(1)

        _ ->
          ast
      end

    {next, rt, opts}
  end

  defp apply_one_chaos_op(:fee_plus_1, ast, rt, opts, _devnet) do
    next =
      case CborMutator.get_body_uint(ast, 2) do
        {:uint, f} -> CborMutator.update_body_uint(ast, 2, fn _ -> {:uint, f + 1} end)
        _ -> ast
      end

    {next, rt, opts}
  end

  defp apply_one_chaos_op(:output_minus_half, ast, rt, opts, _devnet) do
    {CborMutator.adjust_last_output_lovelace(ast, -1_000_000), rt, opts}
  end

  defp apply_one_chaos_op(:output_zero, ast, rt, opts, _devnet) do
    next =
      CborMutator.update_body_uint(ast, 1, fn
        {:array, [first | rest]} -> {:array, [set_output_lovelace(first, 0) | rest]}
        other -> other
      end)

    {next, rt, opts}
  end

  defp apply_one_chaos_op(:ttl_past, ast, rt, opts, _devnet) do
    {CborMutator.update_body_uint(ast, 3, fn _ -> {:uint, 1} end), rt, opts}
  end

  defp apply_one_chaos_op(:validity_future, ast, rt, opts, devnet) do
    tip = Map.get(devnet.frozen_tip || %{}, "slot", 10)
    {CborMutator.update_body_uint(ast, 8, fn _ -> {:uint, tip + 90_000} end), rt, opts}
  end

  defp apply_one_chaos_op(:dup_input, ast, rt, opts, _devnet) do
    next =
      CborMutator.update_body_uint(ast, 0, fn t ->
        {tagged?, items} = CborMutator.unwrap_set_items(t)
        dup = items ++ Enum.take(items, 1)
        if tagged?, do: {:tag, 258, {:array, dup}}, else: {:array, dup}
      end)

    {next, rt, opts}
  end

  defp apply_one_chaos_op(:drop_vkey_wits, ast, rt, opts, _devnet) do
    {CborMutator.update_wits_uint(ast, 0, fn _ -> {:array, []} end), rt,
     Keyword.put(opts, :resign, false)}
  end

  defp apply_one_chaos_op(:unknown_body_key, ast, rt, opts, _devnet) do
    {%{ast | body: ast.body ++ [{{:uint, 97}, {:uint, 42}}]}, rt, opts}
  end

  defp apply_one_chaos_op(:unknown_wits_key, ast, rt, opts, _devnet) do
    {%{ast | wits: ast.wits ++ [{{:uint, 9}, {:uint, 42}}]}, rt, opts}
  end

  defp apply_one_chaos_op(:flip_is_valid, ast, rt, opts, _devnet) do
    {%{ast | is_valid: not ast.is_valid}, rt, opts}
  end

  defp apply_one_chaos_op(:overlong_req_signer, ast, rt, opts, _devnet) do
    over = :binary.copy(<<0xCC>>, 56)

    {CborMutator.update_body_uint(ast, 14, fn _ -> {:tag, 258, {:array, [{:bytes, over}]}} end),
     rt, opts}
  end

  defp apply_one_chaos_op(:bump_network_id, ast, rt, opts, _devnet) do
    {CborMutator.update_body_uint(ast, 15, fn _ -> {:uint, 1} end), rt, opts}
  end

  defp apply_one_chaos_op({:corrupt_byte, frac, mask}, ast, rt, opts, _devnet) do
    next_rt = fn raw ->
      base = if rt, do: rt.(raw), else: raw

      if byte_size(base) <= 2 do
        base
      else
        pos = min(div(byte_size(base) * frac, 1000), byte_size(base) - 1)
        <<pre::binary-size(pos), byte, post::binary>> = base
        pre <> <<Bitwise.bxor(byte, mask)>> <> post
      end
    end

    {ast, next_rt, opts}
  end

  defp apply_one_chaos_op({:truncate_tail, n}, ast, rt, opts, _devnet) do
    next_rt = fn raw ->
      base = if rt, do: rt.(raw), else: raw
      keep = max(byte_size(base) - n, 1)
      binary_part(base, 0, keep)
    end

    {ast, next_rt, opts}
  end

  defp apply_one_chaos_op({:append_byte, byte}, ast, rt, opts, _devnet) do
    next_rt = fn raw ->
      base = if rt, do: rt.(raw), else: raw
      base <> <<byte>>
    end

    {ast, next_rt, opts}
  end

  defp case_ast(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :ast, fun: fun}
  defp case_raw(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :raw, fun: fun}

  defp resign_parts(ast, skey_seeds) do
    body_raw = Cbor.encode({:map, ast.body})
    tx_id = Crypto.blake2b_256(body_raw)

    vkey_wits =
      Enum.map(skey_seeds, fn s ->
        vk = CborMutator.pub_key!(s)
        {:ok, sig} = Crypto.ed25519_sign(s, tx_id)
        {:array, [{:bytes, vk}, {:bytes, sig}]}
      end)

    wits_pairs = CborMutator.put_map_entry(ast.wits, {:uint, 0}, {:array, vkey_wits})
    {tx_id, body_raw, wits_pairs}
  end

  defp encode_with_extras(ast, skey_seeds, [], opts) do
    CborMutator.encode_and_resign(ast, skey_seeds, opts)
  end

  defp encode_with_extras(ast, skey_seeds, extras, opts) do
    extra_seeds = Enum.map(extras, &elem(&1, 0))
    CborMutator.encode_and_resign(ast, skey_seeds ++ extra_seeds, opts)
  end

  defp replace_first_redeemer_data(ast, new_data) do
    CborMutator.update_wits_uint(ast, 5, fn
      {:map, [{k, {:array, [_old_d, ex]}} | rest]} ->
        {:map, [{k, {:array, [new_data, ex]}} | rest]}

      {:array, [{:array, [tag, ix, _old_d, ex]} | rest]} ->
        {:array, [{:array, [tag, ix, new_data, ex]} | rest]}

      other ->
        other
    end)
  end

  defp replace_first_redeemer_ex_units(ast, mem, steps) do
    ex = {:array, [{:uint, mem}, {:uint, steps}]}

    CborMutator.update_wits_uint(ast, 5, fn
      {:map, [{k, {:array, [d, _old_ex]}} | rest]} ->
        {:map, [{k, {:array, [d, ex]}} | rest]}

      {:array, [{:array, [tag, ix, d, _old_ex]} | rest]} ->
        {:array, [{:array, [tag, ix, d, ex]} | rest]}

      other ->
        other
    end)
  end

  defp set_output_lovelace({:map, kvs}, coin) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [_ | rest]}} -> {{:uint, 1}, {:array, [{:uint, coin} | rest]}}
       {{:uint, 1}, _} -> {{:uint, 1}, {:uint, coin}}
       other -> other
     end)}
  end

  defp set_output_lovelace({:array, [addr, {:array, [_ | rest]}]}, coin) do
    {:array, [addr, {:array, [{:uint, coin} | rest]}]}
  end

  defp set_output_lovelace({:array, [addr, _]}, coin), do: {:array, [addr, {:uint, coin}]}

  defp set_output_addr({:map, kvs}, addr) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 0}, _} -> {{:uint, 0}, {:bytes, addr}}
       other -> other
     end)}
  end

  defp set_output_addr({:array, [_ | rest]}, addr), do: {:array, [{:bytes, addr} | rest]}

  defp set_output_multiasset({:map, kvs}, ma) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [coin | _]}} -> {{:uint, 1}, {:array, [coin, ma]}}
       {{:uint, 1}, coin} -> {{:uint, 1}, {:array, [coin, ma]}}
       other -> other
     end)}
  end

  defp set_output_multiasset({:array, [addr, {:array, [coin | _]}]}, ma) do
    {:array, [addr, {:array, [coin, ma]}]}
  end

  defp strip_output_multiasset({:map, kvs}) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [coin | _]}} -> {{:uint, 1}, coin}
       other -> other
     end)}
  end

  defp strip_output_multiasset({:array, [addr, {:array, [coin | _]}]}), do: {:array, [addr, coin]}
  defp strip_output_multiasset(other), do: other

  defp update_first_proposal(ast, fun) do
    CborMutator.update_body_uint(ast, 20, fn props_term ->
      {tagged?, [first | rest]} = CborMutator.unwrap_set_items(props_term)
      items = [fun.(first) | rest]
      if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
    end)
  end

  def update_first_vote(ast, fun) do
    CborMutator.update_body_uint(ast, 19, fn {:map,
                                              [
                                                {voter, {:map, [{gaid, proc} | r_votes]}}
                                                | r_voters
                                              ]} ->
      {new_voter, new_gaid, new_proc} = fun.(voter, gaid, proc)
      {:map, [{new_voter, {:map, [{new_gaid, new_proc} | r_votes]}} | r_voters]}
    end)
  end

  defp with_certs(ast, certs, fee_delta, delta_deposit) do
    {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)

    ast
    |> CborMutator.update_body_uint(4, fn _ -> {:tag, 258, {:array, certs}} end)
    |> CborMutator.update_body_uint(2, fn _ -> {:uint, cur_fee + fee_delta} end)
    |> CborMutator.adjust_last_output_lovelace(-(fee_delta + delta_deposit))
  end
end
