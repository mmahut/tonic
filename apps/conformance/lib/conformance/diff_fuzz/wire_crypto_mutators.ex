defmodule Conformance.DiffFuzz.WireCryptoMutators do
  alias Conformance.DiffFuzz.CborMutator

  @ed25519_order 72_370_055_773_322_622_139_731_865_630_429_942_408_571_163_593_799_076_060_019_509_382_854_542_509_89

  def cases(seeds, devnet) do
    pparams = devnet.pparams
    utxo1_vkh = devnet.keys.utxo1_vkh
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkh = devnet.keys.extra_skey.vkh
    active_stake = devnet.keys.active_stake
    active_drep = devnet.keys.active_drep
    pool1_id_bytes = devnet.pool1.id_bytes
    key_dep = devnet.pparams_json["stakeAddressDeposit"] || 2_000_000

    (ed25519_cases(extra_seed) ++
       hash_matrix_cases(
         utxo1_vkh,
         extra_vkh,
         active_stake,
         active_drep,
         pool1_id_bytes,
         key_dep,
         devnet
       ) ++
       cbor_wire_cases(seeds, pparams, devnet))
    |> Enum.filter(fn c -> Map.has_key?(seeds.by_name, c.seed_key) end)
  end

  defp ed25519_cases(extra_seed) do
    vkey_len_cases =
      for len <- [0, 1, 31, 33, 64] do
        case_raw("wits_vkey_len_#{len}b", :plain_ada, fn ast, seed ->
          mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
            {resize_bytes(vk, len, 0x11), sig}
          end)
        end)
      end

    sig_len_cases =
      for len <- [0, 1, 31, 32, 33, 63, 65] do
        label = if len == 63, do: "dugite_63b_sig", else: "wits_sig_len_#{len}b"

        case_raw(label, :plain_ada, fn ast, seed ->
          mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
            {vk, resize_bytes(sig, len, 0x22)}
          end)
        end)
      end

    bad_vkeys = [
      {"vkey_identity_zero", <<0::256>>},
      {"vkey_order8_one", <<1>> <> <<0::248>>},
      {"vkey_torsion_ecff", <<0xEC>> <> :binary.copy(<<0xFF>>, 30) <> <<0x7F>>},
      {"vkey_all_ff_non_canon", :binary.copy(<<0xFF>>, 32)}
    ]

    vkey_point_cases =
      for {name, bad_vk} <- bad_vkeys do
        case_raw(name, :plain_ada, fn ast, seed ->
          mutate_first_vkey_witness(ast, seed.skey_seeds, fn _vk, sig ->
            {bad_vk, sig}
          end)
        end)
      end

    l_bytes_le = encode_le_32(@ed25519_order)
    l_plus_1_le = encode_le_32(@ed25519_order + 1)

    sig_malleability_cases = [
      case_raw("sig_all_ff_64b", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, _sig ->
          {vk, :binary.copy(<<0xFF>>, 64)}
        end)
      end),
      case_raw("sig_all_zero_64b", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, _sig ->
          {vk, <<0::512>>}
        end)
      end),
      case_raw("sig_s_equals_l", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
          r = binary_part(sig, 0, 32)
          {vk, r <> l_bytes_le}
        end)
      end),
      case_raw("sig_s_above_l", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
          r = binary_part(sig, 0, 32)
          {vk, r <> l_plus_1_le}
        end)
      end)
    ]

    bootstrap_specs = [
      {"bootstrap_extra_valid_32b_cc", 32, 64, 32, Cbor.encode({:map, []})},
      {"bootstrap_vkey_31b", 31, 64, 32, Cbor.encode({:map, []})},
      {"bootstrap_vkey_33b", 33, 64, 32, Cbor.encode({:map, []})},
      {"bootstrap_sig_63b", 32, 63, 32, Cbor.encode({:map, []})},
      {"bootstrap_chain_code_0b", 32, 64, 0, Cbor.encode({:map, []})},
      {"bootstrap_chain_code_33b", 32, 64, 33, Cbor.encode({:map, []})},
      {"bootstrap_corrupt_attrs", 32, 64, 32, <<0xFF, 0x00>>}
    ]

    bootstrap_cases =
      for {name, vk_len, sig_len, cc_len, attrs} <- bootstrap_specs do
        case_raw(name, :plain_ada, fn ast, seed ->
          {tx_id, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
          vk = CborMutator.pub_key!(extra_seed)
          {:ok, sig} = Crypto.ed25519_sign(extra_seed, tx_id)

          bw =
            {:array,
             [
               {:bytes, resize_bytes(vk, vk_len, 0x33)},
               {:bytes, resize_bytes(sig, sig_len, 0x44)},
               {:bytes, resize_bytes(:binary.copy(<<0x55>>, 32), cc_len, 0x55)},
               {:bytes, attrs}
             ]}

          next_wits = CborMutator.put_map_entry(wits_pairs, {:uint, 2}, {:array, [bw]})
          {:ok, encode_tx_wire(ast, body_raw, next_wits)}
        end)
      end

    vkey_len_cases ++
      sig_len_cases ++ vkey_point_cases ++ sig_malleability_cases ++ bootstrap_cases
  end

  defp hash_matrix_cases(
         utxo1_vkh,
         extra_vkh,
         active_stake,
         active_drep,
         pool1_id_bytes,
         key_dep,
         devnet
       ) do
    full_lengths = [0, 1, 27, 29, 31, 33, 56, 64]
    short_28_lengths = [27, 29, 56]
    short_32_lengths = [27, 31, 33, 56, 64]

    out_payment_cases =
      len_matrix("out_payment_cred", :plain_ada, short_28_lengths, fn ast, len ->
        bad_addr = <<0x60>> <> resize_bytes(utxo1_vkh, len, 0x1A)

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [replace_output_addr(first, bad_addr) | rest]}
          end)

        {ast, []}
      end)

    stake_reg_cases =
      len_matrix("cert_stake_reg_cred", :plain_ada, full_lengths, fn ast, len ->
        cred = {:array, [{:uint, 0}, {:bytes, resize_bytes(extra_vkh, len, 0x2B)}]}
        cert = {:array, [{:uint, 7}, cred, {:uint, key_dep}]}
        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end)

    stake_deleg_pool_cases =
      len_matrix("cert_stake_deleg_pool", :plain_ada, full_lengths, fn ast, len ->
        cred = {:array, [{:uint, 0}, {:bytes, active_stake.vkh}]}
        pool = resize_bytes(pool1_id_bytes, len, 0xAB)
        cert = {:array, [{:uint, 2}, cred, {:bytes, pool}]}
        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end)

    pool_retire_cases =
      len_matrix("cert_pool_retire_id", :plain_ada, short_28_lengths, fn ast, len ->
        cert =
          {:array, [{:uint, 4}, {:bytes, resize_bytes(pool1_id_bytes, len, 0x3C)}, {:uint, 10}]}

        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end)

    req_signer_cases =
      len_matrix("req_signer_hash", :plain_ada, full_lengths, fn ast, len ->
        h = resize_bytes(utxo1_vkh, len, 0x4D)

        {CborMutator.update_body_uint(ast, 14, fn _ -> {:tag, 258, {:array, [{:bytes, h}]}} end),
         []}
      end)

    vote_deleg_drep_cases =
      len_matrix("cert_vote_deleg_drep", :plain_ada, short_28_lengths, fn ast, len ->
        cred = {:array, [{:uint, 0}, {:bytes, active_stake.vkh}]}
        drep = {:array, [{:uint, 0}, {:bytes, resize_bytes(active_drep.vkh, len, 0x5E)}]}
        cert = {:array, [{:uint, 9}, cred, drep]}
        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end)

    auth_cc_hot_cases =
      len_matrix("cert_auth_cc_hot", :plain_ada, short_28_lengths, fn ast, len ->
        cold = {:array, [{:uint, 0}, {:bytes, extra_vkh}]}
        hot = {:array, [{:uint, 0}, {:bytes, resize_bytes(active_drep.vkh, len, 0x6F)}]}
        cert = {:array, [{:uint, 14}, cold, hot]}
        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, [cert]}} end), []}
      end)

    out_policy_cases =
      len_matrix("out_policy_id", :multi_asset, short_28_lengths, fn ast, len ->
        pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
        aname = Base.decode16!(devnet.utxos.token_name_hex, case: :lower)
        bad_pid = resize_bytes(pid, len, 0x71)
        ma = {:map, [{{:bytes, bad_pid}, {:map, [{{:bytes, aname}, {:uint, 1}}]}}]}

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [replace_output_multiasset(first, ma) | rest]}
          end)

        {ast, []}
      end)

    txin_txid_cases =
      len_matrix("txin_txid", :plain_ada, full_lengths, fn ast, len ->
        bad_txid = resize_bytes(:binary.copy(<<0x82>>, 32), len, 0x82)

        ast =
          CborMutator.update_body_uint(ast, 0, fn _ ->
            {:tag, 258, {:array, [{:array, [{:bytes, bad_txid}, {:uint, 0}]}]}}
          end)

        {ast, []}
      end)

    sdh_cases =
      len_matrix("script_data_hash", :plutus_v3_spend, full_lengths, fn ast, len ->
        {:bytes, valid_sdh} = CborMutator.get_body_uint(ast, 11)
        bad_sdh = resize_bytes(valid_sdh, len, 0x93)
        {CborMutator.update_body_uint(ast, 11, fn _ -> {:bytes, bad_sdh} end), []}
      end)

    aux_hash_cases =
      len_matrix("aux_data_hash", :plain_with_metadata, full_lengths, fn ast, len ->
        {:bytes, valid_aux} = CborMutator.get_body_uint(ast, 7)
        bad_aux = resize_bytes(valid_aux, len, 0xA4)
        {CborMutator.update_body_uint(ast, 7, fn _ -> {:bytes, bad_aux} end), []}
      end)

    out_datum_hash_cases =
      len_matrix("out_datum_hash", :plain_ada, full_lengths, fn ast, len ->
        bad_dh = resize_bytes(:binary.copy(<<0xB5>>, 32), len, 0xB5)
        datum_opt = {:array, [{:uint, 0}, {:bytes, bad_dh}]}

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [set_output_datum(first, datum_opt) | rest]}
          end)

        {ast, []}
      end)

    gov_anchor_cases =
      len_matrix("gov_anchor_hash", :gov_proposal_info, short_32_lengths, fn ast, len ->
        bad_h = resize_bytes(:binary.copy(<<0xC6>>, 32), len, 0xC6)

        ast =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, ret, act, {:array, [url, _h]}]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            items = [{:array, [dep, ret, act, {:array, [url, {:bytes, bad_h}]}]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end)

    gov_gaid_cases =
      len_matrix("gov_vote_gaid_txid", :gov_vote_drep_yes, [31, 33, 56], fn ast, len ->
        bad_tx = resize_bytes(:binary.copy(<<0xD7>>, 32), len, 0xD7)

        ast =
          CborMutator.update_body_uint(ast, 19, fn {:map,
                                                    [{voter, {:map, [{gaid, proc} | rv]}} | ro]} ->
            {:array, [_old_tx, ix]} = gaid
            new_gaid = {:array, [{:bytes, bad_tx}, ix]}
            {:map, [{voter, {:map, [{new_gaid, proc} | rv]}} | ro]}
          end)

        {ast, []}
      end)

    out_payment_cases ++
      stake_reg_cases ++
      stake_deleg_pool_cases ++
      pool_retire_cases ++
      req_signer_cases ++
      vote_deleg_drep_cases ++
      auth_cc_hot_cases ++
      out_policy_cases ++
      txin_txid_cases ++
      sdh_cases ++
      aux_hash_cases ++
      out_datum_hash_cases ++
      gov_anchor_cases ++
      gov_gaid_cases
  end

  defp cbor_wire_cases(seeds, _pparams, devnet) do
    nonmin_cases = [
      case_ast("nonmin_uint8_in_txin_index", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {tagged?, [{:array, [txid_b, _ix]} | rest]} = CborMutator.unwrap_set_items(t)
            items = [{:array, [txid_b, {:raw, <<0x18, 0x00>>}]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("nonmin_uint16_in_txin_index", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {tagged?, [{:array, [txid_b, _ix]} | rest]} = CborMutator.unwrap_set_items(t)
            items = [{:array, [txid_b, {:raw, <<0x19, 0x00, 0x00>>}]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("nonmin_uint8_body_map_key_0", :plain_ada, fn ast ->
        next_body =
          Enum.map(ast.body, fn
            {{:uint, 0}, v} -> {{:raw, <<0x18, 0x00>>}, v}
            other -> other
          end)

        {%{ast | body: next_body}, []}
      end),
      case_ast("nonmin_uint64_fee_balanced", :plain_ada, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)
        new_fee = fee + 10_000
        raw_fee = <<0x1B, new_fee::unsigned-big-64>>

        ast =
          ast
          |> CborMutator.update_body_uint(2, fn _ -> {:raw, raw_fee} end)
          |> CborMutator.adjust_last_output_lovelace(-10_000)

        {ast, []}
      end),
      case_raw("nonmin_uint8_wits_key_0", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)

        bad_wits =
          Enum.map(wits_pairs, fn
            {{:uint, 0}, v} -> {{:raw, <<0x18, 0x00>>}, v}
            other -> other
          end)

        {:ok, encode_tx_wire(ast, body_raw, bad_wits)}
      end)
    ]

    indef_cases = [
      case_ast("indef_inputs_array", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {_, items} = CborMutator.unwrap_set_items(t)
            {:array_indef, items}
          end)

        {ast, []}
      end),
      case_ast("indef_outputs_array", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, items} ->
            {:array_indef, items}
          end)

        {ast, []}
      end),
      case_raw("indef_wits_map", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)

        {:ok,
         Cbor.encode(
           {:array, [{:raw, body_raw}, {:map_indef, wits_pairs}, {:simple, 21}, ast.aux]}
         )}
      end),
      case_ast("indef_aux_map", :plain_with_metadata, fn ast ->
        next_aux =
          case ast.aux do
            {:map, entries} -> {:map_indef, entries}
            other -> other
          end

        {%{ast | aux: next_aux}, []}
      end),
      case_ast("indef_bytes_txin_txid", :plain_ada, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 0, fn t ->
            {tagged?, [{:array, [{:bytes, txid_b}, ix]} | rest]} =
              CborMutator.unwrap_set_items(t)

            <<a::binary-size(16), b::binary-size(16)>> = txid_b
            items = [{:array, [{:bytes_indef, [a, b]}, ix]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_raw("indef_bytes_vkey", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
          <<a::binary-size(16), b::binary-size(16)>> = vk
          {{:raw, Cbor.encode({:bytes_indef, [a, b]})}, {:bytes, sig}}
        end)
      end),
      case_raw("indef_bytes_sig", :plain_ada, fn ast, seed ->
        mutate_first_vkey_witness(ast, seed.skey_seeds, fn vk, sig ->
          <<a::binary-size(32), b::binary-size(32)>> = sig
          {{:bytes, vk}, {:raw, Cbor.encode({:bytes_indef, [a, b]})}}
        end)
      end),
      case_ast("indef_bytes_datum_wits", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:tag, 258, {:array, [{:bytes_indef, [<<1, 2>>, <<3, 4>>]}]}}
          end)

        {ast, []}
      end),
      case_ast("indef_text_gov_anchor_url", :gov_proposal_info, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, ret, act, {:array, [_url, h]}]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            indef_url = {:text_indef, ["https://", "tonic.invalid/p.json"]}
            items = [{:array, [dep, ret, act, {:array, [indef_url, h]}]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end)
    ]

    float_simple_cases = [
      case_ast("float16_in_body_key_25", :plain_ada, fn ast ->
        {%{ast | body: ast.body ++ [{{:uint, 25}, {:float16, <<0x3C, 0x00>>}}]}, []}
      end),
      case_ast("float64_in_wits_datum", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:tag, 258, {:array, [{:float64, <<0::64>>}]}}
          end)

        {ast, []}
      end),
      case_ast("simple_unassigned_32_in_wits_datum", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:tag, 258, {:array, [{:simple, 32}]}}
          end)

        {ast, []}
      end),
      case_ast("simple_undefined_23_in_wits_datum", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:tag, 258, {:array, [{:simple, 23}]}}
          end)

        {ast, []}
      end)
    ]

    set_uniqueness_cases = [
      case_raw("set_tag258_vkey_wits_valid", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        {_, items} = CborMutator.unwrap_set_items(wits_entry)

        next_wits =
          CborMutator.put_map_entry(wits_pairs, {:uint, 0}, {:tag, 258, {:array, items}})

        {:ok, encode_tx_wire(ast, body_raw, next_wits)}
      end),
      case_raw("set_tag258_dup_vkey_wits", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        {_, [first | _] = items} = CborMutator.unwrap_set_items(wits_entry)

        next_wits =
          CborMutator.put_map_entry(
            wits_pairs,
            {:uint, 0},
            {:tag, 258, {:array, items ++ [first]}}
          )

        {:ok, encode_tx_wire(ast, body_raw, next_wits)}
      end),
      case_ast("set_tag258_dup_datums", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:tag, 258, {:array, [{:uint, 42}, {:uint, 42}]}}
          end)

        {ast, []}
      end),
      case_ast("set_untagged_dup_datums", :plutus_v3_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 4, fn _ ->
            {:array, [{:uint, 42}, {:uint, 42}]}
          end)

        {ast, []}
      end),
      case_ast("set_tag258_dup_native_scripts", :native_script_spend, fn ast ->
        ast =
          CborMutator.update_wits_uint(ast, 1, fn t ->
            {_, [first | _] = items} = CborMutator.unwrap_set_items(t)
            {:tag, 258, {:array, items ++ [first]}}
          end)

        {ast, []}
      end),
      case_ast("set_empty_tag258_collateral", :plutus_v3_spend, fn ast ->
        {CborMutator.update_body_uint(ast, 13, fn _ -> {:tag, 258, {:array, []}} end), []}
      end),
      case_ast("set_empty_tag258_certs", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 4, fn _ -> {:tag, 258, {:array, []}} end), []}
      end),
      case_ast("set_empty_withdrawals_map", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 5, fn _ -> {:map, []} end), []}
      end),
      case_ast("set_tag258_unsorted_req_signers", :plain_ada, fn ast ->
        k1 = :binary.copy(<<0x11>>, 28)
        k2 = :binary.copy(<<0xFF>>, 28)

        {CborMutator.update_body_uint(ast, 14, fn _ ->
           {:tag, 258, {:array, [{:bytes, k2}, {:bytes, k1}]}}
         end), []}
      end)
    ]

    dup_unknown_map_cases = [
      case_raw("dup_map_key_wits_0", :plain_ada, fn ast, seed ->
        {_, body_raw, wits_pairs} = resign_parts(ast, seed.skey_seeds)
        entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})
        dup_wits = wits_pairs ++ [{{:uint, 0}, entry}]
        {:ok, encode_tx_wire(ast, body_raw, dup_wits)}
      end),
      case_ast("dup_map_key_mint_policy", :multi_asset, fn ast ->
        pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
        aname = Base.decode16!(devnet.utxos.token_name_hex, case: :lower)
        asset_map = {:map, [{{:bytes, aname}, {:uint, 1}}]}

        {CborMutator.update_body_uint(ast, 9, fn _ ->
           {:map, [{{:bytes, pid}, asset_map}, {{:bytes, pid}, asset_map}]}
         end), []}
      end),
      case_ast("dup_map_key_voting_voter", :gov_vote_drep_yes, fn ast ->
        {CborMutator.update_body_uint(ast, 19, fn {:map, [{v, inner} | _]} ->
           {:map, [{v, inner}, {v, inner}]}
         end), []}
      end),
      case_ast("unknown_body_key_23", :plain_ada, fn ast ->
        {%{ast | body: ast.body ++ [{{:uint, 23}, {:uint, 1}}]}, []}
      end),
      case_ast("unknown_body_key_25", :plain_ada, fn ast ->
        {%{ast | body: ast.body ++ [{{:uint, 25}, {:bytes, <<1, 2>>}}]}, []}
      end),
      case_ast("unknown_wits_key_20", :plain_ada, fn ast ->
        {%{ast | wits: ast.wits ++ [{{:uint, 20}, {:uint, 1}}]}, []}
      end)
    ]

    trailing_cases = [
      case_raw("trailing_byte_00", :plain_ada, fn ast, seed ->
        {raw, _} = CborMutator.encode_and_resign(ast, seed.skey_seeds, trailing_bytes: <<0x00>>)
        {:ok, raw}
      end),
      case_raw("trailing_byte_ff", :plain_ada, fn ast, seed ->
        {raw, _} = CborMutator.encode_and_resign(ast, seed.skey_seeds, trailing_bytes: <<0xFF>>)
        {:ok, raw}
      end),
      case_raw("trailing_bytes_0102", :plain_ada, fn ast, seed ->
        {raw, _} = CborMutator.encode_and_resign(ast, seed.skey_seeds, trailing_bytes: <<1, 2>>)
        {:ok, raw}
      end)
    ]

    int_boundary_specs = [
      {"nint_minus_1", {:nint, -1}},
      {"nint_min_int64", {:nint, -9_223_372_036_854_775_808}},
      {"uint_max_int64", {:uint, 9_223_372_036_854_775_807}},
      {"uint_pow2_63", {:uint, 9_223_372_036_854_775_808}},
      {"uint_max_uint64", {:uint, 18_446_744_073_709_551_615}},
      {"bigint_pow2_64", {:int, 18_446_744_073_709_551_616}},
      {"bigint_pow2_128", {:int, Bitwise.bsl(1, 128)}}
    ]

    int_boundary_cases =
      Enum.flat_map(int_boundary_specs, fn {label, term} ->
        [
          case_ast("int_bound_fee_#{label}", :plain_ada, fn ast ->
            {CborMutator.update_body_uint(ast, 2, fn _ -> term end), []}
          end),
          case_ast("int_bound_ttl_#{label}", :plain_ada, fn ast ->
            {CborMutator.update_body_uint(ast, 3, fn _ -> term end), []}
          end),
          case_ast("int_bound_coin_#{label}", :plain_ada, fn ast ->
            ast =
              CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
                {:array, [replace_output_coin(first, term) | rest]}
              end)

            {ast, []}
          end)
        ]
      end)

    size_cliff_cases = [
      case_raw("max_tx_size_exact_16384", :plain_ada, fn ast, seed ->
        build_exact_tx_size(ast, seed.skey_seeds, 16_384, devnet.pparams)
      end),
      case_raw("max_tx_size_exact_16385", :plain_ada, fn ast, seed ->
        build_exact_tx_size(ast, seed.skey_seeds, 16_385, devnet.pparams)
      end),
      case_raw("max_val_size_exact_5000", :plain_ada, fn ast, seed ->
        build_exact_val_size(ast, seed, seeds, 5_000, devnet)
      end),
      case_raw("max_val_size_exact_5001", :plain_ada, fn ast, seed ->
        build_exact_val_size(ast, seed, seeds, 5_001, devnet)
      end)
    ]

    nesting_cases =
      for depth <- [65, 128, 256] do
        case_ast("deep_nesting_datum_#{depth}", :plutus_v3_spend, fn ast ->
          nested = Enum.reduce(1..depth, {:uint, 1}, fn _, acc -> {:array, [acc]} end)

          ast =
            CborMutator.update_wits_uint(ast, 4, fn _ ->
              {:tag, 258, {:array, [nested]}}
            end)

          {ast, []}
        end)
      end

    wire_shape_cases = [
      case_ast("wire_3elem_aux_nil", :plain_ada, fn ast ->
        {%{ast | aux: nil}, [wire_mode: :three]}
      end),
      case_ast("wire_4elem_valid_aux_nil", :plain_ada, fn ast ->
        {%{ast | is_valid: true, aux: nil}, [wire_mode: :four]}
      end),
      case_ast("wire_4elem_valid_aux_map", :plain_with_metadata, fn ast ->
        {%{ast | is_valid: true}, [wire_mode: :four]}
      end),
      case_ast("wire_4elem_invalid_aux_nil", :plutus_v3_spend, fn ast ->
        {%{ast | is_valid: false, aux: nil}, [wire_mode: :four]}
      end),
      case_ast("wire_3elem_indef_body", :plain_ada, fn ast ->
        {ast, [wire_mode: :three, indef_body: true]}
      end)
    ]

    codec_reconciliation_cases = [
      case_ast("non_ascii_gov_anchor_url", :gov_proposal_info, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, ret, act, {:array, [_url, h]}]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            items = [
              {:array, [dep, ret, act, {:array, [{:text, "https://exämple.org/p.json"}, h]}]}
              | rest
            ]

            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("tag30_indef_array_pool_margin", :plain_ada, fn ast ->
        pool1 = devnet.pool1
        reward = <<0xE0>> <> devnet.keys.active_stake.vkh

        cert =
          {:array,
           [
             {:uint, 3},
             {:bytes, pool1.id_bytes},
             {:bytes, :binary.copy(<<0x12>>, 32)},
             {:uint, 0},
             {:uint, 340_000_000},
             {:tag, 30, {:array_indef, [{:uint, 1}, {:uint, 10}]}},
             {:bytes, reward},
             {:tag, 258, {:array, []}},
             {:array, []},
             nil
           ]}

        {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)

        ast =
          ast
          |> CborMutator.update_body_uint(4, fn _ -> {:tag, 258, {:array, [cert]}} end)
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, cur_fee + 25_000} end)
          |> CborMutator.adjust_last_output_lovelace(-25_000)

        {ast, [sign_seeds: [devnet.keys.utxo1_seed, pool1.cold_seed]]}
      end),
      case_ast("tag30_indef_bytes_bignum_margin", :plain_ada, fn ast ->
        pool1 = devnet.pool1
        reward = <<0xE0>> <> devnet.keys.active_stake.vkh

        cert =
          {:array,
           [
             {:uint, 3},
             {:bytes, pool1.id_bytes},
             {:bytes, :binary.copy(<<0x12>>, 32)},
             {:uint, 0},
             {:uint, 340_000_000},
             {:tag, 30, {:array, [{:tag, 2, {:bytes_indef, [<<1>>]}}, {:uint, 10}]}},
             {:bytes, reward},
             {:tag, 258, {:array, []}},
             {:array, []},
             nil
           ]}

        {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)

        ast =
          ast
          |> CborMutator.update_body_uint(4, fn _ -> {:tag, 258, {:array, [cert]}} end)
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, cur_fee + 25_000} end)
          |> CborMutator.adjust_last_output_lovelace(-25_000)

        {ast, [sign_seeds: [devnet.keys.utxo1_seed, pool1.cold_seed]]}
      end),
      case_ast("protver_pvminor_over_uint32", :gov_proposal_info, fn ast ->
        ast =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, ret, _act, anc]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            hf_act = {:array, [{:uint, 1}, nil, {:array, [{:uint, 10}, {:uint, 5_000_000_000}]}]}
            items = [{:array, [dep, ret, hf_act, anc]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast, []}
      end),
      case_ast("byron_addr_descending_keys", :plain_ada, fn ast ->
        payload =
          Cbor.encode(
            {:array,
             [
               {:bytes, :binary.copy(<<0x22>>, 28)},
               {:map,
                [
                  {{:uint, 2}, {:bytes, Cbor.encode({:uint, 42})}},
                  {{:uint, 1}, {:bytes, Cbor.encode({:bytes, <<1, 2, 3>>})}}
                ]},
               {:uint, 0}
             ]}
          )

        byron_bytes =
          Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, :erlang.crc32(payload)}]})

        ast =
          CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
            {:array, [replace_output_addr(first, byron_bytes) | rest]}
          end)

        {ast, []}
      end)
    ]

    nonmin_cases ++
      indef_cases ++
      float_simple_cases ++
      set_uniqueness_cases ++
      dup_unknown_map_cases ++
      trailing_cases ++
      int_boundary_cases ++
      size_cliff_cases ++
      nesting_cases ++
      wire_shape_cases ++
      codec_reconciliation_cases
  end

  defp len_matrix(prefix, seed_key, lengths, builder) do
    for len <- lengths do
      case_ast("#{prefix}_#{len}b", seed_key, fn ast ->
        builder.(ast, len)
      end)
    end
  end

  defp resize_bytes(bin, target_len, fill_byte) when target_len >= 0 do
    cur = byte_size(bin)

    cond do
      target_len == cur -> bin
      target_len < cur -> binary_part(bin, 0, target_len)
      true -> bin <> :binary.copy(<<fill_byte>>, target_len - cur)
    end
  end

  defp encode_le_32(int) when is_integer(int) and int >= 0 do
    bin = :binary.encode_unsigned(int, :little)
    resize_bytes(bin, 32, 0)
  end

  defp mutate_first_vkey_witness(ast, skey_seeds, fun) do
    {_, body_raw, wits_pairs} = resign_parts(ast, skey_seeds)
    wits_entry = CborMutator.find_map_entry(wits_pairs, {:uint, 0})

    {_, [{:array, [{:bytes, vk}, {:bytes, sig}]} | rest]} =
      CborMutator.unwrap_set_items(wits_entry)

    {next_vk, next_sig} = fun.(vk, sig)

    vk_term = if is_binary(next_vk), do: {:bytes, next_vk}, else: next_vk
    sig_term = if is_binary(next_sig), do: {:bytes, next_sig}, else: next_sig

    next_wits =
      CborMutator.put_map_entry(
        wits_pairs,
        {:uint, 0},
        {:array, [{:array, [vk_term, sig_term]} | rest]}
      )

    {:ok, encode_tx_wire(ast, body_raw, next_wits)}
  end

  defp encode_tx_wire(ast, body_raw, wits_pairs) do
    is_valid_term = if ast.is_valid, do: {:simple, 21}, else: {:simple, 20}
    Cbor.encode({:array, [{:raw, body_raw}, {:map, wits_pairs}, is_valid_term, ast.aux]})
  end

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

  defp build_exact_tx_size(ast, skey_seeds, target_bytes, pparams) do
    probe_fee = target_bytes * pparams.min_fee_a + pparams.min_fee_b + 50_000
    {:uint, old_fee} = CborMutator.get_body_uint(ast, 2)
    delta_fee = probe_fee - old_fee

    padded_ast =
      ast
      |> CborMutator.update_body_uint(2, fn _ -> {:uint, probe_fee} end)
      |> CborMutator.adjust_last_output_lovelace(-delta_fee)

    chunk = build_padded_aux_chunk(0)
    aux0 = {:map, [{{:uint, 0}, {:bytes, chunk}}]}
    aux0_hash = Crypto.blake2b_256(Cbor.encode(aux0))

    base_ast =
      padded_ast
      |> CborMutator.update_body_uint(7, fn _ -> {:bytes, aux0_hash} end)
      |> Map.put(:aux, aux0)

    {sample_raw, _} = CborMutator.encode_and_resign(base_ast, skey_seeds)
    diff = target_bytes - byte_size(sample_raw)

    payload_bytes = max(diff, 0)
    final_aux = {:map, [{{:uint, 0}, {:bytes, build_padded_aux_chunk(payload_bytes)}}]}
    final_aux_hash = Crypto.blake2b_256(Cbor.encode(final_aux))

    final_ast =
      base_ast
      |> CborMutator.update_body_uint(7, fn _ -> {:bytes, final_aux_hash} end)
      |> Map.put(:aux, final_aux)

    {raw1, _} = CborMutator.encode_and_resign(final_ast, skey_seeds)
    adjust = target_bytes - byte_size(raw1)

    adjusted_aux =
      {:map, [{{:uint, 0}, {:bytes, build_padded_aux_chunk(max(payload_bytes + adjust, 0))}}]}

    adjusted_hash = Crypto.blake2b_256(Cbor.encode(adjusted_aux))

    exact_ast =
      final_ast
      |> CborMutator.update_body_uint(7, fn _ -> {:bytes, adjusted_hash} end)
      |> Map.put(:aux, adjusted_aux)

    {raw, _} = CborMutator.encode_and_resign(exact_ast, skey_seeds)
    {:ok, raw}
  end

  defp build_padded_aux_chunk(0), do: <<>>

  defp build_padded_aux_chunk(len) do
    :binary.copy(<<0x41>>, len)
  end

  defp build_exact_val_size(ast, seed, seeds, target_bytes, devnet) do
    pparams = devnet.pparams
    pid = Base.decode16!(devnet.scripts.native_pid, case: :lower)
    ma_seed = Map.fetch!(seeds.by_name, :multi_asset)
    native_scripts_term = CborMutator.get_wits_uint(ma_seed.ast, 1)

    {:array, [first_out | _]} = CborMutator.get_body_uint(ast, 1)
    {out_coin, _} = extract_coin_and_ma(first_out)
    {:uint, orig_fee} = CborMutator.get_body_uint(ast, 2)
    input_lovelace = out_coin + orig_fee

    probe_fee = 500_000
    coin_term_val = input_lovelace - probe_fee
    assets = fill_assets_to_val_size(pid, coin_term_val, target_bytes)
    ma_term = {:map, [{{:bytes, pid}, {:map, assets}}]}

    single_out =
      replace_output_multiasset(replace_output_coin(first_out, {:uint, coin_term_val}), ma_term)

    ast1 =
      ast
      |> CborMutator.update_body_uint(1, fn _ -> {:array, [single_out]} end)
      |> CborMutator.update_body_uint(9, fn _ -> ma_term end)
      |> CborMutator.update_body_uint(2, fn _ -> {:uint, probe_fee} end)
      |> CborMutator.update_wits_uint(1, fn _ -> native_scripts_term end)

    {raw1, _} = CborMutator.encode_and_resign(ast1, seed.skey_seeds)
    exact_fee = byte_size(raw1) * pparams.min_fee_a + pparams.min_fee_b + 5_000
    final_coin = input_lovelace - exact_fee
    final_assets = fill_assets_to_val_size(pid, final_coin, target_bytes)
    final_ma = {:map, [{{:bytes, pid}, {:map, final_assets}}]}

    final_out =
      first_out
      |> replace_output_coin({:uint, final_coin})
      |> replace_output_multiasset(final_ma)

    final_ast =
      ast1
      |> CborMutator.update_body_uint(1, fn _ -> {:array, [final_out]} end)
      |> CborMutator.update_body_uint(9, fn _ -> final_ma end)
      |> CborMutator.update_body_uint(2, fn _ -> {:uint, exact_fee} end)

    {raw, _} = CborMutator.encode_and_resign(final_ast, seed.skey_seeds)
    {:ok, raw}
  end

  defp fill_assets_to_val_size(pid, coin, target_bytes) do
    base = for i <- 1..140, do: {{:bytes, <<i::unsigned-big-256>>}, {:uint, 1}}
    grow_assets_until(pid, coin, target_bytes, base, 141)
  end

  defp grow_assets_until(pid, coin, target_bytes, assets, next_id) do
    cur_size = val_encoded_size(pid, coin, assets)

    cond do
      cur_size == target_bytes ->
        assets

      cur_size < target_bytes ->
        delta = target_bytes - cur_size

        cond do
          delta < 3 ->
            grow_assets_until(pid, coin, target_bytes, Enum.drop(assets, -1), next_id)

          delta <= 35 ->
            tune_asset_size(pid, coin, target_bytes, assets, delta)

          true ->
            grow_assets_until(
              pid,
              coin,
              target_bytes,
              assets ++ [{{:bytes, <<next_id::unsigned-big-256>>}, {:uint, 1}}],
              next_id + 1
            )
        end

      true ->
        trimmed = Enum.drop(assets, -1)
        grow_assets_until(pid, coin, target_bytes, trimmed, next_id)
    end
  end

  defp tune_asset_size(pid, coin, target_bytes, assets, _delta) do
    Enum.find_value(0..32, assets, fn len ->
      name = if len == 0, do: <<>>, else: :binary.copy(<<0x5A>>, len)
      cand = assets ++ [{{:bytes, name}, {:uint, 1}}]

      if val_encoded_size(pid, coin, cand) == target_bytes do
        cand
      else
        nil
      end
    end) || assets
  end

  defp val_encoded_size(pid, coin, assets) do
    Cbor.encode({:array, [{:uint, coin}, {:map, [{{:bytes, pid}, {:map, assets}}]}]})
    |> byte_size()
  end

  defp extract_coin_and_ma({:map, kvs}) do
    case Enum.find(kvs, fn {k, _} -> k == {:uint, 1} end) do
      {{:uint, 1}, {:array, [{:uint, c}, ma]}} -> {c, ma}
      {{:uint, 1}, {:uint, c}} -> {c, {:map, []}}
      _ -> {2_000_000, {:map, []}}
    end
  end

  defp extract_coin_and_ma({:array, [_addr, {:array, [{:uint, c}, ma]}]}), do: {c, ma}
  defp extract_coin_and_ma({:array, [_addr, {:uint, c}]}), do: {c, {:map, []}}

  defp replace_output_addr({:map, kvs}, addr) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 0}, _} -> {{:uint, 0}, {:bytes, addr}}
       other -> other
     end)}
  end

  defp replace_output_addr({:array, [_ | rest]}, addr), do: {:array, [{:bytes, addr} | rest]}

  defp replace_output_multiasset({:map, kvs}, ma) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [coin | _]}} -> {{:uint, 1}, {:array, [coin, ma]}}
       {{:uint, 1}, coin} -> {{:uint, 1}, {:array, [coin, ma]}}
       other -> other
     end)}
  end

  defp replace_output_multiasset({:array, [addr, {:array, [coin | _]}]}, ma) do
    {:array, [addr, {:array, [coin, ma]}]}
  end

  defp replace_output_multiasset({:array, [addr, coin]}, ma) do
    {:array, [addr, {:array, [coin, ma]}]}
  end

  defp replace_output_coin({:map, kvs}, coin_term) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [_ | rest]}} -> {{:uint, 1}, {:array, [coin_term | rest]}}
       {{:uint, 1}, _} -> {{:uint, 1}, coin_term}
       other -> other
     end)}
  end

  defp replace_output_coin({:array, [addr, {:array, [_ | rest]}]}, coin_term) do
    {:array, [addr, {:array, [coin_term | rest]}]}
  end

  defp replace_output_coin({:array, [addr, _]}, coin_term), do: {:array, [addr, coin_term]}

  defp set_output_datum({:map, kvs}, datum_opt) do
    if Enum.any?(kvs, fn {k, _} -> k == {:uint, 2} end) do
      {:map,
       Enum.map(kvs, fn
         {{:uint, 2}, _} -> {{:uint, 2}, datum_opt}
         other -> other
       end)}
    else
      {:map, kvs ++ [{{:uint, 2}, datum_opt}]}
    end
  end

  defp set_output_datum({:array, [addr, val | _]}, {:array, [{:uint, 0}, hash]}) do
    {:array, [addr, val, hash]}
  end

  defp set_output_datum({:array, [addr, val | _]}, other) do
    {:array, [addr, val, other]}
  end

  defp case_ast(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :ast, fun: fun}
  defp case_raw(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :raw, fun: fun}
end
