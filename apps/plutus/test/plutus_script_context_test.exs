defmodule Plutus.ScriptContextTest do
  use ExUnit.Case, async: true

  defp base_tx do
    tx_id = :binary.copy(<<0x11>>, 32)
    key_hash = :binary.copy(<<0x22>>, 28)
    script_hash = :binary.copy(<<0x33>>, 28)
    datum_hash = :binary.copy(<<0x44>>, 32)
    policy_id = :binary.copy(<<0x55>>, 28)

    %{
      id: tx_id,
      protocol_version: 10,
      inputs: [
        %{
          ref: {tx_id, 0},
          output: %{
            address: {:shelley, {:key_hash, key_hash}, {:credential, {:key_hash, key_hash}}},
            value: %{lovelace: 5_000_000, multi_asset: %{}},
            datum: {:hash, datum_hash},
            reference_script: nil
          }
        }
      ],
      reference_inputs: [
        %{
          ref: {:binary.copy(<<0x99>>, 32), 1},
          output: %{
            address: {:shelley, {:script_hash, script_hash}, nil},
            value: %{lovelace: 2_000_000, multi_asset: %{}},
            datum: :none,
            reference_script: script_hash
          }
        }
      ],
      outputs: [
        %{
          address: {:shelley, {:key_hash, key_hash}, nil},
          value: %{lovelace: 4_800_000, multi_asset: %{}},
          datum: :none,
          reference_script: nil
        }
      ],
      fee: 200_000,
      mint: %{policy_id => %{<<"TOK">> => 10}},
      certificates: [{:reg_deposit, {:key_hash, key_hash}, 2_000_000}],
      withdrawals: [{{:key_hash, key_hash}, 1_000_000}],
      valid_range: %{},
      signatories: [key_hash],
      redeemers: [{{:spending, {tx_id, 0}}, {:i, 42}}],
      datums: [{datum_hash, {:i, 7}}],
      votes: [],
      proposal_procedures: [],
      current_treasury_amount: nil,
      treasury_donation: 0,
      redeemer: {:i, 42}
    }
  end

  test "builds V1, V2, and V3 ScriptContext with exact field counts and encodings" do
    tx = base_tx()
    tx_id = tx.id
    purpose = {:spending, {tx_id, 0}}

    {:ok, {:constr, 0, [{:constr, 0, v1_fields}, v1_purpose]}} =
      Plutus.build_script_context(:v1, tx, purpose)

    assert length(v1_fields) == 10
    assert {:constr, 0, [{:b, ^tx_id}]} = List.last(v1_fields)
    assert {:list, [{:constr, 0, [{:constr, 0, _}, {:i, 1_000_000}]}]} = Enum.at(v1_fields, 5)
    assert {:constr, 1, [{:constr, 0, [{:constr, 0, [{:b, ^tx_id}]}, {:i, 0}]}]} = v1_purpose

    {:ok, {:constr, 0, [{:constr, 0, v2_fields}, _v2_purpose]}} =
      Plutus.build_script_context(:v2, tx, purpose)

    assert length(v2_fields) == 12
    assert {:list, [_ref_in]} = Enum.at(v2_fields, 1)
    assert {:map, _} = Enum.at(v2_fields, 6)
    assert {:map, _} = Enum.at(v2_fields, 9)
    assert {:map, _} = Enum.at(v2_fields, 10)

    {:ok, {:constr, 0, [{:constr, 0, v3_fields}, {:i, 42}, v3_script_info]}} =
      Plutus.build_script_context(:v3, tx, {:spending, {tx_id, 0}, {:i, 7}})

    assert length(v3_fields) == 16
    assert {:i, 200_000} = Enum.at(v3_fields, 3)
    assert {:b, ^tx_id} = Enum.at(v3_fields, 11)

    assert {:constr, 1, [{:constr, 0, [{:b, ^tx_id}, {:i, 0}]}, {:constr, 0, [{:i, 7}]}]} =
             v3_script_info
  end

  test "enforces Conway guards for Byron addresses, V1 inline datums, V1/V2 governance, and PV11 disjoint refs" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}

    byron_out = %{address: {:byron, <<1, 2, 3>>}, value: 1_000_000, datum: :none}
    tx_byron = %{tx | outputs: [byron_out]}

    assert {:error, :byron_address_in_context} =
             Plutus.build_script_context(:v1, tx_byron, purpose)

    assert {:error, :byron_address_in_context} =
             Plutus.build_script_context(:v2, tx_byron, purpose)

    assert {:error, :byron_address_in_context} =
             Plutus.build_script_context(:v3, tx_byron, purpose)

    inline_out = %{hd(tx.outputs) | datum: {:inline, {:i, 1}}}
    tx_inline = %{tx | outputs: [inline_out]}

    assert {:error, :inline_datums_not_supported} =
             Plutus.build_script_context(:v1, tx_inline, purpose)

    assert {:ok, _} = Plutus.build_script_context(:v2, tx_inline, purpose)
    assert {:ok, _} = Plutus.build_script_context(:v3, tx_inline, purpose)

    ref_script_out = %{hd(tx.outputs) | reference_script: :binary.copy(<<0x77>>, 28)}
    tx_ref_script = %{tx | outputs: [ref_script_out]}

    assert {:ok, _} = Plutus.build_script_context(:v1, tx_ref_script, purpose)
    assert {:ok, _} = Plutus.build_script_context(:v2, tx_ref_script, purpose)
    assert {:ok, _} = Plutus.build_script_context(:v3, tx_ref_script, purpose)

    tx_votes = %{tx | votes: [{{:stake_pool, :binary.copy(<<1>>, 28)}, [{{tx.id, 0}, :yes}]}]}

    assert {:error, :voting_procedures_not_supported} =
             Plutus.build_script_context(:v1, tx_votes, purpose)

    assert {:error, :voting_procedures_not_supported} =
             Plutus.build_script_context(:v2, tx_votes, purpose)

    assert {:ok, _} = Plutus.build_script_context(:v3, tx_votes, purpose)

    tx_donation = %{tx | treasury_donation: 100}

    assert {:error, :treasury_donation_not_supported} =
             Plutus.build_script_context(:v1, tx_donation, purpose)

    assert {:error, :treasury_donation_not_supported} =
             Plutus.build_script_context(:v2, tx_donation, purpose)

    assert {:ok, _} = Plutus.build_script_context(:v3, tx_donation, purpose)

    tx_treasury = %{tx | current_treasury_amount: 500}

    assert {:error, :current_treasury_not_supported} =
             Plutus.build_script_context(:v1, tx_treasury, purpose)

    assert {:error, :current_treasury_not_supported} =
             Plutus.build_script_context(:v2, tx_treasury, purpose)

    assert {:ok, _} = Plutus.build_script_context(:v3, tx_treasury, purpose)

    tx_overlap = %{tx | reference_inputs: tx.inputs, protocol_version: 10}
    assert {:ok, _} = Plutus.build_script_context(:v3, tx_overlap, purpose)

    tx_overlap_pv11 = %{tx | reference_inputs: tx.inputs, protocol_version: 11}

    assert {:ok, _} = Plutus.build_script_context(:v1, tx_overlap_pv11, purpose)
    assert {:ok, _} = Plutus.build_script_context(:v2, tx_overlap_pv11, purpose)

    assert {:error, :reference_inputs_not_disjoint_from_inputs} =
             Plutus.build_script_context(:v3, tx_overlap_pv11, purpose)
  end

  test "sorts withdrawals differently for V1/V2 (key first) vs V3 (script first)" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}
    key_cred = {:key_hash, :binary.copy(<<0xAA>>, 28)}
    script_cred = {:script_hash, :binary.copy(<<0x11>>, 28)}
    tx_w = %{tx | withdrawals: [{script_cred, 100}, {key_cred, 200}]}

    {:ok, {:constr, 0, [{:constr, 0, v2_fields}, _]}} =
      Plutus.build_script_context(:v2, tx_w, purpose)

    {:map, [{{:constr, 0, [{:constr, first_v2_tag, _}]}, v2_amt} | _]} = Enum.at(v2_fields, 6)
    assert first_v2_tag == 0
    assert v2_amt == {:i, 200}

    {:ok, {:constr, 0, [{:constr, 0, v3_fields}, _, _]}} =
      Plutus.build_script_context(:v3, tx_w, purpose)

    {:map, [{{:constr, first_v3_tag, _}, v3_amt} | _]} = Enum.at(v3_fields, 6)
    assert first_v3_tag == 1
    assert v3_amt == {:i, 100}
  end

  test "returns structured errors for invalid version, tx_id, datum, range, and purpose" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}

    assert {:error, {:unsupported_plutus_version, :v5}} =
             Plutus.build_script_context(:v5, tx, purpose)

    assert {:error, :missing_tx_id} =
             Plutus.build_script_context(:v3, Map.delete(tx, :id), purpose)

    assert {:error, {:invalid_valid_range, :bad}} =
             Plutus.build_script_context(:v3, %{tx | valid_range: :bad}, purpose)

    assert {:error, {:invalid_purpose, {:certifying, :bad_only}}} =
             Plutus.build_script_context(:v3, tx, {:certifying, :bad_only})

    out_nil_datum = %{hd(tx.outputs) | datum: nil, value: %{lovelace: 0, multi_asset: %{}}}

    assert {:ok, {:constr, 0, [{:constr, 0, v3_fields}, _, _]}} =
             Plutus.build_script_context(:v3, %{tx | outputs: [out_nil_datum]}, purpose)

    {:list, [{:constr, 0, [_, {:map, ada_entries}, _, _]}]} = Enum.at(v3_fields, 2)
    assert [{{:b, <<>>}, {:map, [{{:b, <<>>}, {:i, 0}}]}}] = ada_entries
  end

  test "PV9 omits deposit in V3 RegDeposit certificate while PV10 includes it" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}

    {:ok, {:constr, 0, [{:constr, 0, v3_pv9}, _, _]}} =
      Plutus.build_script_context(:v3, %{tx | protocol_version: 9}, purpose)

    assert {:list, [{:constr, 0, [_, {:constr, 1, []}]}]} = Enum.at(v3_pv9, 5)

    {:ok, {:constr, 0, [{:constr, 0, v3_pv10}, _, _]}} =
      Plutus.build_script_context(:v3, %{tx | protocol_version: 10}, purpose)

    assert {:list, [{:constr, 0, [_, {:constr, 0, [{:i, 2_000_000}]}]}]} = Enum.at(v3_pv10, 5)
  end

  test "UpdateCommittee reduces unreduced rational quorum to lowest terms in V3 ScriptContext" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}

    proposals = [
      %{
        deposit: 1_000_000,
        return_addr: {:key_hash, :binary.copy(<<0x44>>, 28)},
        gov_action: {:update_committee, nil, [], [], {2, 4}}
      }
    ]

    {:ok, {:constr, 0, [{:constr, 0, v3_fields}, _, _]}} =
      Plutus.build_script_context(:v3, %{tx | proposal_procedures: proposals}, purpose)

    assert {:list,
            [
              {:constr, 0, [_, _, {:constr, 4, [_, _, _, {:constr, 0, [{:i, 1}, {:i, 2}]}]}]}
            ]} = Enum.at(v3_fields, 13)
  end

  test "V1 TxInfo filters Byron outputs in Alonzo (<7) and enforces Babbage (7..8) reference restrictions" do
    tx = base_tx()
    purpose = {:spending, {tx.id, 0}}

    byron_in = %{
      ref: {tx.id, 9},
      output: %{address: {:byron, <<1, 2, 3>>}, value: 1_000_000, datum: :none}
    }

    byron_out = %{address: {:byron, <<1, 2, 3>>}, value: 1_000_000, datum: :none}
    shelley_out = hd(tx.outputs)

    tx_alonzo_byron = %{
      tx
      | protocol_version: 6,
        inputs: [byron_in | tx.inputs],
        outputs: [byron_out, shelley_out],
        reference_inputs: []
    }

    assert {:ok, {:constr, 0, [{:constr, 0, v1_fields}, _]}} =
             Plutus.build_script_context(:v1, tx_alonzo_byron, purpose)

    {:list, inputs_encoded} = Enum.at(v1_fields, 0)
    {:list, outputs_encoded} = Enum.at(v1_fields, 1)
    assert length(inputs_encoded) == length(tx.inputs)
    assert length(outputs_encoded) == 1

    tx_babbage_ref_in = %{tx | protocol_version: 7}

    assert {:error, :reference_inputs_not_supported} =
             Plutus.build_script_context(:v1, tx_babbage_ref_in, purpose)

    ref_script_out = %{shelley_out | reference_script: :binary.copy(<<0x77>>, 28)}

    tx_babbage_ref_script = %{
      tx
      | protocol_version: 7,
        reference_inputs: [],
        outputs: [ref_script_out]
    }

    assert {:error, :reference_scripts_not_supported} =
             Plutus.build_script_context(:v1, tx_babbage_ref_script, purpose)

    assert {:ok, _} =
             Plutus.build_script_context(
               :v1,
               %{tx_babbage_ref_script | protocol_version: 10},
               purpose
             )

    byron_ref_in = %{
      ref: {tx.id, 10},
      output: %{address: {:byron, <<1, 2, 3>>}, value: 1_000_000, datum: :none}
    }

    inline_ref_in = %{
      ref: {tx.id, 11},
      output: %{shelley_out | datum: {:inline, {:i, 42}}}
    }

    tx_conway_byron_ref = %{
      tx
      | protocol_version: 10,
        reference_inputs: [byron_ref_in]
    }

    assert {:error, :byron_address_in_context} =
             Plutus.build_script_context(:v1, tx_conway_byron_ref, purpose)

    tx_conway_inline_ref = %{
      tx
      | protocol_version: 10,
        reference_inputs: [inline_ref_in]
    }

    assert {:error, :inline_datums_not_supported} =
             Plutus.build_script_context(:v1, tx_conway_inline_ref, purpose)

    assert {:error, :reference_inputs_not_supported} =
             Plutus.build_script_context(
               :v1,
               %{tx_conway_byron_ref | protocol_version: 8},
               purpose
             )

    tx_v1_v2_certs = %{
      tx
      | protocol_version: 10,
        reference_inputs: [],
        certificates: [:genesis_deleg, :mir]
    }

    assert {:ok, {:constr, 0, [{:constr, 0, v1_cert_fields}, _]}} =
             Plutus.build_script_context(:v1, tx_v1_v2_certs, purpose)

    assert Enum.at(v1_cert_fields, 4) == {:list, [{:constr, 5, []}, {:constr, 6, []}]}

    assert {:ok, {:constr, 0, [{:constr, 0, v2_cert_fields}, _]}} =
             Plutus.build_script_context(:v2, tx_v1_v2_certs, purpose)

    assert Enum.at(v2_cert_fields, 5) == {:list, [{:constr, 5, []}, {:constr, 6, []}]}
  end

  test "build_top_tx_info_v4 preserves SubTxInfo fields, batch order, mint/burn split, guard ordering, and vote merge" do
    sub_id = :binary.copy(<<0xA1>>, 32)
    top_id = :binary.copy(<<0xB2>>, 32)
    in_high = {:binary.copy(<<0xFF>>, 32), 0}
    in_low = {:binary.copy(<<0x10>>, 32), 0}
    ref_high = {:binary.copy(<<0xEE>>, 32), 1}
    ref_low = {:binary.copy(<<0x11>>, 32), 1}
    pid = :binary.copy(<<0x44>>, 28)
    kh_guard = {:key_hash, :binary.copy(<<0x01>>, 28)}
    sh_guard = {:script_hash, :binary.copy(<<0xFF>>, 28)}
    voter = {:drep, {:key_hash, :binary.copy(<<0x55>>, 28)}}
    ga1 = {:binary.copy(<<0x01>>, 32), 0}
    ga2 = {:binary.copy(<<0x02>>, 32), 0}

    sample_out = %{
      address: {:shelley, {:key_hash, :binary.copy(<<0x22>>, 28)}, nil},
      value: 2_000_000,
      datum: :none,
      reference_script: nil
    }

    sub_tx = %{
      id: sub_id,
      sub_tx_ix: 0,
      protocol_version: 12,
      valid_range: %{},
      inputs: [%{ref: in_high, output: sample_out}],
      reference_inputs: [%{ref: ref_high, output: sample_out}],
      outputs: [sample_out],
      mint: %{pid => %{"TOK" => 10}},
      certificates: [],
      withdrawals: [],
      direct_deposits: [],
      account_balance_intervals: [],
      guards: [kh_guard, sh_guard],
      required_top_level_guards: [{kh_guard, nil}],
      signatories: [],
      datums: [],
      redeemers: [],
      redeemers_v4: [],
      votes: [{voter, [{ga1, :yes}, {ga2, :no}]}],
      proposal_procedures: [],
      current_treasury_amount: nil,
      treasury_donation: 0,
      guard_datum: {:i, 42}
    }

    top_tx = %{
      id: top_id,
      sub_tx_ix: nil,
      protocol_version: 12,
      valid_range: %{},
      inputs: [%{ref: in_low, output: sample_out}],
      reference_inputs: [%{ref: ref_low, output: sample_out}],
      outputs: [sample_out],
      fee: 500_000,
      mint: %{pid => %{"TOK" => -10}},
      certificates: [],
      withdrawals: [],
      direct_deposits: [],
      account_balance_intervals: [],
      guards: [kh_guard],
      required_top_level_guards: [{sh_guard, nil}],
      signatories: [],
      datums: [],
      redeemers: [],
      redeemers_v4: [],
      votes: [{voter, [{ga2, :abstain}]}],
      proposal_procedures: [],
      current_treasury_amount: nil,
      treasury_donation: 0,
      starting_account_balance_intervals: [],
      guard_datum: {:i, 99}
    }

    assert {:ok,
            {:list, [{:list, [sub_encoded]}, {:map, batch_datums}, {:map, []}, {:list, ttis}]}} =
             Plutus.ScriptContext.build_top_tx_info_v4(top_tx, [sub_tx])

    in_high_h = elem(in_high, 0)
    in_low_h = elem(in_low, 0)
    ref_high_h = elem(ref_high, 0)
    ref_low_h = elem(ref_low, 0)

    {:list, sub_fields} = sub_encoded
    assert Enum.at(sub_fields, 0) == {:b, sub_id}
    assert Enum.at(sub_fields, 1) == {:constr, 0, [{:i, 0}]}
    {:list, [sub_in]} = Enum.at(sub_fields, 2)
    assert {:list, [{:list, [{:b, ^in_high_h}, {:i, 0}]}, _]} = sub_in

    assert Enum.at(sub_fields, 11) ==
             {:list,
              [{:constr, 1, [{:b, elem(sh_guard, 1)}]}, {:constr, 0, [{:b, elem(kh_guard, 1)}]}]}

    assert Enum.sort(batch_datums) ==
             Enum.sort([{{:b, sub_id}, {:i, 42}}, {{:b, top_id}, {:i, 99}}])

    assert {:list, [{:b, ^sub_id}, {:b, ^top_id}]} = Enum.at(ttis, 0)

    {:list, [first_ttis_in, second_ttis_in]} = Enum.at(ttis, 1)
    assert {:list, [{:list, [{:b, ^in_high_h}, {:i, 0}]}, _]} = first_ttis_in
    assert {:list, [{:list, [{:b, ^in_low_h}, {:i, 0}]}, _]} = second_ttis_in

    {:list, [first_ttis_ref, second_ttis_ref]} = Enum.at(ttis, 2)
    assert {:list, [{:list, [{:b, ^ref_high_h}, {:i, 1}]}, _]} = first_ttis_ref
    assert {:list, [{:list, [{:b, ^ref_low_h}, {:i, 1}]}, _]} = second_ttis_ref

    assert {:map, [{{:b, ^pid}, {:map, [{{:b, "TOK"}, {:i, 10}}]}}]} = Enum.at(ttis, 4)
    assert {:map, [{{:b, ^pid}, {:map, [{{:b, "TOK"}, {:i, -10}}]}}]} = Enum.at(ttis, 5)

    assert Enum.at(ttis, 10) ==
             {:list,
              [
                {:constr, 1, [{:b, elem(sh_guard, 1)}]},
                {:constr, 0, [{:b, elem(kh_guard, 1)}]},
                {:constr, 0, [{:b, elem(kh_guard, 1)}]}
              ]}

    assert Enum.at(ttis, 11) ==
             {:list,
              [
                {:constr, 1, [{:b, elem(sh_guard, 1)}]},
                {:constr, 0, [{:b, elem(kh_guard, 1)}]}
              ]}

    {:map, [{_, {:map, merged_voter_entries}}]} = Enum.at(ttis, 14)

    assert merged_voter_entries == [
             {{:list, [{:b, elem(ga1, 0)}, {:i, 0}]}, {:constr, 1, []}},
             {{:list, [{:b, elem(ga2, 0)}, {:i, 0}]}, {:constr, 2, []}}
           ]
  end
end
