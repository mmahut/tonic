defmodule Plutus.Phase2ParityTest do
  use ExUnit.Case, async: true

  alias Plutus.{BigInt, Builtins, Cek, CostModel, Data, ScriptContext}

  test "CEK flushes pending slippage before builtin invocation in uniform and non-uniform modes" do
    inner =
      {:apply, {:apply, {:builtin, :divide_integer}, {:con, :integer, 1}}, {:con, :integer, 0}}

    term =
      Enum.reduce(1..10, inner, fn _, acc ->
        {:apply, {:lam, acc}, {:con, :integer, 1}}
      end)

    u_costs = CostModel.default_for(:v3, 10)
    nu_costs = %{u_costs | var_cpu: u_costs.var_cpu + 1}

    for costs <- [u_costs, nu_costs] do
      {div_cpu, div_mem} = CostModel.eval_cost(costs, :divide_integer, 1, 1)

      step_cpu =
        costs.apply_cpu * 12 + costs.lam_cpu * 10 + costs.var_cpu * 0 + costs.builtin_cpu +
          costs.const_cpu * 12

      step_mem =
        costs.apply_mem * 12 + costs.lam_mem * 10 + costs.builtin_mem + costs.const_mem * 12

      unflushed_passes_cpu = costs.startup_cpu + div_cpu + 1

      assert unflushed_passes_cpu < costs.startup_cpu + step_cpu

      assert {:error, :out_of_budget} =
               Cek.evaluate_value(term, costs, {unflushed_passes_cpu, 10_000_000})

      exact_cpu = costs.startup_cpu + step_cpu + div_cpu
      exact_mem = costs.startup_mem + step_mem + div_mem

      assert {:error, :division_by_zero} = Cek.evaluate_value(term, costs, {exact_cpu, exact_mem})
    end
  end

  test "BigInt tuples are handled safely across bit_length, integer_size, and builtins" do
    assert BigInt.bit_length({:big, 0, []}) == 0

    pos_big = {:big, 1, [1, 0, 1]}
    neg_big = {:big, -1, [1, 0, 1]}
    assert Data.integer_size(pos_big) > 1

    costs = CostModel.default_for(:v3, 10)
    budget = 100_000_000_000_000_000_000_000

    assert {:error, :integer_out_of_bounds} =
             Builtins.apply_builtin(
               :slice_byte_string,
               [
                 {:con, :integer, neg_big},
                 {:con, :integer, pos_big},
                 {:con, :bytestring, "abcd"}
               ],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :bytestring, "cd"}, _, _, _} =
             Builtins.apply_builtin(
               :slice_byte_string,
               [{:con, :integer, 2}, {:con, :integer, 2}, {:con, :bytestring, "abcd"}],
               budget,
               budget,
               costs,
               []
             )

    assert {:error, :negative_size} =
             Builtins.apply_builtin(
               :integer_to_byte_string,
               [{:con, :bool, true}, {:con, :integer, neg_big}, {:con, :integer, 1}],
               budget,
               budget,
               costs,
               []
             )

    assert {:error, :negative_input} =
             Builtins.apply_builtin(
               :integer_to_byte_string,
               [{:con, :bool, true}, {:con, :integer, 1}, {:con, :integer, neg_big}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :bytestring, <<0, 0>>}, _, _, _} =
             Builtins.apply_builtin(
               :shift_byte_string,
               [{:con, :bytestring, <<0xAA, 0xBB>>}, {:con, :integer, pos_big}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :bytestring, <<0xAA, 0xBB>>}, _, _, _} =
             Builtins.apply_builtin(
               :rotate_byte_string,
               [{:con, :bytestring, <<0xAA, 0xBB>>}, {:con, :integer, {:big, 1, [16, 0, 0]}}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, {:list, :integer}, [1, 2]}, _, _, _} =
             Builtins.apply_builtin(
               :drop_list,
               [{:con, :integer, neg_big}, {:con, {:list, :integer}, [1, 2]}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, {:list, :integer}, []}, _, _, _} =
             Builtins.apply_builtin(
               :drop_list,
               [{:con, :integer, pos_big}, {:con, {:list, :integer}, [1, 2]}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 0}, _, _, _} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, pos_big}, {:con, :integer, 0}, {:con, :integer, 1}],
               budget,
               budget,
               costs,
               []
             )
  end

  test "ScriptContext sorts direct V3 votes canonically and accepts V4 3-tuple treasury withdrawals" do
    kh1 = :binary.copy(<<0x11>>, 28)
    kh2 = :binary.copy(<<0x22>>, 28)
    sh1 = :binary.copy(<<0x33>>, 28)
    tx1 = :binary.copy(<<0x44>>, 32)
    tx2 = :binary.copy(<<0x55>>, 32)
    tx_id = :binary.copy(<<0x99>>, 32)

    base_tx = %{
      id: tx_id,
      protocol_version: 10,
      inputs: [],
      reference_inputs: [],
      outputs: [],
      fee: 200_000,
      mint: %{},
      certificates: [],
      withdrawals: [],
      valid_range: %{},
      signatories: [],
      redeemers: [],
      datums: [],
      votes: [
        {{:stake_pool, kh2}, [{{tx2, 1}, :yes}, {{tx1, 0}, :no}]},
        {{:committee, {:key_hash, kh1}}, [{{tx1, 0}, :abstain}]},
        {{:drep, {:script_hash, sh1}}, [{{tx1, 2}, :yes}]}
      ],
      proposal_procedures: [],
      treasury_donation: 0,
      current_treasury_amount: nil
    }

    assert {:ok, {:constr, 0, fields}} = ScriptContext.build_tx_info(:v3, base_tx)
    {:map, encoded_votes} = Enum.at(fields, 12)
    assert [{v0, _}, {v1, _}, {v2, {:map, pool_votes}}] = encoded_votes
    assert elem(v0, 1) == 0
    assert elem(v1, 1) == 1
    assert elem(v2, 1) == 2

    assert [{{:constr, 0, [{:b, ^tx1}, {:i, 0}]}, _}, {{:constr, 0, [{:b, ^tx2}, {:i, 1}]}, _}] =
             pool_votes

    v4_tx = %{
      base_tx
      | protocol_version: 12,
        votes: [],
        proposal_procedures: [
          %{
            deposit: 1_000_000,
            return_addr: {:key_hash, kh1},
            gov_action:
              {:treasury_withdrawals, [{0, {:key_hash, kh2}, 500}, {0, {:script_hash, sh1}, 700}],
               nil}
          }
        ]
    }

    assert {:ok, _} = ScriptContext.build_tx_info(:v4, v4_tx)
  end

  test "sliceByteString enforces signed 64-bit bounds across all semantics" do
    min_i64 = -9_223_372_036_854_775_808
    max_i64 = 9_223_372_036_854_775_807
    budget = 100_000_000_000_000

    for costs <- [CostModel.default_for(:v3, 10), CostModel.default_for(:v3, 11)] do
      assert {:ok, {:con, :bytestring, "abcd"}, _, _, _} =
               Builtins.apply_builtin(
                 :slice_byte_string,
                 [
                   {:con, :integer, min_i64},
                   {:con, :integer, max_i64},
                   {:con, :bytestring, "abcd"}
                 ],
                 budget,
                 budget,
                 costs,
                 []
               )

      assert {:error, :integer_out_of_bounds} =
               Builtins.apply_builtin(
                 :slice_byte_string,
                 [
                   {:con, :integer, max_i64 + 1},
                   {:con, :integer, 1},
                   {:con, :bytestring, "abcd"}
                 ],
                 budget,
                 budget,
                 costs,
                 []
               )

      assert {:error, :integer_out_of_bounds} =
               Builtins.apply_builtin(
                 :slice_byte_string,
                 [
                   {:con, :integer, 0},
                   {:con, :integer, min_i64 - 1},
                   {:con, :bytestring, "abcd"}
                 ],
                 budget,
                 budget,
                 costs,
                 []
               )
    end
  end

  test "PV11 enforces 65536-byte CByteString bound across builtins and CEK fast paths" do
    ok_bs = :binary.copy(<<0x41>>, 65_536)
    big_bs = :binary.copy(<<0x41>>, 65_537)
    pv10 = CostModel.default_for(:v3, 10)
    pv11 = CostModel.default_for(:v3, 11)
    budget = 1_000_000_000_000

    eq_term_ok =
      {:apply, {:apply, {:builtin, :equals_byte_string}, {:con, :bytestring, ok_bs}},
       {:con, :bytestring, ok_bs}}

    eq_term_big =
      {:apply, {:apply, {:builtin, :equals_byte_string}, {:con, :bytestring, big_bs}},
       {:con, :bytestring, big_bs}}

    assert {:ok, {:con, :bool, true}, _, _} =
             Cek.evaluate_value(eq_term_ok, pv11, {budget, budget})

    assert {:error, :bytestring_overflow} =
             Cek.evaluate_value(eq_term_big, pv11, {budget, budget})

    assert {:ok, {:con, :bool, true}, _, _} =
             Cek.evaluate_value(eq_term_big, pv10, {budget, budget})

    for b <- [
          {:sha2_256, [{:con, :bytestring, big_bs}]},
          {:slice_byte_string,
           [{:con, :integer, 0}, {:con, :integer, 4}, {:con, :bytestring, big_bs}]},
          {:decode_utf8, [{:con, :bytestring, big_bs}]},
          {:and_byte_string,
           [{:con, :bool, false}, {:con, :bytestring, big_bs}, {:con, :bytestring, "a"}]},
          {:verify_ed25519_signature,
           [
             {:con, :bytestring, :binary.copy(<<1>>, 32)},
             {:con, :bytestring, big_bs},
             {:con, :bytestring, :binary.copy(<<2>>, 64)}
           ]}
        ] do
      {name, args} = b

      assert {:error, :bytestring_overflow} =
               Builtins.apply_builtin(name, args, budget, budget, pv11, [])

      assert match?(
               {:ok, _, _, _, _},
               Builtins.apply_builtin(name, args, budget, budget, pv10, [])
             )
    end

    assert {:ok, {:con, :integer, 65_537}, _, _, _} =
             Builtins.apply_builtin(
               :length_of_byte_string,
               [{:con, :bytestring, big_bs}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:ok, {:con, :data, {:b, ^big_bs}}, _, _, _} =
             Builtins.apply_builtin(
               :b_data,
               [{:con, :bytestring, big_bs}],
               budget,
               budget,
               pv11,
               []
             )
  end

  test "PV11 enforces BLS scalarMul 4096-bit bounds and checks all MSM scalars" do
    pv10 = CostModel.default_for(:v3, 10)
    pv11 = CostModel.default_for(:v3, 11)
    budget = 10_000_000_000_000

    {:ok, {:con, :bls12_381_g1_element, g1}, _, _, _} =
      Builtins.apply_builtin(
        :bls12_381_g1_hash_to_group,
        [{:con, :bytestring, "g1"}, {:con, :bytestring, ""}],
        budget,
        budget,
        pv11,
        []
      )

    {:ok, {:con, :bls12_381_g2_element, g2}, _, _, _} =
      Builtins.apply_builtin(
        :bls12_381_g2_hash_to_group,
        [{:con, :bytestring, "g2"}, {:con, :bytestring, ""}],
        budget,
        budget,
        pv11,
        []
      )

    oob_scalar = Bitwise.bsl(1, 4095)

    assert {:error, :msm_scalar_out_of_bounds} =
             Builtins.apply_builtin(
               :bls12_381_g1_scalar_mul,
               [{:con, :integer, oob_scalar}, {:con, :bls12_381_g1_element, g1}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :msm_scalar_out_of_bounds} =
             Builtins.apply_builtin(
               :bls12_381_g2_scalar_mul,
               [{:con, :integer, -oob_scalar - 1}, {:con, :bls12_381_g2_element, g2}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:ok, {:con, :bls12_381_g1_element, _}, _, _, _} =
             Builtins.apply_builtin(
               :bls12_381_g1_scalar_mul,
               [{:con, :integer, oob_scalar}, {:con, :bls12_381_g1_element, g1}],
               budget,
               budget,
               pv10,
               []
             )

    assert {:error, :msm_scalar_out_of_bounds} =
             Builtins.apply_builtin(
               :bls12_381_g1_multi_scalar_mul,
               [
                 {:con, {:list, :integer}, [1, oob_scalar]},
                 {:con, {:list, :bls12_381_g1_element}, [g1]}
               ],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :msm_scalar_out_of_bounds} =
             Builtins.apply_builtin(
               :bls12_381_g2_multi_scalar_mul,
               [
                 {:con, {:list, :integer}, [1, oob_scalar]},
                 {:con, {:list, :bls12_381_g2_element}, [g2]}
               ],
               budget,
               budget,
               pv11,
               []
             )
  end

  test "expModInteger enforces 8191-bit bounds with mod == 1 short-circuit" do
    pv11 = CostModel.default_for(:v3, 11)
    budget = 10_000_000_000_000
    oob = Bitwise.bsl(1, 8191)

    assert {:ok, {:con, :integer, 0}, _, _, _} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, oob}, {:con, :integer, -1}, {:con, :integer, 1}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :exp_mod_out_of_bounds} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 2}, {:con, :integer, 1}, {:con, :integer, oob}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :exp_mod_out_of_bounds} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, oob}, {:con, :integer, 1}, {:con, :integer, 3}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :exp_mod_out_of_bounds} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 2}, {:con, :integer, -oob - 1}, {:con, :integer, 3}],
               budget,
               budget,
               pv11,
               []
             )

    assert {:error, :not_invertible} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 0}, {:con, :integer, -1}, {:con, :integer, 3}],
               budget,
               budget,
               pv11,
               []
             )
  end
end
