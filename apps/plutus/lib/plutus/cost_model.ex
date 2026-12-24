defmodule Plutus.CostModel do
  alias Plutus.CostModelParams

  @i64_max 9_223_372_036_854_775_807

  defstruct [
    :semantics,
    :case_on_constants,
    :case_on_data,
    :constr_data_word64_bounds,
    :startup_cpu,
    :startup_mem,
    :const_cpu,
    :const_mem,
    :var_cpu,
    :var_mem,
    :lam_cpu,
    :lam_mem,
    :apply_cpu,
    :apply_mem,
    :delay_cpu,
    :delay_mem,
    :force_cpu,
    :force_mem,
    :builtin_cpu,
    :builtin_mem,
    :constr_cpu,
    :constr_mem,
    :case_cpu,
    :case_mem,
    :builtins,
    :builtins_tuple,
    :int1_costs,
    :const_costs
  ]

  def default_budget(protocol_version) when protocol_version >= 11 do
    {10_000_000_000, 16_500_000}
  end

  def default_budget(_protocol_version) do
    {10_000_000_000, 14_000_000}
  end

  def semantics(:v4, _pv), do: :e
  def semantics(:v3, pv) when pv >= 11, do: :e
  def semantics(:v3, _pv), do: :c
  def semantics(v, pv) when v in [:v1, :v2] and pv >= 11, do: :d
  def semantics(v, pv) when v in [:v1, :v2] and pv < 9, do: :a
  def semantics(v, _pv) when v in [:v1, :v2], do: :b

  def default_for(plutus_version, protocol_version) do
    sem = semantics(plutus_version, protocol_version)
    values = CostModelParams.default_values(sem, plutus_version)
    new(plutus_version, protocol_version, values)
  end

  def new(plutus_version, protocol_version, values) when is_list(values) do
    sem = semantics(plutus_version, protocol_version)
    names = CostModelParams.param_names(plutus_version)

    cost_map =
      names
      |> Enum.zip(values)
      |> Map.new()

    p = fn key -> Map.get(cost_map, key, @i64_max) end

    builtins_map = build_builtins(p, sem)

    builtins_tuple =
      for id <- 0..100 do
        {:ok, atom} = Plutus.BuiltinInfo.from_id(id)
        Map.fetch!(builtins_map, atom)
      end
      |> List.to_tuple()

    %__MODULE__{
      semantics: sem,
      case_on_constants: protocol_version >= 11 or plutus_version == :v4,
      case_on_data: protocol_version >= 12,
      constr_data_word64_bounds: protocol_version >= 11 or plutus_version == :v4,
      startup_cpu: p.(:cek_startup_cpu),
      startup_mem: p.(:cek_startup_mem),
      const_cpu: p.(:cek_const_cpu),
      const_mem: p.(:cek_const_mem),
      var_cpu: p.(:cek_var_cpu),
      var_mem: p.(:cek_var_mem),
      lam_cpu: p.(:cek_lam_cpu),
      lam_mem: p.(:cek_lam_mem),
      apply_cpu: p.(:cek_apply_cpu),
      apply_mem: p.(:cek_apply_mem),
      delay_cpu: p.(:cek_delay_cpu),
      delay_mem: p.(:cek_delay_mem),
      force_cpu: p.(:cek_force_cpu),
      force_mem: p.(:cek_force_mem),
      builtin_cpu: p.(:cek_builtin_cpu),
      builtin_mem: p.(:cek_builtin_mem),
      constr_cpu: p.(:cek_constr_cpu),
      constr_mem: p.(:cek_constr_mem),
      case_cpu: p.(:cek_case_cpu),
      case_mem: p.(:cek_case_mem),
      builtins: builtins_map,
      builtins_tuple: builtins_tuple,
      int1_costs: build_int1_costs(builtins_tuple),
      const_costs: build_const_costs(builtins_tuple)
    }
  end

  defp build_int1_costs(bt) do
    for id <- 0..9 do
      {cpu_model, mem_model} = elem(bt, id)
      {eval2(cpu_model, 1, 1), eval2(mem_model, 1, 1)}
    end
    |> List.to_tuple()
  end

  defp build_const_costs(bt) do
    for id <- 0..100 do
      case elem(bt, id) do
        {{:const, cpu}, {:const, mem}} -> {cpu, mem}
        _ -> nil
      end
    end
    |> List.to_tuple()
  end

  @compile {:inline, builtin_model: 2}

  for id <- 0..100 do
    {:ok, atom} = Plutus.BuiltinInfo.from_id(id)
    defp builtin_model(bt, unquote(atom)), do: elem(bt, unquote(id))
  end

  def eval_cost(%__MODULE__{builtins_tuple: bt}, builtin, a0) do
    {cpu_model, mem_model} = builtin_model(bt, builtin)
    {eval1(cpu_model, a0), eval1(mem_model, a0)}
  end

  def eval_cost(%__MODULE__{builtins_tuple: bt}, builtin, a0, a1) do
    {cpu_model, mem_model} = builtin_model(bt, builtin)
    {eval2(cpu_model, a0, a1), eval2(mem_model, a0, a1)}
  end

  def eval_cost(%__MODULE__{builtins_tuple: bt}, builtin, a0, a1, a2) do
    {cpu_model, mem_model} = builtin_model(bt, builtin)
    {eval3(cpu_model, a0, a1, a2), eval3(mem_model, a0, a1, a2)}
  end

  def eval_cost(%__MODULE__{builtins_tuple: bt}, builtin, a0, a1, a2, a3) do
    {cpu_model, mem_model} = builtin_model(bt, builtin)
    {eval4(cpu_model, a0, a1, a2, a3), eval4(mem_model, a0, a1, a2, a3)}
  end

  def eval_cost_const(%__MODULE__{builtins_tuple: bt}, builtin) do
    {{:const, cpu}, {:const, mem}} = builtin_model(bt, builtin)
    {cpu, mem}
  end

  def put_builtin_cost(%__MODULE__{builtins: builtins, builtins_tuple: bt} = cm, builtin, model) do
    id = Plutus.BuiltinInfo.to_id(builtin)
    new_bt = put_elem(bt, id, model)

    new_int1 =
      if id < 10 and is_tuple(cm.int1_costs) do
        {cpu_m, mem_m} = model
        put_elem(cm.int1_costs, id, {eval2(cpu_m, 1, 1), eval2(mem_m, 1, 1)})
      else
        cm.int1_costs
      end

    new_const =
      if is_tuple(cm.const_costs) do
        val =
          case model do
            {{:const, cpu}, {:const, mem}} -> {cpu, mem}
            _ -> nil
          end

        put_elem(cm.const_costs, id, val)
      else
        cm.const_costs
      end

    %{
      cm
      | builtins: Map.put(builtins, builtin, model),
        builtins_tuple: new_bt,
        int1_costs: new_int1,
        const_costs: new_const
    }
  end

  defp eval1({:const, c}, _x), do: c
  defp eval1({:lin_x, i, s}, x), do: i + s * x
  defp eval1({:quad_x, c0, c1, c2}, x), do: c0 + c1 * x + c2 * x * x

  defp eval2({:const, c}, _x, _y), do: c
  defp eval2({:lin_x, i, s}, x, _y), do: i + s * x
  defp eval2({:lin_y, i, s}, _x, y), do: i + s * y
  defp eval2({:lin_xy, i, s1, s2}, x, y), do: i + s1 * x + s2 * y
  defp eval2({:added, i, s}, x, y), do: i + s * (x + y)
  defp eval2({:subtracted, i, s, m}, x, y), do: i + s * max(m, x - y)
  defp eval2({:multiplied, i, s}, x, y), do: i + s * (x * y)
  defp eval2({:min_size, i, s}, x, y), do: i + s * min(x, y)
  defp eval2({:max_size, i, s}, x, y), do: i + s * max(x, y)

  defp eval2({:lin_diag, c, i, s}, x, y) do
    if x == y, do: i + s * x, else: c
  end

  defp eval2({:const_above_diag, c, sub}, x, y) do
    if x < y, do: c, else: eval2(sub, x, y)
  end

  defp eval2({:above_below_diag, sub}, x, y) do
    eval2(sub, max(x, y), min(x, y))
  end

  defp eval2({:quad_y, c0, c1, c2}, _x, y), do: c0 + c1 * y + c2 * y * y

  defp eval2({:quad_xy, m, c00, c10, c01, c20, c11, c02}, x, y) do
    max(m, c00 + c10 * x + c01 * y + c20 * x * x + c11 * x * y + c02 * y * y)
  end

  defp eval2({:with_interaction, c00, c10, c01, c11}, x, y) do
    c00 + c10 * x + c01 * y + c11 * x * y
  end

  defp eval3({:const, c}, _x, _y, _z), do: c
  defp eval3({:lin_x, i, s}, x, _y, _z), do: i + s * x
  defp eval3({:lin_y, i, s}, _x, y, _z), do: i + s * y
  defp eval3({:lin_z, i, s}, _x, _y, z), do: i + s * z
  defp eval3({:quad_z, c0, c1, c2}, _x, _y, z), do: c0 + c1 * z + c2 * z * z

  defp eval3({:lit_y_or_lin_z, i, s}, _x, y, z) do
    if y == 0, do: i + s * z, else: y
  end

  defp eval3({:lin_yz, i, s1, s2}, _x, y, z), do: i + s1 * y + s2 * z
  defp eval3({:lin_max_yz, i, s}, _x, y, z), do: i + s * max(y, z)

  defp eval3({:exp_mod, c00, c11, c12}, x, y, z) do
    cost = c00 + c11 * y * z + c12 * y * z * z
    if x <= z, do: cost, else: cost + div(cost, 2)
  end

  defp eval4({:lin_u, i, s}, _x, _y, _z, u), do: i + s * u

  defp build_builtins(p, sem) do
    %{
      add_integer: {
        {:max_size, p.(:add_integer_cpu_intercept), p.(:add_integer_cpu_slope)},
        {:max_size, p.(:add_integer_mem_intercept), p.(:add_integer_mem_slope)}
      },
      subtract_integer: {
        {:max_size, p.(:subtract_integer_cpu_intercept), p.(:subtract_integer_cpu_slope)},
        {:max_size, p.(:subtract_integer_mem_intercept), p.(:subtract_integer_mem_slope)}
      },
      multiply_integer: {
        if sem == :a do
          {:added, p.(:multiply_integer_cpu_intercept), p.(:multiply_integer_cpu_slope)}
        else
          {:multiplied, p.(:multiply_integer_cpu_intercept), p.(:multiply_integer_cpu_slope)}
        end,
        {:added, p.(:multiply_integer_mem_intercept), p.(:multiply_integer_mem_slope)}
      },
      divide_integer: {
        div_cpu_model(p, sem, :divide_integer),
        {:subtracted, p.(:divide_integer_mem_intercept), p.(:divide_integer_mem_slope),
         p.(:divide_integer_mem_minimum)}
      },
      quotient_integer: {
        quot_cpu_model(p, sem, :quotient_integer),
        {:subtracted, p.(:quotient_integer_mem_intercept), p.(:quotient_integer_mem_slope),
         p.(:quotient_integer_mem_minimum)}
      },
      remainder_integer: {
        quot_cpu_model(p, sem, :remainder_integer),
        if sem in [:a, :b] do
          {:subtracted, p.(:remainder_integer_mem_intercept), p.(:remainder_integer_mem_slope),
           p.(:remainder_integer_mem_minimum)}
        else
          {:lin_y, p.(:remainder_integer_mem_intercept), p.(:remainder_integer_mem_slope)}
        end
      },
      mod_integer: {
        div_cpu_model(p, sem, :mod_integer),
        if sem in [:a, :b] do
          {:subtracted, p.(:mod_integer_mem_intercept), p.(:mod_integer_mem_slope),
           p.(:mod_integer_mem_minimum)}
        else
          {:lin_y, p.(:mod_integer_mem_intercept), p.(:mod_integer_mem_slope)}
        end
      },
      equals_integer: {
        {:min_size, p.(:equals_integer_cpu_intercept), p.(:equals_integer_cpu_slope)},
        {:const, p.(:equals_integer_mem)}
      },
      less_than_integer: {
        {:min_size, p.(:less_than_integer_cpu_intercept), p.(:less_than_integer_cpu_slope)},
        {:const, p.(:less_than_integer_mem)}
      },
      less_than_equals_integer: {
        {:min_size, p.(:less_than_equals_integer_cpu_intercept),
         p.(:less_than_equals_integer_cpu_slope)},
        {:const, p.(:less_than_equals_integer_mem)}
      },
      append_byte_string: {
        {:added, p.(:append_byte_string_cpu_intercept), p.(:append_byte_string_cpu_slope)},
        {:added, p.(:append_byte_string_mem_intercept), p.(:append_byte_string_mem_slope)}
      },
      cons_byte_string: {
        {:lin_y, p.(:cons_byte_string_cpu_intercept), p.(:cons_byte_string_cpu_slope)},
        {:added, p.(:cons_byte_string_mem_intercept), p.(:cons_byte_string_mem_slope)}
      },
      slice_byte_string: {
        {:lin_z, p.(:slice_byte_string_cpu_intercept), p.(:slice_byte_string_cpu_slope)},
        {:lin_z, p.(:slice_byte_string_mem_intercept), p.(:slice_byte_string_mem_slope)}
      },
      length_of_byte_string: {
        {:const, p.(:length_of_byte_string_cpu)},
        {:const, p.(:length_of_byte_string_mem)}
      },
      index_byte_string: {
        {:const, p.(:index_byte_string_cpu)},
        {:const, p.(:index_byte_string_mem)}
      },
      equals_byte_string: {
        {:lin_diag, p.(:equals_byte_string_cpu_constant), p.(:equals_byte_string_cpu_intercept),
         p.(:equals_byte_string_cpu_slope)},
        {:const, p.(:equals_byte_string_mem)}
      },
      less_than_byte_string: {
        {:min_size, p.(:less_than_byte_string_cpu_intercept),
         p.(:less_than_byte_string_cpu_slope)},
        {:const, p.(:less_than_byte_string_mem)}
      },
      less_than_equals_byte_string: {
        {:min_size, p.(:less_than_equals_byte_string_cpu_intercept),
         p.(:less_than_equals_byte_string_cpu_slope)},
        {:const, p.(:less_than_equals_byte_string_mem)}
      },
      sha2_256: {
        {:lin_x, p.(:sha2256_cpu_intercept), p.(:sha2256_cpu_slope)},
        {:const, p.(:sha2256_mem)}
      },
      sha3_256: {
        {:lin_x, p.(:sha3256_cpu_intercept), p.(:sha3256_cpu_slope)},
        {:const, p.(:sha3256_mem)}
      },
      blake2b_256: {
        {:lin_x, p.(:blake2b256_cpu_intercept), p.(:blake2b256_cpu_slope)},
        {:const, p.(:blake2b256_mem)}
      },
      verify_ed25519_signature: {
        if sem == :a do
          {:lin_z, p.(:verify_ed25519_signature_cpu_intercept),
           p.(:verify_ed25519_signature_cpu_slope)}
        else
          {:lin_y, p.(:verify_ed25519_signature_cpu_intercept),
           p.(:verify_ed25519_signature_cpu_slope)}
        end,
        {:const, p.(:verify_ed25519_signature_mem)}
      },
      append_string: {
        {:added, p.(:append_string_cpu_intercept), p.(:append_string_cpu_slope)},
        {:added, p.(:append_string_mem_intercept), p.(:append_string_mem_slope)}
      },
      equals_string: {
        {:lin_diag, p.(:equals_string_cpu_constant), p.(:equals_string_cpu_intercept),
         p.(:equals_string_cpu_slope)},
        {:const, p.(:equals_string_mem)}
      },
      encode_utf8: {
        {:lin_x, p.(:encode_utf8_cpu_intercept), p.(:encode_utf8_cpu_slope)},
        {:lin_x, p.(:encode_utf8_mem_intercept), p.(:encode_utf8_mem_slope)}
      },
      decode_utf8: {
        {:lin_x, p.(:decode_utf8_cpu_intercept), p.(:decode_utf8_cpu_slope)},
        {:lin_x, p.(:decode_utf8_mem_intercept), p.(:decode_utf8_mem_slope)}
      },
      if_then_else: {
        {:const, p.(:if_then_else_cpu)},
        {:const, p.(:if_then_else_mem)}
      },
      choose_unit: {
        {:const, p.(:choose_unit_cpu)},
        {:const, p.(:choose_unit_mem)}
      },
      trace: {
        {:const, p.(:trace_cpu)},
        {:const, p.(:trace_mem)}
      },
      fst_pair: {
        {:const, p.(:fst_pair_cpu)},
        {:const, p.(:fst_pair_mem)}
      },
      snd_pair: {
        {:const, p.(:snd_pair_cpu)},
        {:const, p.(:snd_pair_mem)}
      },
      choose_list: {
        {:const, p.(:choose_list_cpu)},
        {:const, p.(:choose_list_mem)}
      },
      mk_cons: {
        {:const, p.(:mk_cons_cpu)},
        {:const, p.(:mk_cons_mem)}
      },
      head_list: {
        {:const, p.(:head_list_cpu)},
        {:const, p.(:head_list_mem)}
      },
      tail_list: {
        {:const, p.(:tail_list_cpu)},
        {:const, p.(:tail_list_mem)}
      },
      null_list: {
        {:const, p.(:null_list_cpu)},
        {:const, p.(:null_list_mem)}
      },
      choose_data: {
        {:const, p.(:choose_data_cpu)},
        {:const, p.(:choose_data_mem)}
      },
      constr_data: {
        {:const, p.(:constr_data_cpu)},
        {:const, p.(:constr_data_mem)}
      },
      map_data: {
        {:const, p.(:map_data_cpu)},
        {:const, p.(:map_data_mem)}
      },
      list_data: {
        {:const, p.(:list_data_cpu)},
        {:const, p.(:list_data_mem)}
      },
      i_data: {
        {:const, p.(:i_data_cpu)},
        {:const, p.(:i_data_mem)}
      },
      b_data: {
        {:const, p.(:b_data_cpu)},
        {:const, p.(:b_data_mem)}
      },
      un_constr_data: {
        {:const, p.(:un_constr_data_cpu)},
        {:const, p.(:un_constr_data_mem)}
      },
      un_map_data: {
        {:const, p.(:un_map_data_cpu)},
        {:const, p.(:un_map_data_mem)}
      },
      un_list_data: {
        {:const, p.(:un_list_data_cpu)},
        {:const, p.(:un_list_data_mem)}
      },
      un_i_data: {
        {:const, p.(:un_i_data_cpu)},
        {:const, p.(:un_i_data_mem)}
      },
      un_b_data: {
        {:const, p.(:un_b_data_cpu)},
        {:const, p.(:un_b_data_mem)}
      },
      equals_data: {
        {:min_size, p.(:equals_data_cpu_intercept), p.(:equals_data_cpu_slope)},
        {:const, p.(:equals_data_mem)}
      },
      mk_pair_data: {
        {:const, p.(:mk_pair_data_cpu)},
        {:const, p.(:mk_pair_data_mem)}
      },
      mk_nil_data: {
        {:const, p.(:mk_nil_data_cpu)},
        {:const, p.(:mk_nil_data_mem)}
      },
      mk_nil_pair_data: {
        {:const, p.(:mk_nil_pair_data_cpu)},
        {:const, p.(:mk_nil_pair_data_mem)}
      },
      serialise_data: {
        {:lin_x, p.(:serialise_data_cpu_intercept), p.(:serialise_data_cpu_slope)},
        {:lin_x, p.(:serialise_data_mem_intercept), p.(:serialise_data_mem_slope)}
      },
      verify_ecdsa_secp256k1_signature: {
        {:const, p.(:verify_ecdsa_secp256k1_signature_cpu)},
        {:const, p.(:verify_ecdsa_secp256k1_signature_mem)}
      },
      verify_schnorr_secp256k1_signature: {
        {:lin_y, p.(:verify_schnorr_secp256k1_signature_cpu_intercept),
         p.(:verify_schnorr_secp256k1_signature_cpu_slope)},
        {:const, p.(:verify_schnorr_secp256k1_signature_mem)}
      },
      bls12_381_g1_add: {
        {:const, p.(:bls_g1_add_cpu)},
        {:const, p.(:bls_g1_add_mem)}
      },
      bls12_381_g1_neg: {
        {:const, p.(:bls_g1_neg_cpu)},
        {:const, p.(:bls_g1_neg_mem)}
      },
      bls12_381_g1_scalar_mul: {
        {:lin_x, p.(:bls_g1_scalar_mul_cpu_intercept), p.(:bls_g1_scalar_mul_cpu_slope)},
        {:const, p.(:bls_g1_scalar_mul_mem)}
      },
      bls12_381_g1_equal: {
        {:const, p.(:bls_g1_equal_cpu)},
        {:const, p.(:bls_g1_equal_mem)}
      },
      bls12_381_g1_compress: {
        {:const, p.(:bls_g1_compress_cpu)},
        {:const, p.(:bls_g1_compress_mem)}
      },
      bls12_381_g1_uncompress: {
        {:const, p.(:bls_g1_uncompress_cpu)},
        {:const, p.(:bls_g1_uncompress_mem)}
      },
      bls12_381_g1_hash_to_group: {
        {:lin_x, p.(:bls_g1_hash_to_group_cpu_intercept), p.(:bls_g1_hash_to_group_cpu_slope)},
        {:const, p.(:bls_g1_hash_to_group_mem)}
      },
      bls12_381_g2_add: {
        {:const, p.(:bls_g2_add_cpu)},
        {:const, p.(:bls_g2_add_mem)}
      },
      bls12_381_g2_neg: {
        {:const, p.(:bls_g2_neg_cpu)},
        {:const, p.(:bls_g2_neg_mem)}
      },
      bls12_381_g2_scalar_mul: {
        {:lin_x, p.(:bls_g2_scalar_mul_cpu_intercept), p.(:bls_g2_scalar_mul_cpu_slope)},
        {:const, p.(:bls_g2_scalar_mul_mem)}
      },
      bls12_381_g2_equal: {
        {:const, p.(:bls_g2_equal_cpu)},
        {:const, p.(:bls_g2_equal_mem)}
      },
      bls12_381_g2_compress: {
        {:const, p.(:bls_g2_compress_cpu)},
        {:const, p.(:bls_g2_compress_mem)}
      },
      bls12_381_g2_uncompress: {
        {:const, p.(:bls_g2_uncompress_cpu)},
        {:const, p.(:bls_g2_uncompress_mem)}
      },
      bls12_381_g2_hash_to_group: {
        {:lin_x, p.(:bls_g2_hash_to_group_cpu_intercept), p.(:bls_g2_hash_to_group_cpu_slope)},
        {:const, p.(:bls_g2_hash_to_group_mem)}
      },
      bls12_381_miller_loop: {
        {:const, p.(:bls_miller_loop_cpu)},
        {:const, p.(:bls_miller_loop_mem)}
      },
      bls12_381_mul_ml_result: {
        {:const, p.(:bls_mul_ml_result_cpu)},
        {:const, p.(:bls_mul_ml_result_mem)}
      },
      bls12_381_final_verify: {
        {:const, p.(:bls_final_verify_cpu)},
        {:const, p.(:bls_final_verify_mem)}
      },
      keccak_256: {
        {:lin_x, p.(:keccak256_cpu_intercept), p.(:keccak256_cpu_slope)},
        {:const, p.(:keccak256_mem)}
      },
      blake2b_224: {
        {:lin_x, p.(:blake2b224_cpu_intercept), p.(:blake2b224_cpu_slope)},
        {:const, p.(:blake2b224_mem)}
      },
      integer_to_byte_string: {
        {:quad_z, p.(:integer_to_byte_string_cpu_c0), p.(:integer_to_byte_string_cpu_c1),
         p.(:integer_to_byte_string_cpu_c2)},
        {:lit_y_or_lin_z, p.(:integer_to_byte_string_mem_intercept),
         p.(:integer_to_byte_string_mem_slope)}
      },
      byte_string_to_integer: {
        {:quad_y, p.(:byte_string_to_integer_cpu_c0), p.(:byte_string_to_integer_cpu_c1),
         p.(:byte_string_to_integer_cpu_c2)},
        {:lin_y, p.(:byte_string_to_integer_mem_intercept), p.(:byte_string_to_integer_mem_slope)}
      },
      and_byte_string: {
        {:lin_yz, p.(:and_byte_string_cpu_intercept), p.(:and_byte_string_cpu_slope1),
         p.(:and_byte_string_cpu_slope2)},
        {:lin_max_yz, p.(:and_byte_string_mem_intercept), p.(:and_byte_string_mem_slope)}
      },
      or_byte_string: {
        {:lin_yz, p.(:or_byte_string_cpu_intercept), p.(:or_byte_string_cpu_slope1),
         p.(:or_byte_string_cpu_slope2)},
        {:lin_max_yz, p.(:or_byte_string_mem_intercept), p.(:or_byte_string_mem_slope)}
      },
      xor_byte_string: {
        {:lin_yz, p.(:xor_byte_string_cpu_intercept), p.(:xor_byte_string_cpu_slope1),
         p.(:xor_byte_string_cpu_slope2)},
        {:lin_max_yz, p.(:xor_byte_string_mem_intercept), p.(:xor_byte_string_mem_slope)}
      },
      complement_byte_string: {
        {:lin_x, p.(:complement_byte_string_cpu_intercept),
         p.(:complement_byte_string_cpu_slope)},
        {:lin_x, p.(:complement_byte_string_mem_intercept), p.(:complement_byte_string_mem_slope)}
      },
      read_bit: {
        {:const, p.(:read_bit_cpu)},
        {:const, p.(:read_bit_mem)}
      },
      write_bits: {
        {:lin_y, p.(:write_bits_cpu_intercept), p.(:write_bits_cpu_slope)},
        {:lin_x, p.(:write_bits_mem_intercept), p.(:write_bits_mem_slope)}
      },
      replicate_byte: {
        {:lin_x, p.(:replicate_byte_cpu_intercept), p.(:replicate_byte_cpu_slope)},
        {:lin_x, p.(:replicate_byte_mem_intercept), p.(:replicate_byte_mem_slope)}
      },
      shift_byte_string: {
        {:lin_x, p.(:shift_byte_string_cpu_intercept), p.(:shift_byte_string_cpu_slope)},
        {:lin_x, p.(:shift_byte_string_mem_intercept), p.(:shift_byte_string_mem_slope)}
      },
      rotate_byte_string: {
        {:lin_x, p.(:rotate_byte_string_cpu_intercept), p.(:rotate_byte_string_cpu_slope)},
        {:lin_x, p.(:rotate_byte_string_mem_intercept), p.(:rotate_byte_string_mem_slope)}
      },
      count_set_bits: {
        {:lin_x, p.(:count_set_bits_cpu_intercept), p.(:count_set_bits_cpu_slope)},
        {:const, p.(:count_set_bits_mem)}
      },
      find_first_set_bit: {
        {:lin_x, p.(:find_first_set_bit_cpu_intercept), p.(:find_first_set_bit_cpu_slope)},
        {:const, p.(:find_first_set_bit_mem)}
      },
      ripemd_160: {
        {:lin_x, p.(:ripemd160_cpu_intercept), p.(:ripemd160_cpu_slope)},
        {:const, p.(:ripemd160_mem)}
      },
      exp_mod_integer: {
        {:exp_mod, p.(:exp_mod_integer_cpu_c00), p.(:exp_mod_integer_cpu_c11),
         p.(:exp_mod_integer_cpu_c12)},
        {:lin_z, p.(:exp_mod_integer_mem_intercept), p.(:exp_mod_integer_mem_slope)}
      },
      drop_list: {
        {:lin_x, p.(:drop_list_cpu_intercept), p.(:drop_list_cpu_slope)},
        {:const, p.(:drop_list_mem)}
      },
      length_of_array: {
        {:const, p.(:length_of_array_cpu)},
        {:const, p.(:length_of_array_mem)}
      },
      list_to_array: {
        {:lin_x, p.(:list_to_array_cpu_intercept), p.(:list_to_array_cpu_slope)},
        {:lin_x, p.(:list_to_array_mem_intercept), p.(:list_to_array_mem_slope)}
      },
      index_array: {
        {:const, p.(:index_array_cpu)},
        {:const, p.(:index_array_mem)}
      },
      bls12_381_g1_multi_scalar_mul: {
        {:lin_x, p.(:bls_g1_multi_scalar_mul_cpu_intercept),
         p.(:bls_g1_multi_scalar_mul_cpu_slope)},
        {:const, p.(:bls_g1_multi_scalar_mul_mem)}
      },
      bls12_381_g2_multi_scalar_mul: {
        {:lin_x, p.(:bls_g2_multi_scalar_mul_cpu_intercept),
         p.(:bls_g2_multi_scalar_mul_cpu_slope)},
        {:const, p.(:bls_g2_multi_scalar_mul_mem)}
      },
      insert_coin: {
        {:lin_u, p.(:insert_coin_cpu_intercept), p.(:insert_coin_cpu_slope)},
        {:lin_u, p.(:insert_coin_mem_intercept), p.(:insert_coin_mem_slope)}
      },
      lookup_coin: {
        {:lin_z, p.(:lookup_coin_cpu_intercept), p.(:lookup_coin_cpu_slope)},
        {:const, p.(:lookup_coin_mem)}
      },
      union_value: {
        {:with_interaction, p.(:union_value_cpu_c00), p.(:union_value_cpu_c10),
         p.(:union_value_cpu_c01), p.(:union_value_cpu_c11)},
        {:added, p.(:union_value_mem_intercept), p.(:union_value_mem_slope)}
      },
      value_contains: {
        {:const_above_diag, p.(:value_contains_cpu_constant),
         {:lin_xy, p.(:value_contains_cpu_intercept), p.(:value_contains_cpu_slope1),
          p.(:value_contains_cpu_slope2)}},
        {:const, p.(:value_contains_mem)}
      },
      value_data: {
        {:lin_x, p.(:value_data_cpu_intercept), p.(:value_data_cpu_slope)},
        {:lin_x, p.(:value_data_mem_intercept), p.(:value_data_mem_slope)}
      },
      un_value_data: {
        {:quad_x, p.(:un_value_data_cpu_c0), p.(:un_value_data_cpu_c1),
         p.(:un_value_data_cpu_c2)},
        {:lin_x, p.(:un_value_data_mem_intercept), p.(:un_value_data_mem_slope)}
      },
      scale_value: {
        {:lin_y, p.(:scale_value_cpu_intercept), p.(:scale_value_cpu_slope)},
        {:lin_y, p.(:scale_value_mem_intercept), p.(:scale_value_mem_slope)}
      }
    }
  end

  defp div_cpu_model(p, sem, prefix) do
    case sem do
      s when s in [:a, :b] ->
        {:const_above_diag, p.(:"#{prefix}_cpu_constant"),
         {:multiplied, p.(:"#{prefix}_cpu_intercept"), p.(:"#{prefix}_cpu_slope")}}

      :d ->
        {:above_below_diag,
         {:multiplied, p.(:"#{prefix}_cpu_intercept"), p.(:"#{prefix}_cpu_slope")}}

      :c ->
        {:const_above_diag, p.(:"#{prefix}_cpu_constant"),
         {:quad_xy, p.(:"#{prefix}_cpu_minimum"), p.(:"#{prefix}_cpu_c00"),
          p.(:"#{prefix}_cpu_c10"), p.(:"#{prefix}_cpu_c01"), p.(:"#{prefix}_cpu_c20"),
          p.(:"#{prefix}_cpu_c11"), p.(:"#{prefix}_cpu_c02")}}

      :e ->
        {:above_below_diag,
         {:quad_xy, p.(:"#{prefix}_cpu_minimum"), p.(:"#{prefix}_cpu_c00"),
          p.(:"#{prefix}_cpu_c10"), p.(:"#{prefix}_cpu_c01"), p.(:"#{prefix}_cpu_c20"),
          p.(:"#{prefix}_cpu_c11"), p.(:"#{prefix}_cpu_c02")}}
    end
  end

  defp quot_cpu_model(p, sem, prefix) do
    case sem do
      s when s in [:a, :b, :d] ->
        {:const_above_diag, p.(:"#{prefix}_cpu_constant"),
         {:multiplied, p.(:"#{prefix}_cpu_intercept"), p.(:"#{prefix}_cpu_slope")}}

      s when s in [:c, :e] ->
        {:const_above_diag, p.(:"#{prefix}_cpu_constant"),
         {:quad_xy, p.(:"#{prefix}_cpu_minimum"), p.(:"#{prefix}_cpu_c00"),
          p.(:"#{prefix}_cpu_c10"), p.(:"#{prefix}_cpu_c01"), p.(:"#{prefix}_cpu_c20"),
          p.(:"#{prefix}_cpu_c11"), p.(:"#{prefix}_cpu_c02")}}
    end
  end
end
