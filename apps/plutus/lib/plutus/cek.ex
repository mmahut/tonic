defmodule Plutus.Cek do
  import Bitwise

  alias Plutus.{BuiltinInfo, Builtins}

  @slippage 200
  @max_usize 18_446_744_073_709_551_615
  @max_fixnum_safe 288_230_376_151_711_743
  @max_cbytestring_bytes 65_536
  @con_true {:con, :bool, true}
  @con_false {:con, :bool, false}
  @con_nil_data {:con, {:list, :data}, []}
  @con_nil_pair_data {:con, {:list, {:pair, :data, :data}}, []}

  @inline_binops [
    :equals_integer,
    :add_integer,
    :subtract_integer,
    :less_than_integer,
    :less_than_equals_integer,
    :multiply_integer,
    :divide_integer,
    :quotient_integer,
    :remainder_integer,
    :mod_integer,
    :equals_byte_string,
    :less_than_byte_string,
    :less_than_equals_byte_string,
    :append_byte_string,
    :cons_byte_string,
    :index_byte_string,
    :equals_data,
    :constr_data,
    :mk_pair_data
  ]

  @compile {:inline, arr_lookup: 2, fast_lookup: 2, uapply_force_var: 9}

  for id <- 0..100 do
    {:ok, name} = BuiltinInfo.from_id(id)
    forces = BuiltinInfo.force_count(name)
    arity = BuiltinInfo.arity(name)

    defp initial_builtin_value(unquote(name)) do
      unquote(Macro.escape({:v_builtin, name, 0, forces, arity, []}))
    end

    if forces >= 1 do
      defp forced_builtin_value(unquote(name)) do
        unquote(Macro.escape({:v_builtin, name, 1, forces - 1, arity, []}))
      end
    end

    if forces == 2 do
      defp forced2_builtin_value(unquote(name)) do
        unquote(Macro.escape({:v_builtin, name, 2, 0, arity, []}))
      end
    end

    defp maybe_forced_builtin_value(unquote(name)) do
      unquote(
        if forces >= 1 do
          Macro.escape({:v_builtin, name, 1, forces - 1, arity, []})
        else
          :error
        end
      )
    end

    defp maybe_forced2_builtin_value(unquote(name)) do
      unquote(
        if forces == 2 do
          Macro.escape({:v_builtin, name, 2, 0, arity, []})
        else
          :error
        end
      )
    end
  end

  defp maybe_forced_builtin_value(_), do: :error
  defp maybe_forced2_builtin_value(_), do: :error

  def evaluate({:program, version, term}, costs, {init_cpu, init_mem}) do
    case evaluate_value(term, costs, {init_cpu, init_mem}) do
      {:ok, value, spent, logs} ->
        {:ok, {:program, version, discharge(value)}, spent, logs}

      {:error, _reason} = err ->
        err
    end
  end

  def evaluate_value(term, costs, {init_cpu, init_mem}) do
    s_cpu = costs.startup_cpu
    s_mem = costs.startup_mem

    if s_cpu > init_cpu or s_mem > init_mem do
      {:error, :out_of_budget}
    else
      res =
        try do
          if uniform_steps?(costs) do
            sc = costs.var_cpu
            sm = costs.var_mem
            slip_cpu = @slippage * sc
            slip_mem = @slippage * sm
            safe_cpu = min(init_cpu - slip_cpu, @max_fixnum_safe)
            safe_mem = min(init_mem - slip_mem, @max_fixnum_safe)

            cfg =
              {init_cpu, init_mem, safe_cpu, safe_mem, slip_cpu, slip_mem, sc, sm, costs,
               costs.builtins_tuple, costs.int1_costs, costs.const_costs, costs.case_on_constants}

            ucompute(term, [], [], s_cpu, s_mem, @slippage, cfg, [])
          else
            compute(term, [], [], s_cpu, s_mem, init_cpu, init_mem, 0, 0, 0, costs, [])
          end
        catch
          :__open_term__ -> {:error, :open_term}
        end

      case res do
        {:ok, value, spent_cpu, spent_mem, logs} ->
          {:ok, value, %{cpu: spent_cpu, mem: spent_mem}, :lists.reverse(logs)}

        {:error, _reason} = err ->
          err
      end
    end
  end

  defp uniform_steps?(c) do
    sc = c.var_cpu
    sm = c.var_mem

    c.const_cpu == sc and c.const_mem == sm and
      c.lam_cpu == sc and c.lam_mem == sm and
      c.apply_cpu == sc and c.apply_mem == sm and
      c.delay_cpu == sc and c.delay_mem == sm and
      c.force_cpu == sc and c.force_mem == sm and
      c.builtin_cpu == sc and c.builtin_mem == sm and
      c.constr_cpu == sc and c.constr_mem == sm and
      c.case_cpu == sc and c.case_mem == sm
  end

  defp ucompute(:error, _env, _stack, _s_cpu, _s_mem, _u, _cfg, _logs) do
    {:error, :explicit_error}
  end

  defp ucompute(
         term,
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, safe_cpu, safe_mem, slip_cpu, slip_mem, _sc, _sm, _costs, _bt, _i1c,
          _cbt, _coc} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if (next_cpu <= safe_cpu and next_mem <= safe_mem) or
         (next_cpu <= lim_cpu and next_mem <= lim_mem) do
      ucompute(term, env, stack, next_cpu, next_mem, @slippage + 1, cfg, logs)
    else
      {:error, :out_of_budget}
    end
  end

  defp ucompute(
         {:var, 1},
         [v | _],
         {:let_body, body, lenv, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(v, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:var, 1},
         [v | _],
         {:fun_val, {:v_lam, body, lenv}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(v, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:var, 1}, [v | _], [:force | stack], s_cpu, s_mem, u, cfg, logs) do
    case v do
      {:v_delay, db, de} ->
        ucompute(db, de, stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        ureturn(v, [:force | stack], s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ucompute({:var, 1}, [v | _], stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(v, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:var, 2},
         [_, v | _],
         {:let_body, body, lenv, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(v, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:var, 2},
         [_, v | _],
         {:fun_val, {:v_lam, body, lenv}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(v, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:var, 2}, [_, v | _], stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(v, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:var, 3}, [_, _, v | _], stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(v, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:var, 4}, [_, _, _, v | _], stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(v, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:var, idx},
         env,
         {:let_body, body, lenv, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(fast_lookup(idx, env), lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:var, idx},
         env,
         {:fun_val, {:v_lam, body, lenv}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(fast_lookup(idx, env), lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:var, idx}, env, [:force | stack], s_cpu, s_mem, u, cfg, logs) do
    case fast_lookup(idx, env) do
      {:v_delay, db, de} ->
        ucompute(db, de, stack, s_cpu, s_mem, u - 1, cfg, logs)

      val ->
        ureturn(val, [:force | stack], s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ucompute(
         {:var, idx},
         env,
         {:arg_term, aenv, {:var, idx2}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    fun_v = fast_lookup(idx, env)
    arg_v = fast_lookup(idx2, aenv)

    case fun_v do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(arg_v, lenv), stack, s_cpu, s_mem, u - 2, cfg, logs)

      _ ->
        uapply(fun_v, arg_v, stack, s_cpu, s_mem, u - 2, cfg, logs)
    end
  end

  defp ucompute({:var, idx}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(fast_lookup(idx, env), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:apply, {:apply, {:lam, {:lam, body}}, {:var, i1}}, {:var, i2}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    ucompute(
      body,
      push_env2(fast_lookup(i1, env), fast_lookup(i2, env), env),
      stack,
      s_cpu,
      s_mem,
      u - 6,
      cfg,
      logs
    )
  end

  defp ucompute({:apply, {:lam, body}, {:var, idx}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    ucompute(body, push_env(fast_lookup(idx, env), env), stack, s_cpu, s_mem, u - 3, cfg, logs)
  end

  defp ucompute(
         {:apply, {:lam, body}, {:con, _, _} = con},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    ucompute(body, push_env(con, env), stack, s_cpu, s_mem, u - 3, cfg, logs)
  end

  defp ucompute({:apply, {:lam, body}, {:lam, abody}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    ucompute(body, push_env({:v_lam, abody, env}, env), stack, s_cpu, s_mem, u - 3, cfg, logs)
  end

  defp ucompute({:apply, {:lam, body}, {:delay, abody}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    ucompute(body, push_env({:v_delay, abody, env}, env), stack, s_cpu, s_mem, u - 3, cfg, logs)
  end

  defp ucompute({:apply, {:lam, body}, {:builtin, name}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    ucompute(
      body,
      push_env(initial_builtin_value(name), env),
      stack,
      s_cpu,
      s_mem,
      u - 3,
      cfg,
      logs
    )
  end

  defp ucompute({:apply, {:lam, body}, arg}, env, stack, s_cpu, s_mem, u, cfg, logs) when u > 2 do
    ucompute(arg, env, {:let_body, body, env, stack}, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute(
         {:apply, {:apply, {:force, {:builtin, :mk_cons}}, {:var, i1}}, {:var, i2}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    v1 = fast_lookup(i1, env)
    v2 = fast_lookup(i2, env)

    case {v1, v2} do
      {{:con, item_t, item_v}, {:con, {:list, list_t}, items}} when item_t == list_t ->
        uapply_spend_const(
          32,
          {:con, {:list, list_t}, [item_v | items]},
          stack,
          s_cpu,
          s_mem,
          u - 6,
          cfg,
          logs
        )

      _ ->
        uapply_binop(:mk_cons, v1, v2, stack, s_cpu, s_mem, u - 6, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:apply, {:builtin, op}, {:var, i1}}, {:var, i2}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 and op in @inline_binops do
    uapply_binop(
      op,
      fast_lookup(i1, env),
      fast_lookup(i2, env),
      stack,
      s_cpu,
      s_mem,
      u - 5,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:apply, {:apply, {:builtin, op}, {:var, i1}}, {:con, _, _} = c2},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 and op in @inline_binops do
    uapply_binop(op, fast_lookup(i1, env), c2, stack, s_cpu, s_mem, u - 5, cfg, logs)
  end

  defp ucompute(
         {:apply, {:apply, {:builtin, op}, {:con, _, _} = c1}, {:var, i2}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 and op in @inline_binops do
    uapply_binop(op, c1, fast_lookup(i2, env), stack, s_cpu, s_mem, u - 5, cfg, logs)
  end

  defp ucompute(
         {:apply, {:apply, {:builtin, op}, {:con, _, _} = c1}, {:con, _, _} = c2},
         _env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 and op in @inline_binops do
    uapply_binop(op, c1, c2, stack, s_cpu, s_mem, u - 5, cfg, logs)
  end

  defp ucompute(
         {:apply, {:apply, {:apply, {:var, f}, {:var, a1}}, {:var, a2}}, {:var, a3}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 9 do
    fun_v = fast_lookup(f, env)
    v1 = fast_lookup(a1, env)

    case fun_v do
      {:v_lam, {:lam, {:lam, body}}, lenv} ->
        v2 = fast_lookup(a2, env)
        v3 = fast_lookup(a3, env)

        ucompute(
          body,
          push_env(v3, push_env2(v1, v2, lenv)),
          stack,
          s_cpu,
          s_mem,
          u - 9,
          cfg,
          logs
        )

      {:v_lam, {:lam, other_body}, lenv} ->
        v2 = fast_lookup(a2, env)

        ucompute(
          other_body,
          push_env2(v1, v2, lenv),
          {:arg_term, env, {:var, a3}, stack},
          s_cpu,
          s_mem,
          u - 7,
          cfg,
          logs
        )

      {:v_lam, other_body, lenv} ->
        ucompute(
          other_body,
          push_env(v1, lenv),
          {:arg_term, env, {:var, a2}, {:arg_term, env, {:var, a3}, stack}},
          s_cpu,
          s_mem,
          u - 5,
          cfg,
          logs
        )

      _ ->
        uapply(
          fun_v,
          v1,
          {:arg_term, env, {:var, a2}, {:arg_term, env, {:var, a3}, stack}},
          s_cpu,
          s_mem,
          u - 5,
          cfg,
          logs
        )
    end
  end

  defp ucompute(
         {:apply, {:apply, {:var, f}, {:var, a1}}, {:delay, dbody}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    fun_v = fast_lookup(f, env)
    v1 = fast_lookup(a1, env)

    case fun_v do
      {:v_lam, {:lam, body}, lenv} ->
        ucompute(
          body,
          push_env2(v1, {:v_delay, dbody, env}, lenv),
          stack,
          s_cpu,
          s_mem,
          u - 6,
          cfg,
          logs
        )

      {:v_lam, other_body, lenv} ->
        ucompute(
          other_body,
          push_env(v1, lenv),
          {:arg_term, env, {:delay, dbody}, stack},
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      _ ->
        uapply(
          fun_v,
          v1,
          {:arg_term, env, {:delay, dbody}, stack},
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )
    end
  end

  defp ucompute(
         {:apply, {:apply, {:var, f_idx}, {:var, a1_idx}}, {:var, a2_idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    fun_v = fast_lookup(f_idx, env)
    v1 = fast_lookup(a1_idx, env)

    case fun_v do
      {:v_lam, {:lam, body}, lenv} ->
        v2 = fast_lookup(a2_idx, env)
        ucompute(body, push_env2(v1, v2, lenv), stack, s_cpu, s_mem, u - 6, cfg, logs)

      {:v_lam, other_body, lenv} ->
        ucompute(
          other_body,
          push_env(v1, lenv),
          {:arg_term, env, {:var, a2_idx}, stack},
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      _ ->
        uapply(
          fun_v,
          v1,
          {:arg_term, env, {:var, a2_idx}, stack},
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )
    end
  end

  defp ucompute({:apply, {:var, idx1}, {:var, idx2}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    fun_v = fast_lookup(idx1, env)
    arg_v = fast_lookup(idx2, env)

    case fun_v do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(arg_v, lenv), stack, s_cpu, s_mem, u - 3, cfg, logs)

      _ ->
        uapply(fun_v, arg_v, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:var, idx}, {:con, _, _} = con},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(con, lenv), stack, s_cpu, s_mem, u - 3, cfg, logs)

      fun_v ->
        uapply(fun_v, con, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:var, idx}, {:lam, abody}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    arg_v = {:v_lam, abody, env}

    case fast_lookup(idx, env) do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(arg_v, lenv), stack, s_cpu, s_mem, u - 3, cfg, logs)

      fun_v ->
        uapply(fun_v, arg_v, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:var, idx}, {:delay, abody}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    arg_v = {:v_delay, abody, env}

    case fast_lookup(idx, env) do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(arg_v, lenv), stack, s_cpu, s_mem, u - 3, cfg, logs)

      fun_v ->
        uapply(fun_v, arg_v, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute({:apply, {:var, idx}, arg}, env, stack, s_cpu, s_mem, u, cfg, logs) when u > 2 do
    ucompute(arg, env, {:fun_val, fast_lookup(idx, env), stack}, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute(
         {:apply, {:builtin, :un_constr_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :data, {:constr, tag, fields}} ->
        uapply_spend_const(
          42,
          {:con, {:pair, :integer, {:list, :data}}, {tag, fields}},
          stack,
          s_cpu,
          s_mem,
          u - 3,
          cfg,
          logs
        )

      val ->
        uapply(initial_builtin_value(:un_constr_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :un_list_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :data, {:list, items}} ->
        uapply_spend_const(
          44,
          {:con, {:list, :data}, items},
          stack,
          s_cpu,
          s_mem,
          u - 3,
          cfg,
          logs
        )

      val ->
        uapply(initial_builtin_value(:un_list_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :un_map_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :data, {:map, pairs}} ->
        uapply_spend_const(
          43,
          {:con, {:list, {:pair, :data, :data}}, pairs},
          stack,
          s_cpu,
          s_mem,
          u - 3,
          cfg,
          logs
        )

      val ->
        uapply(initial_builtin_value(:un_map_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :un_i_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :data, {:i, n}} ->
        uapply_spend_const(45, {:con, :integer, n}, stack, s_cpu, s_mem, u - 3, cfg, logs)

      val ->
        uapply(initial_builtin_value(:un_i_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :un_b_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :data, {:b, bs}} ->
        uapply_spend_const(46, {:con, :bytestring, bs}, stack, s_cpu, s_mem, u - 3, cfg, logs)

      val ->
        uapply(initial_builtin_value(:un_b_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :i_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :integer, n} ->
        uapply_spend_const(40, {:con, :data, {:i, n}}, stack, s_cpu, s_mem, u - 3, cfg, logs)

      val ->
        uapply(initial_builtin_value(:i_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:builtin, :b_data}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case fast_lookup(idx, env) do
      {:con, :bytestring, bs} ->
        uapply_spend_const(41, {:con, :data, {:b, bs}}, stack, s_cpu, s_mem, u - 3, cfg, logs)

      val ->
        uapply(initial_builtin_value(:b_data), val, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute({:apply, {:builtin, name}, {:var, idx}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    uapply(
      initial_builtin_value(name),
      fast_lookup(idx, env),
      stack,
      s_cpu,
      s_mem,
      u - 3,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:apply, {:builtin, name}, {:con, _, _} = con},
         _env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    uapply(initial_builtin_value(name), con, stack, s_cpu, s_mem, u - 3, cfg, logs)
  end

  defp ucompute({:apply, {:builtin, name}, arg}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 2 do
    ucompute(
      arg,
      env,
      {:fun_val, initial_builtin_value(name), stack},
      s_cpu,
      s_mem,
      u - 2,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:apply, {:force, {:builtin, :head_list}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case fast_lookup(idx, env) do
      {:con, {:list, elem_type}, [hd | _]} ->
        uapply_spend_const(33, {:con, elem_type, hd}, stack, s_cpu, s_mem, u - 4, cfg, logs)

      val ->
        uapply(forced_builtin_value(:head_list), val, stack, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:builtin, :tail_list}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case fast_lookup(idx, env) do
      {:con, {:list, elem_type}, [_ | tl]} ->
        uapply_spend_const(
          34,
          {:con, {:list, elem_type}, tl},
          stack,
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      val ->
        uapply(forced_builtin_value(:tail_list), val, stack, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:builtin, :null_list}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case fast_lookup(idx, env) do
      {:con, {:list, _t}, items} ->
        uapply_spend_const(
          35,
          if(items == [], do: @con_true, else: @con_false),
          stack,
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      val ->
        uapply(forced_builtin_value(:null_list), val, stack, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:builtin, name}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case maybe_forced_builtin_value(name) do
      :error ->
        {:error, :non_polymorphic_instantiation}

      fb ->
        uapply(fb, fast_lookup(idx, env), stack, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:builtin, name}}, {:con, _, _} = con},
         _env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case maybe_forced_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb -> uapply(fb, con, stack, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:builtin, name}}, arg},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    case maybe_forced_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb -> ucompute(arg, env, {:fun_val, fb, stack}, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:force, {:builtin, :fst_pair}}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 do
    case fast_lookup(idx, env) do
      {:con, {:pair, t1, _t2}, {v1, _v2}} ->
        uapply_spend_const(29, {:con, t1, v1}, stack, s_cpu, s_mem, u - 5, cfg, logs)

      val ->
        uapply(forced2_builtin_value(:fst_pair), val, stack, s_cpu, s_mem, u - 5, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:force, {:builtin, :snd_pair}}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 do
    case fast_lookup(idx, env) do
      {:con, {:pair, _t1, t2}, {_v1, v2}} ->
        uapply_spend_const(30, {:con, t2, v2}, stack, s_cpu, s_mem, u - 5, cfg, logs)

      val ->
        uapply(forced2_builtin_value(:snd_pair), val, stack, s_cpu, s_mem, u - 5, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:force, {:builtin, name}}}, {:var, idx}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 do
    case maybe_forced2_builtin_value(name) do
      :error ->
        {:error, :non_polymorphic_instantiation}

      fb2 ->
        uapply(fb2, fast_lookup(idx, env), stack, s_cpu, s_mem, u - 5, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:force, {:builtin, name}}}, {:con, _, _} = con},
         _env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 do
    case maybe_forced2_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb2 -> uapply(fb2, con, stack, s_cpu, s_mem, u - 5, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:force, {:builtin, name}}}, arg},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    case maybe_forced2_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb2 -> ucompute(arg, env, {:fun_val, fb2, stack}, s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:apply, {:force, {:var, f}}, {:var, x}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 5 do
    uapply_force_var(f, x, env, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ucompute(
         {:apply, fun, arg},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(fun, env, {:arg_term, env, arg, stack}, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:lam, {:lam, body}},
         env,
         {:arg_val, a1, {:arg_val, a2, stack}},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(body, push_env2(a1, a2, env), stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute({:lam, body}, env, {:arg_val, arg, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:lam, {:lam, body}},
         env,
         {:arg_term, e1, {:var, i1}, {:arg_term, e2, {:var, i2}, stack}},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    ucompute(
      body,
      push_env2(fast_lookup(i1, e1), fast_lookup(i2, e2), env),
      stack,
      s_cpu,
      s_mem,
      u - 4,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:lam, body},
         env,
         {:arg_term, aenv, {:var, idx}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(body, push_env(fast_lookup(idx, aenv), env), stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute(
         {:lam, body},
         env,
         {:arg_term, _aenv, {:con, _, _} = con, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(body, push_env(con, env), stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute(
         {:lam, body},
         env,
         {:arg_term, aenv, {:lam, abody}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(
      body,
      push_env({:v_lam, abody, aenv}, env),
      stack,
      s_cpu,
      s_mem,
      u - 2,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:lam, body},
         env,
         {:arg_term, aenv, {:delay, abody}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(
      body,
      push_env({:v_delay, abody, aenv}, env),
      stack,
      s_cpu,
      s_mem,
      u - 2,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:lam, body},
         env,
         {:arg_term, _aenv, {:builtin, name}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(
      body,
      push_env(initial_builtin_value(name), env),
      stack,
      s_cpu,
      s_mem,
      u - 2,
      cfg,
      logs
    )
  end

  defp ucompute({:lam, body}, env, {:arg_term, aenv, arg_t, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(arg_t, aenv, {:let_body, body, env, stack}, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:lam, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_lam, body, env}, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:con, _, _} = con,
         _env,
         {:let_body, body, lenv, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(con, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:con, _, _} = con,
         _env,
         {:fun_val, {:v_lam, body, lenv}, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ucompute(body, push_env(con, lenv), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:con, _, _} = con, _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(con, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:force,
          {:apply,
           {:apply, {:apply, {:force, {:builtin, :if_then_else}}, cond_t}, {:delay, t_body}},
           {:delay, f_body}}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    ucompute(
      cond_t,
      env,
      {:if_delay, t_body, f_body, env, stack},
      s_cpu,
      s_mem,
      u - 6,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:force,
          {:apply,
           {:apply, {:apply, {:force, {:force, {:builtin, :choose_list}}}, list_t},
            {:delay, nil_body}}, {:delay, cons_body}}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 7 do
    ucompute(
      list_t,
      env,
      {:choose_list_delay, nil_body, cons_body, env, stack},
      s_cpu,
      s_mem,
      u - 7,
      cfg,
      logs
    )
  end

  defp ucompute({:force, {:force, {:builtin, name}}}, _env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    case maybe_forced2_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb2 -> ureturn(fb2, stack, s_cpu, s_mem, u - 3, cfg, logs)
    end
  end

  defp ucompute({:force, {:builtin, name}}, _env, stack, s_cpu, s_mem, u, cfg, logs) when u > 2 do
    case maybe_forced_builtin_value(name) do
      :error -> {:error, :non_polymorphic_instantiation}
      fb -> ureturn(fb, stack, s_cpu, s_mem, u - 2, cfg, logs)
    end
  end

  defp ucompute({:force, {:force, {:var, idx}}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 4 do
    case fast_lookup(idx, env) do
      {:v_delay, {:delay, body}, denv} ->
        ucompute(body, denv, stack, s_cpu, s_mem, u - 4, cfg, logs)

      {:v_delay, other_body, denv} ->
        ucompute(other_body, denv, [:force | stack], s_cpu, s_mem, u - 3, cfg, logs)

      {:v_builtin, name, 0, 2, _arity, []} ->
        ureturn(forced2_builtin_value(name), stack, s_cpu, s_mem, u - 3, cfg, logs)

      {:v_builtin, name, applied, needed, arity, rev_args} when needed >= 2 ->
        ureturn(
          {:v_builtin, name, applied + 2, needed - 2, arity, rev_args},
          stack,
          s_cpu,
          s_mem,
          u - 3,
          cfg,
          logs
        )

      _ ->
        {:error, :non_polymorphic_instantiation}
    end
  end

  defp ucompute({:force, {:var, idx}}, env, stack, s_cpu, s_mem, u, cfg, logs) when u > 2 do
    case fast_lookup(idx, env) do
      {:v_delay, dbody, denv} ->
        ucompute(dbody, denv, stack, s_cpu, s_mem, u - 2, cfg, logs)

      {:v_builtin, name, 0, needed, _arity, []} when needed > 0 ->
        ureturn(forced_builtin_value(name), stack, s_cpu, s_mem, u - 2, cfg, logs)

      {:v_builtin, name, 1, 1, _arity, []} ->
        ureturn(forced2_builtin_value(name), stack, s_cpu, s_mem, u - 2, cfg, logs)

      {:v_builtin, name, applied, needed, arity, rev_args} when needed > 0 ->
        ureturn(
          {:v_builtin, name, applied + 1, needed - 1, arity, rev_args},
          stack,
          s_cpu,
          s_mem,
          u - 2,
          cfg,
          logs
        )

      _ ->
        {:error, :non_polymorphic_instantiation}
    end
  end

  defp ucompute(
         {:force, {:apply, {:var, idx1}, {:var, idx2}}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    fun_v = fast_lookup(idx1, env)
    arg_v = fast_lookup(idx2, env)

    case fun_v do
      {:v_lam, body, lenv} ->
        ucompute(body, push_env(arg_v, lenv), [:force | stack], s_cpu, s_mem, u - 4, cfg, logs)

      _ ->
        uapply(fun_v, arg_v, [:force | stack], s_cpu, s_mem, u - 4, cfg, logs)
    end
  end

  defp ucompute(
         {:force, {:apply, {:force, {:var, f}}, {:var, x}}},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 6 do
    uapply_force_var(f, x, env, [:force | stack], s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:force, {:apply, fun, arg}}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 2 do
    ucompute(fun, env, {:arg_term, env, arg, [:force | stack]}, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute({:force, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, env, [:force | stack], s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:delay, body}, env, [:force | stack], s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, env, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:delay, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_delay, body, env}, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:builtin, name}, _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(initial_builtin_value(name), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:constr, tag, [{:var, idx}]}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 2 do
    ureturn({:v_constr, tag, [fast_lookup(idx, env)]}, stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute({:constr, tag, [{:con, _, _} = con]}, _env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 2 do
    ureturn({:v_constr, tag, [con]}, stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp ucompute({:constr, tag, [{:var, i1}, {:var, i2}]}, env, stack, s_cpu, s_mem, u, cfg, logs)
       when u > 3 do
    ureturn(
      {:v_constr, tag, [fast_lookup(i1, env), fast_lookup(i2, env)]},
      stack,
      s_cpu,
      s_mem,
      u - 3,
      cfg,
      logs
    )
  end

  defp ucompute(
         {:constr, tag, [{:var, i1}, {:var, i2}, {:var, i3}]},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    ureturn(
      {:v_constr, tag, [fast_lookup(i1, env), fast_lookup(i2, env), fast_lookup(i3, env)]},
      stack,
      s_cpu,
      s_mem,
      u - 4,
      cfg,
      logs
    )
  end

  defp ucompute({:constr, tag, [f1]}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(f1, env, {:constr1, tag, stack}, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:constr, tag, [f1, f2]}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(f1, env, {:constr2_a, env, tag, f2, stack}, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute({:constr, tag, fields}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute_constr(tag, fields, env, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:case, {:var, idx}, branches},
         env,
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, _i1c, _cbt, coc} = cfg,
         logs
       )
       when u > 2 do
    case fast_lookup(idx, env) do
      {:v_constr, tag, fields} ->
        if tag < tuple_size(branches) do
          uapply_case_branch(
            elem(branches, tag),
            env,
            fields,
            stack,
            s_cpu,
            s_mem,
            u - 2,
            cfg,
            logs
          )
        else
          {:error, :missing_case_branch}
        end

      {:con, :bool, false} when coc ->
        if tuple_size(branches) in 1..2 do
          ucompute(elem(branches, 0), env, stack, s_cpu, s_mem, u - 2, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, :bool, true} when coc ->
        if tuple_size(branches) == 2 do
          ucompute(elem(branches, 1), env, stack, s_cpu, s_mem, u - 2, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, {:list, _}, []} when coc ->
        if tuple_size(branches) == 2 do
          ucompute(elem(branches, 1), env, stack, s_cpu, s_mem, u - 2, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, {:list, elem_type}, [hd | tl]} when coc ->
        if tuple_size(branches) in 1..2 do
          case elem(branches, 0) do
            {:lam, {:lam, body}} when u > 4 ->
              ucompute(
                body,
                push_env2({:con, elem_type, hd}, {:con, {:list, elem_type}, tl}, env),
                stack,
                s_cpu,
                s_mem,
                u - 4,
                cfg,
                logs
              )

            branch ->
              uapply_case_branch(
                branch,
                env,
                [{:con, elem_type, hd}, {:con, {:list, elem_type}, tl}],
                stack,
                s_cpu,
                s_mem,
                u - 2,
                cfg,
                logs
              )
          end
        else
          {:error, :missing_case_branch}
        end

      {:con, {:pair, t1, t2}, {v1, v2}} when coc ->
        if tuple_size(branches) == 1 do
          case elem(branches, 0) do
            {:lam, {:lam, body}} when u > 4 ->
              ucompute(
                body,
                push_env2({:con, t1, v1}, {:con, t2, v2}, env),
                stack,
                s_cpu,
                s_mem,
                u - 4,
                cfg,
                logs
              )

            branch ->
              uapply_case_branch(
                branch,
                env,
                [{:con, t1, v1}, {:con, t2, v2}],
                stack,
                s_cpu,
                s_mem,
                u - 2,
                cfg,
                logs
              )
          end
        else
          {:error, :missing_case_branch}
        end

      val ->
        ureturn(val, {:cases, env, branches, stack}, s_cpu, s_mem, u - 2, cfg, logs)
    end
  end

  defp ucompute({:case, scrut, branches}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(scrut, env, {:cases, env, branches, stack}, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute_constr(tag, [], _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_constr, tag, []}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ucompute_constr(tag, [first | rest], env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(first, env, {:constr, env, tag, rest, [], stack}, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_force_var(f, x, env, stack, s_cpu, s_mem, u, cfg, logs) do
    case fast_lookup(f, env) do
      {:v_delay, {:lam, body}, denv} ->
        ucompute(body, push_env(fast_lookup(x, env), denv), stack, s_cpu, s_mem, u - 5, cfg, logs)

      {:v_delay, other_body, denv} ->
        ucompute(
          other_body,
          denv,
          {:arg_term, env, {:var, x}, stack},
          s_cpu,
          s_mem,
          u - 3,
          cfg,
          logs
        )

      {:v_builtin, name, 0, needed, _arity, []} when needed > 0 ->
        uapply(
          forced_builtin_value(name),
          fast_lookup(x, env),
          stack,
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      {:v_builtin, name, 1, 1, _arity, []} ->
        uapply(
          forced2_builtin_value(name),
          fast_lookup(x, env),
          stack,
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      {:v_builtin, name, applied, needed, arity, rev_args} when needed > 0 ->
        uapply(
          {:v_builtin, name, applied + 1, needed - 1, arity, rev_args},
          fast_lookup(x, env),
          stack,
          s_cpu,
          s_mem,
          u - 4,
          cfg,
          logs
        )

      _ ->
        {:error, :non_polymorphic_instantiation}
    end
  end

  defp ureturn(
         val,
         [],
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, _costs, _bt, _i1c, _cbt, _coc},
         logs
       ) do
    steps = @slippage - u

    if steps > 0 do
      final_cpu = s_cpu + steps * sc
      final_mem = s_mem + steps * sm

      if final_cpu > lim_cpu or final_mem > lim_mem do
        {:error, :out_of_budget}
      else
        {:ok, val, final_cpu, final_mem, logs}
      end
    else
      {:ok, val, s_cpu, s_mem, logs}
    end
  end

  defp ureturn(
         {:con, :bool, b},
         {:if_delay, t_body, f_body, env, stack},
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, safe_cpu, safe_mem, _slc, _slm, sc, sm, _costs, _bt, _i1c, cbt, _coc} =
           cfg,
         logs
       ) do
    {b_cpu, b_mem} = elem(cbt, 26)
    next_cpu = s_cpu + b_cpu + 2 * sc
    next_mem = s_mem + b_mem + 2 * sm

    if next_cpu <= safe_cpu and next_mem <= safe_mem do
      branch = if b, do: t_body, else: f_body
      ucompute(branch, env, stack, next_cpu, next_mem, u, cfg, logs)
    else
      steps = @slippage - u + 2
      cur_cpu = s_cpu + steps * sc
      cur_mem = s_mem + steps * sm

      if cur_cpu > lim_cpu or cur_mem > lim_mem do
        {:error, :out_of_budget}
      else
        next_cpu = cur_cpu + b_cpu
        next_mem = cur_mem + b_mem

        if next_cpu > lim_cpu or next_mem > lim_mem do
          {:error, :out_of_budget}
        else
          branch = if b, do: t_body, else: f_body
          ucompute(branch, env, stack, next_cpu, next_mem, @slippage, cfg, logs)
        end
      end
    end
  end

  defp ureturn(
         _other,
         {:if_delay, _t_body, _f_body, _env, _stack},
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, _costs, _bt, _i1c, _cbt, _coc},
         _logs
       ) do
    steps = @slippage - u + 2

    if s_cpu + steps * sc > lim_cpu or s_mem + steps * sm > lim_mem do
      {:error, :out_of_budget}
    else
      {:error, :type_mismatch}
    end
  end

  defp ureturn(
         {:con, {:list, _t}, items},
         {:choose_list_delay, nil_body, cons_body, env, stack},
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, safe_cpu, safe_mem, _slc, _slm, sc, sm, _costs, _bt, _i1c, cbt, _coc} =
           cfg,
         logs
       ) do
    {b_cpu, b_mem} = elem(cbt, 31)
    next_cpu = s_cpu + b_cpu + 2 * sc
    next_mem = s_mem + b_mem + 2 * sm

    if next_cpu <= safe_cpu and next_mem <= safe_mem do
      branch = if items == [], do: nil_body, else: cons_body
      ucompute(branch, env, stack, next_cpu, next_mem, u, cfg, logs)
    else
      steps = @slippage - u + 2
      cur_cpu = s_cpu + steps * sc
      cur_mem = s_mem + steps * sm

      if cur_cpu > lim_cpu or cur_mem > lim_mem do
        {:error, :out_of_budget}
      else
        next_cpu = cur_cpu + b_cpu
        next_mem = cur_mem + b_mem

        if next_cpu > lim_cpu or next_mem > lim_mem do
          {:error, :out_of_budget}
        else
          branch = if items == [], do: nil_body, else: cons_body
          ucompute(branch, env, stack, next_cpu, next_mem, @slippage, cfg, logs)
        end
      end
    end
  end

  defp ureturn(
         _other,
         {:choose_list_delay, _nil_body, _cons_body, _env, _stack},
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, _costs, _bt, _i1c, _cbt, _coc},
         _logs
       ) do
    steps = @slippage - u + 2

    if s_cpu + steps * sc > lim_cpu or s_mem + steps * sm > lim_mem do
      {:error, :out_of_budget}
    else
      {:error, :type_mismatch}
    end
  end

  defp ureturn(arg, {:let_body, body, env, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(fun, {:arg_term, arg_env, {:var, idx}, stack}, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    arg_val = fast_lookup(idx, arg_env)

    case fun do
      {:v_lam, body, env} ->
        ucompute(body, push_env(arg_val, env), stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        uapply(fun, arg_val, stack, s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ureturn(
         fun,
         {:arg_term, _arg_env, {:con, _, _} = con, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 1 do
    case fun do
      {:v_lam, body, env} ->
        ucompute(body, push_env(con, env), stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        uapply(fun, con, stack, s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ureturn(fun, {:arg_term, arg_env, {:lam, abody}, stack}, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    arg_val = {:v_lam, abody, arg_env}

    case fun do
      {:v_lam, body, env} ->
        ucompute(body, push_env(arg_val, env), stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        uapply(fun, arg_val, stack, s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ureturn(fun, {:arg_term, arg_env, {:delay, abody}, stack}, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    arg_val = {:v_delay, abody, arg_env}

    case fun do
      {:v_lam, body, env} ->
        ucompute(body, push_env(arg_val, env), stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        uapply(fun, arg_val, stack, s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ureturn(fun, {:arg_term, _arg_env, {:builtin, name}, stack}, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    arg_val = initial_builtin_value(name)

    case fun do
      {:v_lam, body, env} ->
        ucompute(body, push_env(arg_val, env), stack, s_cpu, s_mem, u - 1, cfg, logs)

      _ ->
        uapply(fun, arg_val, stack, s_cpu, s_mem, u - 1, cfg, logs)
    end
  end

  defp ureturn(val, {:arg_term, arg_env, arg_term, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(arg_term, arg_env, {:fun_val, val, stack}, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(arg, {:fun_val, {:v_lam, body, env}, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(arg, {:fun_val, fun, stack}, s_cpu, s_mem, u, cfg, logs) do
    uapply(fun, arg, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn({:v_lam, body, env}, {:arg_val, arg, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(fun, {:arg_val, arg, stack}, s_cpu, s_mem, u, cfg, logs) do
    uapply(fun, arg, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn({:v_delay, body, env}, [:force | stack], s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, env, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(
         {:v_builtin, name, 0, needed, _arity, []},
         [:force | stack],
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when needed > 0 do
    ureturn(forced_builtin_value(name), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn({:v_builtin, name, 1, 1, _arity, []}, [:force | stack], s_cpu, s_mem, u, cfg, logs) do
    ureturn(forced2_builtin_value(name), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(
         {:v_builtin, name, applied, needed, arity, rev_args},
         [:force | stack],
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when needed > 0 do
    ureturn(
      {:v_builtin, name, applied + 1, needed - 1, arity, rev_args},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp ureturn(_val, [:force | _stack], _s_cpu, _s_mem, _u, _cfg, _logs) do
    {:error, :non_polymorphic_instantiation}
  end

  defp ureturn(val, {:constr1, tag, stack}, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_constr, tag, [val]}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(v1, {:constr2_a, env, tag, f2, stack}, s_cpu, s_mem, u, cfg, logs) do
    ucompute(f2, env, {:constr2_b, tag, v1, stack}, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(v2, {:constr2_b, tag, v1, stack}, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_constr, tag, [v1, v2]}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(
         val,
         {:constr, env, tag, rest_terms, rev_vals, stack},
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    next_rev = [val | rev_vals]

    case rest_terms do
      [next | more] ->
        ucompute(
          next,
          env,
          {:constr, env, tag, more, next_rev, stack},
          s_cpu,
          s_mem,
          u,
          cfg,
          logs
        )

      [] ->
        ureturn({:v_constr, tag, :lists.reverse(next_rev)}, stack, s_cpu, s_mem, u, cfg, logs)
    end
  end

  defp ureturn(
         val,
         {:cases, env, branches, stack},
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, costs, _bt, _i1c, _cbt, coc} = cfg,
         logs
       ) do
    case val do
      {:v_constr, tag, fields} ->
        if tag < tuple_size(branches) do
          uapply_case_branch(elem(branches, tag), env, fields, stack, s_cpu, s_mem, u, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, :bool, false} when coc ->
        if tuple_size(branches) in 1..2 do
          ucompute(elem(branches, 0), env, stack, s_cpu, s_mem, u, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, :bool, true} when coc ->
        if tuple_size(branches) == 2 do
          ucompute(elem(branches, 1), env, stack, s_cpu, s_mem, u, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, {:list, _}, []} when coc ->
        if tuple_size(branches) == 2 do
          ucompute(elem(branches, 1), env, stack, s_cpu, s_mem, u, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, {:list, elem_type}, [hd | tl]} when coc ->
        if tuple_size(branches) in 1..2 do
          case elem(branches, 0) do
            {:lam, {:lam, body}} when u > 2 ->
              ucompute(
                body,
                push_env2({:con, elem_type, hd}, {:con, {:list, elem_type}, tl}, env),
                stack,
                s_cpu,
                s_mem,
                u - 2,
                cfg,
                logs
              )

            branch ->
              uapply_case_branch(
                branch,
                env,
                [{:con, elem_type, hd}, {:con, {:list, elem_type}, tl}],
                stack,
                s_cpu,
                s_mem,
                u,
                cfg,
                logs
              )
          end
        else
          {:error, :missing_case_branch}
        end

      {:con, {:pair, t1, t2}, {v1, v2}} when coc ->
        if tuple_size(branches) == 1 do
          case elem(branches, 0) do
            {:lam, {:lam, body}} when u > 2 ->
              ucompute(
                body,
                push_env2({:con, t1, v1}, {:con, t2, v2}, env),
                stack,
                s_cpu,
                s_mem,
                u - 2,
                cfg,
                logs
              )

            branch ->
              uapply_case_branch(
                branch,
                env,
                [{:con, t1, v1}, {:con, t2, v2}],
                stack,
                s_cpu,
                s_mem,
                u,
                cfg,
                logs
              )
          end
        else
          {:error, :missing_case_branch}
        end

      {:con, _, _} = con when coc ->
        case constant_as_tag_fields(con, costs.case_on_data) do
          {:ok, tag, max_branches, fields} ->
            if tuple_size(branches) <= max_branches and tag < tuple_size(branches) do
              branch = elem(branches, tag)
              uapply_case_branch(branch, env, fields, stack, s_cpu, s_mem, u, cfg, logs)
            else
              {:error, :missing_case_branch}
            end

          {:error, _} = err ->
            err
        end

      _ ->
        {:error, :non_constr_scrutinized}
    end
  end

  defp uapply_case_branch(branch, env, [], stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(branch, env, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_case_branch(
         {:lam, {:lam, {:lam, {:lam, body}}}},
         env,
         [f1, f2, f3, f4],
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 4 do
    ucompute(
      body,
      push_env2(f3, f4, push_env2(f1, f2, env)),
      stack,
      s_cpu,
      s_mem,
      u - 4,
      cfg,
      logs
    )
  end

  defp uapply_case_branch(
         {:lam, {:lam, {:lam, body}}},
         env,
         [f1, f2, f3],
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 3 do
    ucompute(
      body,
      push_env(f3, push_env2(f1, f2, env)),
      stack,
      s_cpu,
      s_mem,
      u - 3,
      cfg,
      logs
    )
  end

  defp uapply_case_branch(
         {:lam, {:lam, body}},
         env,
         [f1, f2],
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when u > 2 do
    ucompute(body, push_env2(f1, f2, env), stack, s_cpu, s_mem, u - 2, cfg, logs)
  end

  defp uapply_case_branch({:lam, body}, env, [f1], stack, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    ucompute(body, push_env(f1, env), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp uapply_case_branch({:lam, body}, env, [f | rest], stack, s_cpu, s_mem, u, cfg, logs)
       when u > 1 do
    uapply_case_branch(body, push_env(f, env), rest, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp uapply_case_branch(branch, env, fields, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(branch, env, upush_arg_values(fields, stack), s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_spend_const(
         id,
         res,
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, safe_cpu, safe_mem, _slc, _slm, _sc, _sm, _costs, _bt, _i1c, cbt, _coc} = cfg,
         logs
       ) do
    {b_cpu, b_mem} = elem(cbt, id)
    next_cpu = s_cpu + b_cpu
    next_mem = s_mem + b_mem

    if next_cpu <= safe_cpu and next_mem <= safe_mem do
      ureturn(res, stack, next_cpu, next_mem, u, cfg, logs)
    else
      uapply_spend_slow(b_cpu, b_mem, res, stack, s_cpu, s_mem, u, cfg, logs)
    end
  end

  defp uapply_spend_vals(
         b_cpu,
         b_mem,
         res,
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, safe_cpu, safe_mem, _slc, _slm, _sc, _sm, _costs, _bt, _i1c, _cbt, _coc} =
           cfg,
         logs
       ) do
    next_cpu = s_cpu + b_cpu
    next_mem = s_mem + b_mem

    if next_cpu <= safe_cpu and next_mem <= safe_mem do
      ureturn(res, stack, next_cpu, next_mem, u, cfg, logs)
    else
      uapply_spend_slow(b_cpu, b_mem, res, stack, s_cpu, s_mem, u, cfg, logs)
    end
  end

  defp uapply_spend_slow(
         b_cpu,
         b_mem,
         res,
         stack,
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, _costs, _bt, _i1c, _cbt, _coc} = cfg,
         logs
       ) do
    steps = @slippage - u
    cur_cpu = s_cpu + steps * sc
    cur_mem = s_mem + steps * sm

    if cur_cpu > lim_cpu or cur_mem > lim_mem do
      {:error, :out_of_budget}
    else
      next_cpu = cur_cpu + b_cpu
      next_mem = cur_mem + b_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        ureturn(res, stack, next_cpu, next_mem, @slippage, cfg, logs)
      end
    end
  end

  defp uapply_binop(
         :equals_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 7)

    uapply_spend_vals(
      bc,
      bm,
      if(a == b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :less_than_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 8)

    uapply_spend_vals(
      bc,
      bm,
      if(a < b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :less_than_equals_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 9)

    uapply_spend_vals(
      bc,
      bm,
      if(a <= b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :add_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
              a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
              b < 288_230_376_151_711_744 do
    {bc, bm} = elem(i1c, 0)
    uapply_spend_vals(bc, bm, {:con, :integer, a + b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :subtract_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
              a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
              b < 288_230_376_151_711_744 do
    {bc, bm} = elem(i1c, 1)
    uapply_spend_vals(bc, bm, {:con, :integer, a - b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :multiply_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -536_870_912 and a < 536_870_912 and
              b > -536_870_912 and b < 536_870_912 do
    {bc, bm} = elem(i1c, 2)
    uapply_spend_vals(bc, bm, {:con, :integer, a * b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :divide_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 3)
    q = div(a, b)
    r = rem(a, b)
    res = if r != 0 and bxor(a, b) < 0, do: q - 1, else: q
    uapply_spend_vals(bc, bm, {:con, :integer, res}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :quotient_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 4)
    uapply_spend_vals(bc, bm, {:con, :integer, div(a, b)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :remainder_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 5)
    uapply_spend_vals(bc, bm, {:con, :integer, rem(a, b)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :mod_integer,
         {:con, :integer, a},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 6)
    r = rem(a, b)
    res = if r != 0 and bxor(a, b) < 0, do: r + b, else: r
    uapply_spend_vals(bc, bm, {:con, :integer, res}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :equals_byte_string,
         {:con, :bytestring, a},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:lin_diag, cc, ci, cs}, {:const, bm}} = elem(bt, 15)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1
    b_cpu = if sa == sb, do: ci + cs * sa, else: cc

    uapply_spend_vals(
      b_cpu,
      bm,
      if(a == b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :less_than_byte_string,
         {:con, :bytestring, a},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 16)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * min(sa, sb),
      bm,
      if(a < b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :less_than_equals_byte_string,
         {:con, :bytestring, a},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 17)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * min(sa, sb),
      bm,
      if(a <= b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :append_byte_string,
         {:con, :bytestring, a},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:added, ci, cs}, {:added, mi, ms}} = elem(bt, 10)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1
    s = sa + sb

    uapply_spend_vals(
      ci + cs * s,
      mi + ms * s,
      {:con, :bytestring, a <> b},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :cons_byte_string,
         {:con, :integer, n},
         {:con, :bytestring, bs},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(n) and n >= 0 and n <= 255 and byte_size(bs) <= @max_cbytestring_bytes do
    {{:lin_y, ci, cs}, {:added, mi, ms}} = elem(bt, 11)
    sb = if bs == <<>>, do: 1, else: bsr(byte_size(bs) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * sb,
      mi + ms * (1 + sb),
      {:con, :bytestring, <<n::8, bs::binary>>},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :index_byte_string,
         {:con, :bytestring, bs},
         {:con, :integer, i},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when is_integer(i) and i >= 0 and i < byte_size(bs) and
              byte_size(bs) <= @max_cbytestring_bytes do
    uapply_spend_const(14, {:con, :integer, :binary.at(bs, i)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply_binop(
         :equals_data,
         {:con, :data, d1},
         {:con, :data, d2},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       ) do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 47)
    sz = min(Plutus.Data.size(d1), Plutus.Data.size(d2))

    uapply_spend_vals(
      ci + cs * sz,
      bm,
      if(d1 == d2, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :constr_data,
         {:con, :integer, tag},
         {:con, {:list, :data}, fields},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when is_integer(tag) and tag >= 0 and tag < 576_460_752_303_423_488 do
    uapply_spend_const(
      37,
      {:con, :data, {:constr, tag, fields}},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         :mk_pair_data,
         {:con, :data, d1},
         {:con, :data, d2},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      48,
      {:con, {:pair, :data, :data}, {d1, d2}},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply_binop(
         op,
         v1,
         v2,
         stack,
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, costs, _bt, _i1c, _cbt, _coc} = cfg,
         logs
       ) do
    steps = @slippage - u
    cur_cpu = s_cpu + steps * sc
    cur_mem = s_mem + steps * sm

    if cur_cpu > lim_cpu or cur_mem > lim_mem do
      {:error, :out_of_budget}
    else
      case Builtins.apply_builtin_spent(
             op,
             [v1, v2],
             cur_cpu,
             cur_mem,
             lim_cpu,
             lim_mem,
             costs,
             logs
           ) do
        {:ok, result, next_cpu, next_mem, next_logs} ->
          ureturn(result, stack, next_cpu, next_mem, @slippage, cfg, next_logs)

        {:error, _} = err ->
          err
      end
    end
  end

  defp uapply(
         {:v_builtin, :un_constr_data, _applied, 0, 1, []},
         {:con, :data, {:constr, tag, fields}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      42,
      {:con, {:pair, :integer, {:list, :data}}, {tag, fields}},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :un_map_data, _applied, 0, 1, []},
         {:con, :data, {:map, pairs}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      43,
      {:con, {:list, {:pair, :data, :data}}, pairs},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :un_list_data, _applied, 0, 1, []},
         {:con, :data, {:list, items}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(44, {:con, {:list, :data}, items}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :un_i_data, _applied, 0, 1, []},
         {:con, :data, {:i, n}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(45, {:con, :integer, n}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :un_b_data, _applied, 0, 1, []},
         {:con, :data, {:b, bs}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(46, {:con, :bytestring, bs}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :head_list, _applied, 0, 1, []},
         {:con, {:list, elem_type}, [hd | _]},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(33, {:con, elem_type, hd}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :tail_list, _applied, 0, 1, []},
         {:con, {:list, elem_type}, [_ | tl]},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(34, {:con, {:list, elem_type}, tl}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :null_list, _applied, 0, 1, []},
         {:con, {:list, _t}, items},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      35,
      if(items == [], do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :fst_pair, _applied, 0, 1, []},
         {:con, {:pair, t1, _t2}, {v1, _v2}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(29, {:con, t1, v1}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :snd_pair, _applied, 0, 1, []},
         {:con, {:pair, _t1, t2}, {_v1, v2}},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(30, {:con, t2, v2}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb2, :if_then_else, {:con, :bool, cond_val}, t_branch},
         f_branch,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      26,
      if(cond_val, do: t_branch, else: f_branch),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb2, :choose_list, {:con, {:list, _t}, items}, empty_branch},
         cons_branch,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      31,
      if(items == [], do: empty_branch, else: cons_branch),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :choose_unit, {:con, :unit, :unit}},
         val,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(27, val, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :mk_cons, {:con, item_type, item_val}},
         {:con, {:list, list_type}, items},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when item_type == list_type do
    uapply_spend_const(
      32,
      {:con, {:list, list_type}, [item_val | items]},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :choose_data, _applied, 0, 1,
          [i_b, list_b, map_b, constr_b, {:con, :data, d}]},
         b_b,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    chosen =
      case d do
        {:constr, _, _} -> constr_b
        {:map, _} -> map_b
        {:list, _} -> list_b
        {:i, _} -> i_b
        {:b, _} -> b_b
      end

    uapply_spend_const(36, chosen, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :constr_data, {:con, :integer, tag}},
         {:con, {:list, :data}, fields},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when is_integer(tag) and tag >= 0 and tag < 576_460_752_303_423_488 do
    uapply_spend_const(
      37,
      {:con, :data, {:constr, tag, fields}},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :map_data, _applied, 0, 1, []},
         {:con, {:list, {:pair, :data, :data}}, pairs},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(38, {:con, :data, {:map, pairs}}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :list_data, _applied, 0, 1, []},
         {:con, {:list, :data}, items},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(39, {:con, :data, {:list, items}}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :i_data, _applied, 0, 1, []},
         {:con, :integer, n},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when is_integer(n) do
    uapply_spend_const(40, {:con, :data, {:i, n}}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :b_data, _applied, 0, 1, []},
         {:con, :bytestring, bs},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(41, {:con, :data, {:b, bs}}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :mk_pair_data, {:con, :data, d1}},
         {:con, :data, d2},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(
      48,
      {:con, {:pair, :data, :data}, {d1, d2}},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:v_builtin, :mk_nil_data, _applied, 0, 1, []},
         {:con, :unit, :unit},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(49, @con_nil_data, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :mk_nil_pair_data, _applied, 0, 1, []},
         {:con, :unit, :unit},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(50, @con_nil_pair_data, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, :length_of_byte_string, _applied, 0, 1, []},
         {:con, :bytestring, bs},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    uapply_spend_const(13, {:con, :integer, byte_size(bs)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :equals_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 7)

    uapply_spend_vals(
      bc,
      bm,
      if(a == b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :less_than_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 8)

    uapply_spend_vals(
      bc,
      bm,
      if(a < b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :less_than_equals_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 9)

    uapply_spend_vals(
      bc,
      bm,
      if(a <= b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :add_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
              a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
              b < 288_230_376_151_711_744 do
    {bc, bm} = elem(i1c, 0)
    uapply_spend_vals(bc, bm, {:con, :integer, a + b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :subtract_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
              a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
              b < 288_230_376_151_711_744 do
    {bc, bm} = elem(i1c, 1)
    uapply_spend_vals(bc, bm, {:con, :integer, a - b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :multiply_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and a > -536_870_912 and a < 536_870_912 and
              b > -536_870_912 and b < 536_870_912 do
    {bc, bm} = elem(i1c, 2)
    uapply_spend_vals(bc, bm, {:con, :integer, a * b}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :divide_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 3)
    q = div(a, b)
    r = rem(a, b)
    res = if r != 0 and bxor(a, b) < 0, do: q - 1, else: q
    uapply_spend_vals(bc, bm, {:con, :integer, res}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :quotient_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 4)
    uapply_spend_vals(bc, bm, {:con, :integer, div(a, b)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :remainder_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 5)
    uapply_spend_vals(bc, bm, {:con, :integer, rem(a, b)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :mod_integer, {:con, :integer, a}},
         {:con, :integer, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, _bt, i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(a) and is_integer(b) and b != 0 and a > -576_460_752_303_423_488 and
              a < 576_460_752_303_423_488 and b > -576_460_752_303_423_488 and
              b < 576_460_752_303_423_488 do
    {bc, bm} = elem(i1c, 6)
    r = rem(a, b)
    res = if r != 0 and bxor(a, b) < 0, do: r + b, else: r
    uapply_spend_vals(bc, bm, {:con, :integer, res}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :equals_byte_string, {:con, :bytestring, a}},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:lin_diag, cc, ci, cs}, {:const, bm}} = elem(bt, 15)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1
    b_cpu = if sa == sb, do: ci + cs * sa, else: cc

    uapply_spend_vals(
      b_cpu,
      bm,
      if(a == b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :less_than_byte_string, {:con, :bytestring, a}},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 16)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * min(sa, sb),
      bm,
      if(a < b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :less_than_equals_byte_string, {:con, :bytestring, a}},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 17)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * min(sa, sb),
      bm,
      if(a <= b, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :append_byte_string, {:con, :bytestring, a}},
         {:con, :bytestring, b},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when byte_size(a) <= @max_cbytestring_bytes and byte_size(b) <= @max_cbytestring_bytes do
    {{:added, ci, cs}, {:added, mi, ms}} = elem(bt, 10)
    sa = if a == <<>>, do: 1, else: bsr(byte_size(a) - 1, 3) + 1
    sb = if b == <<>>, do: 1, else: bsr(byte_size(b) - 1, 3) + 1
    s = sa + sb

    uapply_spend_vals(
      ci + cs * s,
      mi + ms * s,
      {:con, :bytestring, a <> b},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :cons_byte_string, {:con, :integer, n}},
         {:con, :bytestring, bs},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       )
       when is_integer(n) and n >= 0 and n <= 255 and byte_size(bs) <= @max_cbytestring_bytes do
    {{:lin_y, ci, cs}, {:added, mi, ms}} = elem(bt, 11)
    sb = if bs == <<>>, do: 1, else: bsr(byte_size(bs) - 1, 3) + 1

    uapply_spend_vals(
      ci + cs * sb,
      mi + ms * (1 + sb),
      {:con, :bytestring, <<n::8, bs::binary>>},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(
         {:vb1, :index_byte_string, {:con, :bytestring, bs}},
         {:con, :integer, i},
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when is_integer(i) and i >= 0 and i < byte_size(bs) and
              byte_size(bs) <= @max_cbytestring_bytes do
    uapply_spend_const(14, {:con, :integer, :binary.at(bs, i)}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:vb1, :equals_data, {:con, :data, d1}},
         {:con, :data, d2},
         stack,
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _sac, _sam, _slc, _slm, _sc, _sm, _costs, bt, _i1c, _cbt, _coc} = cfg,
         logs
       ) do
    {{:min_size, ci, cs}, {:const, bm}} = elem(bt, 47)
    sz = min(Plutus.Data.size(d1), Plutus.Data.size(d2))

    uapply_spend_vals(
      ci + cs * sz,
      bm,
      if(d1 == d2, do: @con_true, else: @con_false),
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply({:vb1, name, a1}, arg, stack, s_cpu, s_mem, u, cfg, logs) do
    uapply_builtin_args(name, [a1, arg], stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply({:vb2, name, a1, a2}, arg, stack, s_cpu, s_mem, u, cfg, logs) do
    uapply_builtin_args(name, [a1, a2, arg], stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, name, _applied, 0, 1, rev_args},
         arg,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    args =
      case rev_args do
        [] -> [arg]
        [a] -> [a, arg]
        [b, a] -> [a, b, arg]
        _ -> :lists.reverse([arg | rev_args])
      end

    uapply_builtin_args(name, args, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply({:vb1_3, name, a1}, arg, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:vb2, name, a1, arg}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, name, _applied, 0, 2, []},
         arg,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ureturn({:vb1, name, arg}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, name, _applied, 0, 3, []},
         arg,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       ) do
    ureturn({:vb1_3, name, arg}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp uapply(
         {:v_builtin, name, applied, 0, arity, rev_args},
         arg,
         stack,
         s_cpu,
         s_mem,
         u,
         cfg,
         logs
       )
       when arity > 1 do
    ureturn(
      {:v_builtin, name, applied, 0, arity - 1, [arg | rev_args]},
      stack,
      s_cpu,
      s_mem,
      u,
      cfg,
      logs
    )
  end

  defp uapply(_, _arg, _stack, _s_cpu, _s_mem, _u, _cfg, _logs) do
    {:error, :non_function_application}
  end

  defp uapply_builtin_args(
         name,
         args,
         stack,
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _sac, _sam, _slc, _slm, sc, sm, costs, _bt, _i1c, _cbt, _coc} = cfg,
         logs
       ) do
    steps = @slippage - u
    cur_cpu = s_cpu + steps * sc
    cur_mem = s_mem + steps * sm

    if cur_cpu > lim_cpu or cur_mem > lim_mem do
      {:error, :out_of_budget}
    else
      case Builtins.apply_builtin_spent(
             name,
             args,
             cur_cpu,
             cur_mem,
             lim_cpu,
             lim_mem,
             costs,
             logs
           ) do
        {:ok, result, next_cpu, next_mem, next_logs} ->
          ureturn(result, stack, next_cpu, next_mem, @slippage, cfg, next_logs)

        {:error, _} = err ->
          err
      end
    end
  end

  defp compute(
         {:var, idx},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.var_cpu
    u_mem = u_mem + costs.var_mem

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        return_val(
          lookup_var(idx, env),
          stack,
          next_cpu,
          next_mem,
          lim_cpu,
          lim_mem,
          0,
          0,
          0,
          costs,
          logs
        )
      end
    else
      return_val(
        lookup_var(idx, env),
        stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:lam, body},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.lam_cpu
    u_mem = u_mem + costs.lam_mem

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        return_val(
          {:v_lam, body, env},
          stack,
          next_cpu,
          next_mem,
          lim_cpu,
          lim_mem,
          0,
          0,
          0,
          costs,
          logs
        )
      end
    else
      return_val(
        {:v_lam, body, env},
        stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:apply, fun, arg},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.apply_cpu
    u_mem = u_mem + costs.apply_mem
    next_stack = [{:arg_term, env, arg} | stack]

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        compute(fun, env, next_stack, next_cpu, next_mem, lim_cpu, lim_mem, 0, 0, 0, costs, logs)
      end
    else
      compute(
        fun,
        env,
        next_stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:delay, body},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.delay_cpu
    u_mem = u_mem + costs.delay_mem

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        return_val(
          {:v_delay, body, env},
          stack,
          next_cpu,
          next_mem,
          lim_cpu,
          lim_mem,
          0,
          0,
          0,
          costs,
          logs
        )
      end
    else
      return_val(
        {:v_delay, body, env},
        stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:force, body},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.force_cpu
    u_mem = u_mem + costs.force_mem
    next_stack = [:force | stack]

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        compute(body, env, next_stack, next_cpu, next_mem, lim_cpu, lim_mem, 0, 0, 0, costs, logs)
      end
    else
      compute(
        body,
        env,
        next_stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:con, _, _} = con,
         _env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.const_cpu
    u_mem = u_mem + costs.const_mem

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        return_val(con, stack, next_cpu, next_mem, lim_cpu, lim_mem, 0, 0, 0, costs, logs)
      end
    else
      return_val(con, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute(
         {:builtin, name},
         _env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.builtin_cpu
    u_mem = u_mem + costs.builtin_mem
    val = initial_builtin_value(name)

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        return_val(val, stack, next_cpu, next_mem, lim_cpu, lim_mem, 0, 0, 0, costs, logs)
      end
    else
      return_val(val, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute(
         {:constr, tag, fields},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.constr_cpu
    u_mem = u_mem + costs.constr_mem

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        compute_constr(
          tag,
          fields,
          env,
          stack,
          next_cpu,
          next_mem,
          lim_cpu,
          lim_mem,
          0,
          0,
          0,
          costs,
          logs
        )
      end
    else
      compute_constr(
        tag,
        fields,
        env,
        stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         {:case, scrut, branches},
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.case_cpu
    u_mem = u_mem + costs.case_mem
    next_stack = [{:cases, env, branches} | stack]

    if u_cnt >= @slippage do
      next_cpu = s_cpu + u_cpu
      next_mem = s_mem + u_mem

      if next_cpu > lim_cpu or next_mem > lim_mem do
        {:error, :out_of_budget}
      else
        compute(
          scrut,
          env,
          next_stack,
          next_cpu,
          next_mem,
          lim_cpu,
          lim_mem,
          0,
          0,
          0,
          costs,
          logs
        )
      end
    else
      compute(
        scrut,
        env,
        next_stack,
        s_cpu,
        s_mem,
        lim_cpu,
        lim_mem,
        u_cnt,
        u_cpu,
        u_mem,
        costs,
        logs
      )
    end
  end

  defp compute(
         :error,
         _env,
         _stack,
         _s_cpu,
         _s_mem,
         _lc,
         _lm,
         _u_cnt,
         _u_cpu,
         _u_mem,
         _costs,
         _logs
       ) do
    {:error, :explicit_error}
  end

  defp compute_constr(
         tag,
         [],
         _env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    return_val(
      {:v_constr, tag, []},
      stack,
      s_cpu,
      s_mem,
      lim_cpu,
      lim_mem,
      u_cnt,
      u_cpu,
      u_mem,
      costs,
      logs
    )
  end

  defp compute_constr(
         tag,
         [first | rest],
         env,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    next_stack = [{:constr, env, tag, rest, []} | stack]

    compute(
      first,
      env,
      next_stack,
      s_cpu,
      s_mem,
      lim_cpu,
      lim_mem,
      u_cnt,
      u_cpu,
      u_mem,
      costs,
      logs
    )
  end

  defp return_val(val, [], s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, _costs, logs) do
    if u_cnt > 0 do
      final_cpu = s_cpu + u_cpu
      final_mem = s_mem + u_mem

      if final_cpu > lim_cpu or final_mem > lim_mem do
        {:error, :out_of_budget}
      else
        {:ok, val, final_cpu, final_mem, logs}
      end
    else
      {:ok, val, s_cpu, s_mem, logs}
    end
  end

  defp return_val(
         val,
         [{:arg_term, arg_env, arg_term} | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    compute(
      arg_term,
      arg_env,
      [{:fun_val, val} | stack],
      s_cpu,
      s_mem,
      lim_cpu,
      lim_mem,
      u_cnt,
      u_cpu,
      u_mem,
      costs,
      logs
    )
  end

  defp return_val(
         arg,
         [{:fun_val, fun} | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    apply_val(fun, arg, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(
         fun,
         [{:arg_val, arg} | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    apply_val(fun, arg, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(
         val,
         [:force | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    force_val(val, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(
         val,
         [{:constr, env, tag, rest_terms, rev_vals} | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    next_rev = [val | rev_vals]

    case rest_terms do
      [next | more] ->
        compute(
          next,
          env,
          [{:constr, env, tag, more, next_rev} | stack],
          s_cpu,
          s_mem,
          lim_cpu,
          lim_mem,
          u_cnt,
          u_cpu,
          u_mem,
          costs,
          logs
        )

      [] ->
        return_val(
          {:v_constr, tag, :lists.reverse(next_rev)},
          stack,
          s_cpu,
          s_mem,
          lim_cpu,
          lim_mem,
          u_cnt,
          u_cpu,
          u_mem,
          costs,
          logs
        )
    end
  end

  defp return_val(
         val,
         [{:cases, env, branches} | stack],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    case val do
      {:v_constr, tag, fields} ->
        if tag < tuple_size(branches) do
          branch = elem(branches, tag)
          next_stack = push_arg_values(fields, stack)

          compute(
            branch,
            env,
            next_stack,
            s_cpu,
            s_mem,
            lim_cpu,
            lim_mem,
            u_cnt,
            u_cpu,
            u_mem,
            costs,
            logs
          )
        else
          {:error, :missing_case_branch}
        end

      {:con, _, _} = con when costs.case_on_constants ->
        case constant_as_tag_fields(con, costs.case_on_data) do
          {:ok, tag, max_branches, fields} ->
            if tuple_size(branches) <= max_branches and tag < tuple_size(branches) do
              branch = elem(branches, tag)
              next_stack = push_arg_values(fields, stack)

              compute(
                branch,
                env,
                next_stack,
                s_cpu,
                s_mem,
                lim_cpu,
                lim_mem,
                u_cnt,
                u_cpu,
                u_mem,
                costs,
                logs
              )
            else
              {:error, :missing_case_branch}
            end

          {:error, _} = err ->
            err
        end

      _ ->
        {:error, :non_constr_scrutinized}
    end
  end

  defp force_val(
         {:v_delay, body, env},
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    compute(body, env, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp force_val(
         {:v_builtin, name, applied, needed, arity, rev_args},
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       )
       when needed > 0 do
    next = {:v_builtin, name, applied + 1, needed - 1, arity, rev_args}
    return_val(next, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp force_val(_, _stack, _s_cpu, _s_mem, _lc, _lm, _u_cnt, _u_cpu, _u_mem, _costs, _logs) do
    {:error, :non_polymorphic_instantiation}
  end

  defp apply_val(
         {:v_lam, body, env},
         arg,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       ) do
    compute(
      body,
      push_env(arg, env),
      stack,
      s_cpu,
      s_mem,
      lim_cpu,
      lim_mem,
      u_cnt,
      u_cpu,
      u_mem,
      costs,
      logs
    )
  end

  defp apply_val(
         {:v_builtin, name, applied, 0, arity, rev_args},
         arg,
         stack,
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       )
       when arity > 0 do
    next_rev = [arg | rev_args]

    if arity == 1 do
      cur_cpu = s_cpu + u_cpu
      cur_mem = s_mem + u_mem

      if u_cnt > 0 and (cur_cpu > lim_cpu or cur_mem > lim_mem) do
        {:error, :out_of_budget}
      else
        args =
          case next_rev do
            [a] -> [a]
            [b, a] -> [a, b]
            [c, b, a] -> [a, b, c]
            _ -> :lists.reverse(next_rev)
          end

        case Builtins.apply_builtin_spent(
               name,
               args,
               cur_cpu,
               cur_mem,
               lim_cpu,
               lim_mem,
               costs,
               logs
             ) do
          {:ok, result, next_cpu, next_mem, next_logs} ->
            return_val(
              result,
              stack,
              next_cpu,
              next_mem,
              lim_cpu,
              lim_mem,
              0,
              0,
              0,
              costs,
              next_logs
            )

          {:error, _} = err ->
            err
        end
      end
    else
      next = {:v_builtin, name, applied, 0, arity - 1, next_rev}
      return_val(next, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp apply_val(_, _arg, _stack, _s_cpu, _s_mem, _lc, _lm, _u_cnt, _u_cpu, _u_mem, _costs, _logs) do
    {:error, :non_function_application}
  end

  defp constant_as_tag_fields({:con, :unit, :unit}, _case_on_data), do: {:ok, 0, 1, []}
  defp constant_as_tag_fields({:con, :bool, false}, _case_on_data), do: {:ok, 0, 2, []}
  defp constant_as_tag_fields({:con, :bool, true}, _case_on_data), do: {:ok, 1, 2, []}

  defp constant_as_tag_fields({:con, :integer, n}, _case_on_data) do
    if n >= 0 and n <= @max_usize do
      {:ok, n, @max_usize, []}
    else
      {:error, :integer_case_out_of_bounds}
    end
  end

  defp constant_as_tag_fields({:con, {:list, _elem_type}, []}, _case_on_data),
    do: {:ok, 1, 2, []}

  defp constant_as_tag_fields({:con, {:list, elem_type}, [hd | tl]}, _case_on_data) do
    {:ok, 0, 2, [{:con, elem_type, hd}, {:con, {:list, elem_type}, tl}]}
  end

  defp constant_as_tag_fields({:con, {:pair, t1, t2}, {v1, v2}}, _case_on_data) do
    {:ok, 0, 1, [{:con, t1, v1}, {:con, t2, v2}]}
  end

  defp constant_as_tag_fields({:con, :data, {:constr, tag, fields}}, true) do
    if tag >= 0 and tag <= @max_usize do
      {:ok, tag, @max_usize, [{:con, {:list, :data}, fields}]}
    else
      {:error, :data_case_out_of_bounds}
    end
  end

  defp constant_as_tag_fields(_, _), do: {:error, :non_constr_scrutinized}

  defp upush_arg_values([], stack), do: stack

  defp upush_arg_values([h | t], stack) do
    {:arg_val, h, upush_arg_values(t, stack)}
  end

  defp push_arg_values([], stack), do: stack

  defp push_arg_values([h | t], stack) do
    [{:arg_val, h} | push_arg_values(t, stack)]
  end

  defp arr_lookup(o, chunks) do
    ci = bsr(o, 4)

    if ci < tuple_size(chunks) do
      elem(elem(chunks, ci), band(o, 15))
    else
      throw(:__open_term__)
    end
  end

  defp fast_lookup(1, [v | _]), do: v
  defp fast_lookup(2, [_, v | _]), do: v
  defp fast_lookup(3, [_, _, v | _]), do: v
  defp fast_lookup(4, [_, _, _, v | _]), do: v
  defp fast_lookup(idx, env), do: lookup_var(idx, env)

  defp lookup_var(1, [v | _]), do: v
  defp lookup_var(2, [_, v | _]), do: v
  defp lookup_var(3, [_, _, v | _]), do: v
  defp lookup_var(4, [_, _, _, v | _]), do: v
  defp lookup_var(5, [_, _, _, _, v | _]), do: v
  defp lookup_var(6, [_, _, _, _, _, v | _]), do: v
  defp lookup_var(7, [_, _, _, _, _, _, v | _]), do: v
  defp lookup_var(8, [_, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(9, [_, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(10, [_, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(11, [_, _, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(12, [_, _, _, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(13, [_, _, _, _, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(14, [_, _, _, _, _, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(15, [_, _, _, _, _, _, _, _, _, _, _, _, _, _, v | _]), do: v
  defp lookup_var(16, [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, v | _]), do: v

  defp lookup_var(idx, {:arr, chunks}) when idx >= 1, do: arr_lookup(idx - 1, chunks)
  defp lookup_var(idx, [_ | {:arr, chunks}]) when idx > 1, do: arr_lookup(idx - 2, chunks)
  defp lookup_var(idx, [_, _ | {:arr, chunks}]) when idx > 2, do: arr_lookup(idx - 3, chunks)
  defp lookup_var(idx, [_, _, _ | {:arr, chunks}]) when idx > 3, do: arr_lookup(idx - 4, chunks)

  defp lookup_var(idx, [_, _, _, _ | {:arr, chunks}]) when idx > 4,
    do: arr_lookup(idx - 5, chunks)

  defp lookup_var(idx, [_, _, _, _, _ | {:arr, chunks}]) when idx > 5,
    do: arr_lookup(idx - 6, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _ | {:arr, chunks}]) when idx > 6,
    do: arr_lookup(idx - 7, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 7,
    do: arr_lookup(idx - 8, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 8,
    do: arr_lookup(idx - 9, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 9,
    do: arr_lookup(idx - 10, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 10,
    do: arr_lookup(idx - 11, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 11,
    do: arr_lookup(idx - 12, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 12,
    do: arr_lookup(idx - 13, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _, _, _, _ | {:arr, chunks}]) when idx > 13,
    do: arr_lookup(idx - 14, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _, _, _, _, _ | {:arr, chunks}])
       when idx > 14,
       do: arr_lookup(idx - 15, chunks)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _ | {:arr, chunks}])
       when idx > 15,
       do: arr_lookup(idx - 16, chunks)

  defp lookup_var(idx, {:ral, ral}) when idx >= 1,
    do: ral_lookup_chunk(bsr(idx - 1, 4), band(idx - 1, 15), ral)

  defp lookup_var(idx, [_ | rest]) when idx > 1, do: lookup_var_ral(idx - 1, rest)
  defp lookup_var(_, _), do: throw(:__open_term__)

  defp lookup_var_ral(1, [v | _]), do: v

  defp lookup_var_ral(idx, {:ral, ral}) when idx >= 1,
    do: ral_lookup_chunk(bsr(idx - 1, 4), band(idx - 1, 15), ral)

  defp lookup_var_ral(idx, [_ | rest]) when idx > 1, do: lookup_var_ral(idx - 1, rest)
  defp lookup_var_ral(_, _), do: throw(:__open_term__)

  defp pack_chunk(chunk, []), do: {:arr, {chunk}}

  defp pack_chunk(chunk, {:arr, chunks}) when tuple_size(chunks) < 32 do
    {:arr, :erlang.insert_element(1, chunks, chunk)}
  end

  defp pack_chunk(chunk, {:arr, chunks}) do
    {:ral, ral_cons(chunk, arr_to_ral(chunks, tuple_size(chunks) - 1, []))}
  end

  defp pack_chunk(chunk, {:ral, ral}) do
    {:ral, ral_cons(chunk, ral)}
  end

  defp push_env(arg, [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o | tail]) do
    pack_chunk({arg, a, b, c, d, e, f, g, h, i, j, k, l, m, n, o}, tail)
  end

  defp push_env(arg, env), do: [arg | env]

  defp push_env2(a1, a2, [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o | tail]) do
    [a2 | pack_chunk({a1, a, b, c, d, e, f, g, h, i, j, k, l, m, n, o}, tail)]
  end

  defp push_env2(a1, a2, [a, b, c, d, e, f, g, h, i, j, k, l, m, n | tail])
       when tail == [] or is_tuple(tail) do
    pack_chunk({a2, a1, a, b, c, d, e, f, g, h, i, j, k, l, m, n}, tail)
  end

  defp push_env2(a1, a2, env), do: [a2, a1 | env]

  defp arr_to_ral(_chunks, -1, acc), do: acc

  defp arr_to_ral(chunks, i, acc) do
    arr_to_ral(chunks, i - 1, ral_cons(elem(chunks, i), acc))
  end

  defp ral_cons(chunk, [{w, t1}, {w, t2} | rest]) do
    [{1 + 2 * w, {chunk, t1, t2}} | rest]
  end

  defp ral_cons(chunk, ral) do
    [{1, chunk} | ral]
  end

  defp ral_lookup_chunk(ci, ei, [{w, tree} | rest]) do
    if ci < w do
      elem(ral_lookup_tree(w, ci, tree), ei)
    else
      ral_lookup_chunk(ci - w, ei, rest)
    end
  end

  defp ral_lookup_chunk(_, _, _), do: throw(:__open_term__)

  defp ral_lookup_tree(1, 0, chunk), do: chunk
  defp ral_lookup_tree(_w, 0, {chunk, _left, _right}), do: chunk
  defp ral_lookup_tree(3, 1, {_c, left, _right}), do: left
  defp ral_lookup_tree(3, 2, {_c, _left, right}), do: right
  defp ral_lookup_tree(7, 1, {_c, {lc, _ll, _lr}, _r}), do: lc
  defp ral_lookup_tree(7, 2, {_c, {_lc, ll, _lr}, _r}), do: ll
  defp ral_lookup_tree(7, 3, {_c, {_lc, _ll, lr}, _r}), do: lr
  defp ral_lookup_tree(7, 4, {_c, _l, {rc, _rl, _rr}}), do: rc
  defp ral_lookup_tree(7, 5, {_c, _l, {_rc, rl, _rr}}), do: rl
  defp ral_lookup_tree(7, 6, {_c, _l, {_rc, _rl, rr}}), do: rr

  defp ral_lookup_tree(w, ci, {_chunk, left, right}) do
    half = bsr(w, 1)

    if ci <= half do
      ral_lookup_tree(half, ci - 1, left)
    else
      ral_lookup_tree(half, ci - 1 - half, right)
    end
  end

  def discharge({:con, :bls12_381_g1_element, {_, _, _} = pt}) do
    {:con, :bls12_381_g1_element, Crypto.Pure.Bls12381.G1.serialize(pt)}
  end

  def discharge({:con, :bls12_381_g2_element, {{_, _}, {_, _}, {_, _}} = pt}) do
    {:con, :bls12_381_g2_element, Crypto.Pure.Bls12381.G2.serialize(pt)}
  end

  def discharge({:con, :bls12_381_ml_result, {{_, _, _}, {_, _, _}} = fp12}) do
    {:con, :bls12_381_ml_result, Crypto.Pure.Bls12381.Fp12.serialize(fp12)}
  end

  def discharge({:con, _, _} = con), do: con

  def discharge({:vb1, name, a1}) do
    base = apply_forces({:builtin, name}, BuiltinInfo.force_count(name))
    {:apply, base, discharge(a1)}
  end

  def discharge({:vb1_3, name, a1}) do
    base = apply_forces({:builtin, name}, BuiltinInfo.force_count(name))
    {:apply, base, discharge(a1)}
  end

  def discharge({:vb2, name, a1, a2}) do
    base = apply_forces({:builtin, name}, BuiltinInfo.force_count(name))
    {:apply, {:apply, base, discharge(a1)}, discharge(a2)}
  end

  def discharge({:v_builtin, name, forces_applied, _needed, _arity, rev_args}) do
    base = apply_forces({:builtin, name}, forces_applied)

    rev_args
    |> Enum.reverse()
    |> Enum.reduce(base, fn arg, acc -> {:apply, acc, discharge(arg)} end)
  end

  def discharge({:v_delay, body, env}) do
    {:delay, discharge_with_env(0, env, body)}
  end

  def discharge({:v_lam, body, env}) do
    {:lam, discharge_with_env(1, env, body)}
  end

  def discharge({:v_constr, tag, fields}) do
    {:constr, tag, Enum.map(fields, &discharge/1)}
  end

  defp apply_forces(term, 0), do: term
  defp apply_forces(term, n), do: apply_forces({:force, term}, n - 1)

  defp discharge_with_env(lam_cnt, env, {:var, idx}) do
    if lam_cnt >= idx do
      {:var, idx}
    else
      try do
        discharge(lookup_var(idx - lam_cnt, env))
      catch
        :__open_term__ -> {:var, idx}
      end
    end
  end

  defp discharge_with_env(lam_cnt, env, {:lam, body}) do
    {:lam, discharge_with_env(lam_cnt + 1, env, body)}
  end

  defp discharge_with_env(lam_cnt, env, {:apply, fun, arg}) do
    {:apply, discharge_with_env(lam_cnt, env, fun), discharge_with_env(lam_cnt, env, arg)}
  end

  defp discharge_with_env(lam_cnt, env, {:delay, body}) do
    {:delay, discharge_with_env(lam_cnt, env, body)}
  end

  defp discharge_with_env(lam_cnt, env, {:force, body}) do
    {:force, discharge_with_env(lam_cnt, env, body)}
  end

  defp discharge_with_env(lam_cnt, env, {:constr, tag, fields}) do
    {:constr, tag, Enum.map(fields, &discharge_with_env(lam_cnt, env, &1))}
  end

  defp discharge_with_env(lam_cnt, env, {:case, scrut, branches}) do
    new_branches =
      branches
      |> Tuple.to_list()
      |> Enum.map(&discharge_with_env(lam_cnt, env, &1))
      |> List.to_tuple()

    {:case, discharge_with_env(lam_cnt, env, scrut), new_branches}
  end

  defp discharge_with_env(_lam_cnt, _env, term), do: term
end
