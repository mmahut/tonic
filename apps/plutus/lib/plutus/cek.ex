defmodule Plutus.Cek do
  alias Plutus.{BuiltinInfo, Builtins}

  @slippage 200
  @max_usize 18_446_744_073_709_551_615

  def evaluate({:program, version, term}, costs, {init_cpu, init_mem}) do
    case evaluate_value(term, costs, {init_cpu, init_mem}) do
      {:ok, value, spent, logs} ->
        {:ok, {:program, version, discharge(value)}, spent, logs}

      {:error, _reason} = err ->
        err
    end
  end

  def evaluate_value(term, costs, {init_cpu, init_mem}) do
    cpu = init_cpu - costs.startup_cpu
    mem = init_mem - costs.startup_mem

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      res =
        if uniform_steps?(costs) do
          sc = costs.var_cpu
          sm = costs.var_mem
          ucompute(term, [], [], cpu, mem, @slippage, sc, sm, costs, [])
        else
          compute(term, [], [], cpu, mem, 0, 0, 0, costs, [])
        end

      case res do
        {:ok, value, rem_cpu, rem_mem, logs} ->
          {:ok, value, %{cpu: init_cpu - rem_cpu, mem: init_mem - rem_mem}, Enum.reverse(logs)}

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

  defp ucompute({:var, idx}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      case lookup_var(idx, env) do
        {:ok, val} -> ureturn(val, stack, cpu, mem, @slippage, sc, sm, costs, logs)
        :error -> {:error, :open_term}
      end
    end
  end

  defp ucompute({:var, idx}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    case lookup_var(idx, env) do
      {:ok, val} -> ureturn(val, stack, cpu, mem, u - 1, sc, sm, costs, logs)
      :error -> {:error, :open_term}
    end
  end

  defp ucompute({:apply, fun, arg}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ucompute(
        fun,
        env,
        [{:arg_term, env, arg} | stack],
        cpu,
        mem,
        @slippage,
        sc,
        sm,
        costs,
        logs
      )
    end
  end

  defp ucompute({:apply, fun, arg}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ucompute(fun, env, [{:arg_term, env, arg} | stack], cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:lam, body}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ureturn({:v_lam, body, env}, stack, cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:lam, body}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ureturn({:v_lam, body, env}, stack, cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:con, _, _} = con, _env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ureturn(con, stack, cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:con, _, _} = con, _env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ureturn(con, stack, cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:force, body}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ucompute(body, env, [:force | stack], cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:force, body}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ucompute(body, env, [:force | stack], cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:delay, body}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ureturn({:v_delay, body, env}, stack, cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:delay, body}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ureturn({:v_delay, body, env}, stack, cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:builtin, name}, _env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      val = {:v_builtin, name, 0, BuiltinInfo.force_count(name), BuiltinInfo.arity(name), []}
      ureturn(val, stack, cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:builtin, name}, _env, stack, cpu, mem, u, sc, sm, costs, logs) do
    val = {:v_builtin, name, 0, BuiltinInfo.force_count(name), BuiltinInfo.arity(name), []}
    ureturn(val, stack, cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:constr, tag, fields}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ucompute_constr(tag, fields, env, stack, cpu, mem, @slippage, sc, sm, costs, logs)
    end
  end

  defp ucompute({:constr, tag, fields}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ucompute_constr(tag, fields, env, stack, cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute({:case, scrut, branches}, env, stack, cpu, mem, 1, sc, sm, costs, logs) do
    cpu = cpu - @slippage * sc
    mem = mem - @slippage * sm

    if cpu < 0 or mem < 0 do
      {:error, :out_of_budget}
    else
      ucompute(
        scrut,
        env,
        [{:cases, env, branches} | stack],
        cpu,
        mem,
        @slippage,
        sc,
        sm,
        costs,
        logs
      )
    end
  end

  defp ucompute({:case, scrut, branches}, env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ucompute(scrut, env, [{:cases, env, branches} | stack], cpu, mem, u - 1, sc, sm, costs, logs)
  end

  defp ucompute(:error, _env, _stack, _cpu, _mem, _u, _sc, _sm, _costs, _logs) do
    {:error, :explicit_error}
  end

  defp ucompute_constr(tag, [], _env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ureturn({:v_constr, tag, []}, stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ucompute_constr(tag, [first | rest], env, stack, cpu, mem, u, sc, sm, costs, logs) do
    ucompute(
      first,
      env,
      [{:constr, env, tag, rest, []} | stack],
      cpu,
      mem,
      u,
      sc,
      sm,
      costs,
      logs
    )
  end

  defp ureturn(val, [], cpu, mem, u, sc, sm, _costs, logs) do
    steps = @slippage - u

    if steps > 0 do
      rem_cpu = cpu - steps * sc
      rem_mem = mem - steps * sm

      if rem_cpu < 0 or rem_mem < 0 do
        {:error, :out_of_budget}
      else
        {:ok, val, rem_cpu, rem_mem, logs}
      end
    else
      {:ok, val, cpu, mem, logs}
    end
  end

  defp ureturn(val, [{:arg_term, arg_env, arg_term} | stack], cpu, mem, u, sc, sm, costs, logs) do
    ucompute(arg_term, arg_env, [{:fun_val, val} | stack], cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn(arg, [{:fun_val, {:v_lam, body, env}} | stack], cpu, mem, u, sc, sm, costs, logs) do
    ucompute(body, push_env(arg, env), stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn(arg, [{:fun_val, fun} | stack], cpu, mem, u, sc, sm, costs, logs) do
    uapply(fun, arg, stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn({:v_lam, body, env}, [{:arg_val, arg} | stack], cpu, mem, u, sc, sm, costs, logs) do
    ucompute(body, push_env(arg, env), stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn(fun, [{:arg_val, arg} | stack], cpu, mem, u, sc, sm, costs, logs) do
    uapply(fun, arg, stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn({:v_delay, body, env}, [:force | stack], cpu, mem, u, sc, sm, costs, logs) do
    ucompute(body, env, stack, cpu, mem, u, sc, sm, costs, logs)
  end

  defp ureturn(
         {:v_builtin, name, applied, needed, arity, rev_args},
         [:force | stack],
         cpu,
         mem,
         u,
         sc,
         sm,
         costs,
         logs
       )
       when needed > 0 do
    ureturn(
      {:v_builtin, name, applied + 1, needed - 1, arity, rev_args},
      stack,
      cpu,
      mem,
      u,
      sc,
      sm,
      costs,
      logs
    )
  end

  defp ureturn(_val, [:force | _stack], _cpu, _mem, _u, _sc, _sm, _costs, _logs) do
    {:error, :non_polymorphic_instantiation}
  end

  defp ureturn(
         val,
         [{:constr, env, tag, rest_terms, rev_vals} | stack],
         cpu,
         mem,
         u,
         sc,
         sm,
         costs,
         logs
       ) do
    next_rev = [val | rev_vals]

    case rest_terms do
      [next | more] ->
        ucompute(
          next,
          env,
          [{:constr, env, tag, more, next_rev} | stack],
          cpu,
          mem,
          u,
          sc,
          sm,
          costs,
          logs
        )

      [] ->
        ureturn({:v_constr, tag, Enum.reverse(next_rev)}, stack, cpu, mem, u, sc, sm, costs, logs)
    end
  end

  defp ureturn(val, [{:cases, env, branches} | stack], cpu, mem, u, sc, sm, costs, logs) do
    case val do
      {:v_constr, tag, fields} ->
        if tag < tuple_size(branches) do
          branch = elem(branches, tag)
          ucompute(branch, env, push_arg_values(fields, stack), cpu, mem, u, sc, sm, costs, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, _, _} = con when costs.case_on_constants ->
        case constant_as_tag_fields(con, costs.case_on_data) do
          {:ok, tag, max_branches, fields} ->
            if tuple_size(branches) <= max_branches and tag < tuple_size(branches) do
              branch = elem(branches, tag)

              ucompute(
                branch,
                env,
                push_arg_values(fields, stack),
                cpu,
                mem,
                u,
                sc,
                sm,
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

  defp uapply(
         {:v_builtin, name, _applied, 0, 1, rev_args},
         arg,
         stack,
         cpu,
         mem,
         u,
         sc,
         sm,
         costs,
         logs
       ) do
    steps = @slippage - u
    rem_cpu = cpu - steps * sc
    rem_mem = mem - steps * sm

    if rem_cpu < 0 or rem_mem < 0 do
      {:error, :out_of_budget}
    else
      args =
        case rev_args do
          [] -> [arg]
          [a] -> [a, arg]
          [b, a] -> [a, b, arg]
          _ -> Enum.reverse([arg | rev_args])
        end

      case Builtins.apply_builtin(name, args, rem_cpu, rem_mem, costs, logs) do
        {:ok, result, next_cpu, next_mem, next_logs} ->
          ureturn(result, stack, next_cpu, next_mem, @slippage, sc, sm, costs, next_logs)

        {:error, _} = err ->
          err
      end
    end
  end

  defp uapply(
         {:v_builtin, name, applied, 0, arity, rev_args},
         arg,
         stack,
         cpu,
         mem,
         u,
         sc,
         sm,
         costs,
         logs
       )
       when arity > 1 do
    ureturn(
      {:v_builtin, name, applied, 0, arity - 1, [arg | rev_args]},
      stack,
      cpu,
      mem,
      u,
      sc,
      sm,
      costs,
      logs
    )
  end

  defp uapply(_, _arg, _stack, _cpu, _mem, _u, _sc, _sm, _costs, _logs) do
    {:error, :non_function_application}
  end

  defp compute({:var, idx}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.var_cpu
    u_mem = u_mem + costs.var_mem

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        case lookup_var(idx, env) do
          {:ok, val} -> return_val(val, stack, cpu, mem, 0, 0, 0, costs, logs)
          :error -> {:error, :open_term}
        end
      end
    else
      case lookup_var(idx, env) do
        {:ok, val} -> return_val(val, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
        :error -> {:error, :open_term}
      end
    end
  end

  defp compute({:lam, body}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.lam_cpu
    u_mem = u_mem + costs.lam_mem

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        return_val({:v_lam, body, env}, stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      return_val({:v_lam, body, env}, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:apply, fun, arg}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.apply_cpu
    u_mem = u_mem + costs.apply_mem
    next_stack = [{:arg_term, env, arg} | stack]

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        compute(fun, env, next_stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      compute(fun, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:delay, body}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.delay_cpu
    u_mem = u_mem + costs.delay_mem

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        return_val({:v_delay, body, env}, stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      return_val({:v_delay, body, env}, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:force, body}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.force_cpu
    u_mem = u_mem + costs.force_mem
    next_stack = [:force | stack]

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        compute(body, env, next_stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      compute(body, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:con, _, _} = con, _env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.const_cpu
    u_mem = u_mem + costs.const_mem

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        return_val(con, stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      return_val(con, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:builtin, name}, _env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.builtin_cpu
    u_mem = u_mem + costs.builtin_mem
    val = {:v_builtin, name, 0, BuiltinInfo.force_count(name), BuiltinInfo.arity(name), []}

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        return_val(val, stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      return_val(val, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:constr, tag, fields}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.constr_cpu
    u_mem = u_mem + costs.constr_mem

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        compute_constr(tag, fields, env, stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      compute_constr(tag, fields, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute({:case, scrut, branches}, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    u_cnt = u_cnt + 1
    u_cpu = u_cpu + costs.case_cpu
    u_mem = u_mem + costs.case_mem
    next_stack = [{:cases, env, branches} | stack]

    if u_cnt >= @slippage do
      cpu = cpu - u_cpu
      mem = mem - u_mem

      if cpu < 0 or mem < 0 do
        {:error, :out_of_budget}
      else
        compute(scrut, env, next_stack, cpu, mem, 0, 0, 0, costs, logs)
      end
    else
      compute(scrut, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp compute(:error, _env, _stack, _cpu, _mem, _u_cnt, _u_cpu, _u_mem, _costs, _logs) do
    {:error, :explicit_error}
  end

  defp compute_constr(tag, [], _env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    return_val({:v_constr, tag, []}, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp compute_constr(tag, [first | rest], env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    next_stack = [{:constr, env, tag, rest, []} | stack]
    compute(first, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(val, [], cpu, mem, u_cnt, u_cpu, u_mem, _costs, logs) do
    if u_cnt > 0 do
      rem_cpu = cpu - u_cpu
      rem_mem = mem - u_mem

      if rem_cpu < 0 or rem_mem < 0 do
        {:error, :out_of_budget}
      else
        {:ok, val, rem_cpu, rem_mem, logs}
      end
    else
      {:ok, val, cpu, mem, logs}
    end
  end

  defp return_val(
         val,
         [{:arg_term, arg_env, arg_term} | stack],
         cpu,
         mem,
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
      cpu,
      mem,
      u_cnt,
      u_cpu,
      u_mem,
      costs,
      logs
    )
  end

  defp return_val(arg, [{:fun_val, fun} | stack], cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    apply_val(fun, arg, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(fun, [{:arg_val, arg} | stack], cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    apply_val(fun, arg, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(val, [:force | stack], cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    force_val(val, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp return_val(
         val,
         [{:constr, env, tag, rest_terms, rev_vals} | stack],
         cpu,
         mem,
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
          cpu,
          mem,
          u_cnt,
          u_cpu,
          u_mem,
          costs,
          logs
        )

      [] ->
        return_val(
          {:v_constr, tag, Enum.reverse(next_rev)},
          stack,
          cpu,
          mem,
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
         cpu,
         mem,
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
          compute(branch, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, _, _} = con when costs.case_on_constants ->
        case constant_as_tag_fields(con, costs.case_on_data) do
          {:ok, tag, max_branches, fields} ->
            if tuple_size(branches) <= max_branches and tag < tuple_size(branches) do
              branch = elem(branches, tag)
              next_stack = push_arg_values(fields, stack)
              compute(branch, env, next_stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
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

  defp force_val({:v_delay, body, env}, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    compute(body, env, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp force_val(
         {:v_builtin, name, applied, needed, arity, rev_args},
         stack,
         cpu,
         mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       )
       when needed > 0 do
    next = {:v_builtin, name, applied + 1, needed - 1, arity, rev_args}
    return_val(next, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp force_val(_, _stack, _cpu, _mem, _u_cnt, _u_cpu, _u_mem, _costs, _logs) do
    {:error, :non_polymorphic_instantiation}
  end

  defp apply_val({:v_lam, body, env}, arg, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs) do
    compute(body, push_env(arg, env), stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
  end

  defp apply_val(
         {:v_builtin, name, applied, 0, arity, rev_args},
         arg,
         stack,
         cpu,
         mem,
         u_cnt,
         u_cpu,
         u_mem,
         costs,
         logs
       )
       when arity > 0 do
    next_rev = [arg | rev_args]

    if arity == 1 do
      rem_cpu = cpu - u_cpu
      rem_mem = mem - u_mem

      if u_cnt > 0 and (rem_cpu < 0 or rem_mem < 0) do
        {:error, :out_of_budget}
      else
        args =
          case next_rev do
            [a] -> [a]
            [b, a] -> [a, b]
            [c, b, a] -> [a, b, c]
            _ -> Enum.reverse(next_rev)
          end

        case Builtins.apply_builtin(name, args, rem_cpu, rem_mem, costs, logs) do
          {:ok, result, next_cpu, next_mem, next_logs} ->
            return_val(result, stack, next_cpu, next_mem, 0, 0, 0, costs, next_logs)

          {:error, _} = err ->
            err
        end
      end
    else
      next = {:v_builtin, name, applied, 0, arity - 1, next_rev}
      return_val(next, stack, cpu, mem, u_cnt, u_cpu, u_mem, costs, logs)
    end
  end

  defp apply_val(_, _arg, _stack, _cpu, _mem, _u_cnt, _u_cpu, _u_mem, _costs, _logs) do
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

  defp push_arg_values([], stack), do: stack

  defp push_arg_values([h | t], stack) do
    [{:arg_val, h} | push_arg_values(t, stack)]
  end

  defp lookup_var(1, [v | _]), do: {:ok, v}
  defp lookup_var(2, [_, v | _]), do: {:ok, v}
  defp lookup_var(3, [_, _, v | _]), do: {:ok, v}
  defp lookup_var(4, [_, _, _, v | _]), do: {:ok, v}
  defp lookup_var(5, [_, _, _, _, v | _]), do: {:ok, v}
  defp lookup_var(6, [_, _, _, _, _, v | _]), do: {:ok, v}
  defp lookup_var(7, [_, _, _, _, _, _, v | _]), do: {:ok, v}
  defp lookup_var(8, [_, _, _, _, _, _, _, v | _]), do: {:ok, v}

  defp lookup_var(idx, [_, _, _, _, _, _, _, _, {:env_ral, _depth, ral}]) when idx >= 9,
    do: ral_lookup(idx - 9, ral)

  defp lookup_var(idx, env) when idx > 8, do: lookup_var_slow(idx - 8, drop8(env))
  defp lookup_var(_, _), do: :error

  defp push_env(arg, [a, b, c, d, e, f, g, h, {:env_ral, depth, ral} | _]) do
    next_ral = ral_cons(h, ral)
    [arg, a, b, c, d, e, f, g, {:env_ral, depth + 1, next_ral}]
  end

  defp push_env(arg, [a, b, c, d, e, f, g, h]) do
    [arg, a, b, c, d, e, f, g, {:env_ral, 1, ral_cons(h, [])}]
  end

  defp push_env(arg, env), do: [arg | env]

  defp ral_cons(x, [{w, t1}, {w, t2} | rest]) do
    [{1 + 2 * w, {x, t1, t2}} | rest]
  end

  defp ral_cons(x, ral) do
    [{1, {:leaf, x}} | ral]
  end

  defp ral_lookup(i, [{w, tree} | rest]) do
    if i < w do
      ral_lookup_tree(w, i, tree)
    else
      ral_lookup(i - w, rest)
    end
  end

  defp ral_lookup(_, _), do: :error

  defp ral_lookup_tree(1, 0, {:leaf, x}), do: {:ok, x}

  defp ral_lookup_tree(w, i, {x, left, right}) do
    if i == 0 do
      {:ok, x}
    else
      half = div(w, 2)

      if i <= half do
        ral_lookup_tree(half, i - 1, left)
      else
        ral_lookup_tree(half, i - 1 - half, right)
      end
    end
  end

  defp drop8([_, _, _, _, _, _, _, _ | rest]), do: rest
  defp drop8(_), do: []

  defp lookup_var_slow(1, [v | _]), do: {:ok, v}
  defp lookup_var_slow(n, [_ | rest]) when n > 1, do: lookup_var_slow(n - 1, rest)
  defp lookup_var_slow(_, _), do: :error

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
      case lookup_var(idx - lam_cnt, env) do
        {:ok, val} -> discharge(val)
        :error -> {:var, idx}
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
