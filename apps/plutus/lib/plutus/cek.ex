defmodule Plutus.Cek do
  import Bitwise

  alias Plutus.{BuiltinInfo, Builtins}

  @slippage 200
  @max_usize 18_446_744_073_709_551_615

  @compile {:inline,
            initial_builtin_value: 1,
            forced_builtin_value: 1,
            forced2_builtin_value: 1,
            push_env: 2,
            ral_cons: 2}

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
  end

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
        if uniform_steps?(costs) do
          sc = costs.var_cpu
          sm = costs.var_mem
          cfg = {init_cpu, init_mem, @slippage * sc, @slippage * sm, sc, sm, costs}
          ucompute(term, [], [], s_cpu, s_mem, @slippage, cfg, [])
        else
          compute(term, [], [], s_cpu, s_mem, init_cpu, init_mem, 0, 0, 0, costs, [])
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

  defp ucompute(
         {:var, idx},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      case lookup_var(idx, env) do
        {:ok, val} -> ureturn(val, stack, next_cpu, next_mem, @slippage, cfg, logs)
        :error -> {:error, :open_term}
      end
    end
  end

  defp ucompute({:var, idx}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    case lookup_var(idx, env) do
      {:ok, val} -> ureturn(val, stack, s_cpu, s_mem, u - 1, cfg, logs)
      :error -> {:error, :open_term}
    end
  end

  defp ucompute(
         {:apply, fun, arg},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ucompute(
        fun,
        env,
        [{:arg_term, env, arg} | stack],
        next_cpu,
        next_mem,
        @slippage,
        cfg,
        logs
      )
    end
  end

  defp ucompute({:apply, fun, arg}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(fun, env, [{:arg_term, env, arg} | stack], s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:lam, body},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ureturn({:v_lam, body, env}, stack, next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:lam, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_lam, body, env}, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:con, _, _} = con,
         _env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ureturn(con, stack, next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:con, _, _} = con, _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(con, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:force, body},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ucompute(body, env, [:force | stack], next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:force, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, env, [:force | stack], s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:delay, body},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ureturn({:v_delay, body, env}, stack, next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:delay, body}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_delay, body, env}, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:builtin, name},
         _env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ureturn(initial_builtin_value(name), stack, next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:builtin, name}, _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn(initial_builtin_value(name), stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:constr, tag, fields},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ucompute_constr(tag, fields, env, stack, next_cpu, next_mem, @slippage, cfg, logs)
    end
  end

  defp ucompute({:constr, tag, fields}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute_constr(tag, fields, env, stack, s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(
         {:case, scrut, branches},
         env,
         stack,
         s_cpu,
         s_mem,
         1,
         {lim_cpu, lim_mem, slip_cpu, slip_mem, _sc, _sm, _costs} = cfg,
         logs
       ) do
    next_cpu = s_cpu + slip_cpu
    next_mem = s_mem + slip_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      ucompute(
        scrut,
        env,
        [{:cases, env, branches} | stack],
        next_cpu,
        next_mem,
        @slippage,
        cfg,
        logs
      )
    end
  end

  defp ucompute({:case, scrut, branches}, env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(scrut, env, [{:cases, env, branches} | stack], s_cpu, s_mem, u - 1, cfg, logs)
  end

  defp ucompute(:error, _env, _stack, _s_cpu, _s_mem, _u, _cfg, _logs) do
    {:error, :explicit_error}
  end

  defp ucompute_constr(tag, [], _env, stack, s_cpu, s_mem, u, cfg, logs) do
    ureturn({:v_constr, tag, []}, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ucompute_constr(tag, [first | rest], env, stack, s_cpu, s_mem, u, cfg, logs) do
    ucompute(first, env, [{:constr, env, tag, rest, []} | stack], s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(
         val,
         [],
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _slip_cpu, _slip_mem, sc, sm, _costs},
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

  defp ureturn(val, [{:arg_term, arg_env, arg_term} | stack], s_cpu, s_mem, u, cfg, logs) do
    ucompute(arg_term, arg_env, [{:fun_val, val} | stack], s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(arg, [{:fun_val, {:v_lam, body, env}} | stack], s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(arg, [{:fun_val, fun} | stack], s_cpu, s_mem, u, cfg, logs) do
    uapply(fun, arg, stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn({:v_lam, body, env}, [{:arg_val, arg} | stack], s_cpu, s_mem, u, cfg, logs) do
    ucompute(body, push_env(arg, env), stack, s_cpu, s_mem, u, cfg, logs)
  end

  defp ureturn(fun, [{:arg_val, arg} | stack], s_cpu, s_mem, u, cfg, logs) do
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

  defp ureturn(
         val,
         [{:constr, env, tag, rest_terms, rev_vals} | stack],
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
          [{:constr, env, tag, more, next_rev} | stack],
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
         [{:cases, env, branches} | stack],
         s_cpu,
         s_mem,
         u,
         {_lc, _lm, _slc, _slm, _sc, _sm, costs} = cfg,
         logs
       ) do
    case val do
      {:v_constr, tag, fields} ->
        if tag < tuple_size(branches) do
          branch = elem(branches, tag)
          ucompute(branch, env, push_arg_values(fields, stack), s_cpu, s_mem, u, cfg, logs)
        else
          {:error, :missing_case_branch}
        end

      {:con, _, _} = con when costs.case_on_constants ->
        case constant_as_tag_fields(con, costs.case_on_data) do
          {:ok, tag, max_branches, fields} ->
            if tuple_size(branches) <= max_branches and tag < tuple_size(branches) do
              branch = elem(branches, tag)
              ucompute(branch, env, push_arg_values(fields, stack), s_cpu, s_mem, u, cfg, logs)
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
         s_cpu,
         s_mem,
         u,
         {lim_cpu, lim_mem, _slip_cpu, _slip_mem, sc, sm, costs} = cfg,
         logs
       ) do
    steps = @slippage - u
    cur_cpu = s_cpu + steps * sc
    cur_mem = s_mem + steps * sm

    if cur_cpu > lim_cpu or cur_mem > lim_mem do
      {:error, :out_of_budget}
    else
      args =
        case rev_args do
          [] -> [arg]
          [a] -> [a, arg]
          [b, a] -> [a, b, arg]
          _ -> :lists.reverse([arg | rev_args])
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
          ureturn(result, stack, next_cpu, next_mem, @slippage, cfg, next_logs)

        {:error, _} = err ->
          err
      end
    end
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
        case lookup_var(idx, env) do
          {:ok, val} ->
            return_val(val, stack, next_cpu, next_mem, lim_cpu, lim_mem, 0, 0, 0, costs, logs)

          :error ->
            {:error, :open_term}
        end
      end
    else
      case lookup_var(idx, env) do
        {:ok, val} ->
          return_val(val, stack, s_cpu, s_mem, lim_cpu, lim_mem, u_cnt, u_cpu, u_mem, costs, logs)

        :error ->
          {:error, :open_term}
      end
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

  defp lookup_var(idx, {:ral, ral}) when idx >= 1, do: ral_lookup(idx - 1, ral)

  defp lookup_var(idx, [_, _, _, _, _, _, _, _ | rest]) when idx > 8,
    do: lookup_var_walk(idx - 8, rest)

  defp lookup_var(idx, [_ | rest]) when idx > 1, do: lookup_var_walk(idx - 1, rest)
  defp lookup_var(_, _), do: :error

  defp lookup_var_walk(1, [v | _]), do: {:ok, v}
  defp lookup_var_walk(n, [_ | rest]) when n > 1, do: lookup_var_walk(n - 1, rest)
  defp lookup_var_walk(n, {:ral, ral}) when n >= 1, do: ral_lookup(n - 1, ral)
  defp lookup_var_walk(_, _), do: :error

  defp push_env(arg, [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o | tail]) do
    chunk = {arg, a, b, c, d, e, f, g, h, i, j, k, l, m, n, o}

    case tail do
      [] -> {:ral, [{1, chunk}]}
      {:ral, ral} -> {:ral, ral_cons(chunk, ral)}
    end
  end

  defp push_env(arg, env), do: [arg | env]

  defp ral_cons(chunk, [{w, t1}, {w, t2} | rest]) do
    [{1 + 2 * w, {chunk, t1, t2}} | rest]
  end

  defp ral_cons(chunk, ral) do
    [{1, chunk} | ral]
  end

  defp ral_lookup(offset, ral) do
    ral_lookup_chunk(bsr(offset, 4), band(offset, 15), ral)
  end

  defp ral_lookup_chunk(ci, ei, [{w, tree} | rest]) do
    if ci < w do
      chunk = ral_lookup_tree(w, ci, tree)
      {:ok, elem(chunk, ei)}
    else
      ral_lookup_chunk(ci - w, ei, rest)
    end
  end

  defp ral_lookup_chunk(_, _, _), do: :error

  defp ral_lookup_tree(1, 0, chunk), do: chunk
  defp ral_lookup_tree(_w, 0, {chunk, _left, _right}), do: chunk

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
