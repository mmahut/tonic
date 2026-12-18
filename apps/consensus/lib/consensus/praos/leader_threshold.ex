defmodule Consensus.Praos.LeaderThreshold do
  @scale 10_000_000_000_000_000_000_000_000_000_000_000
  @eps 10_000_000_000
  @bound_x 3 * @scale
  @max_n 1000
  @cert_max Bitwise.bsl(1, 256)
  @cert_max_512 Bitwise.bsl(1, 512)
  @active_slot_log_1_20 -512_932_943_875_505_334_261_962_382_072_846

  @spec scale() :: pos_integer()
  def scale, do: @scale

  @spec cert_max() :: pos_integer()
  def cert_max, do: @cert_max

  @spec cert_max_512() :: pos_integer()
  def cert_max_512, do: @cert_max_512

  @spec fp_from_int(integer()) :: integer()
  def fp_from_int(n) when is_integer(n), do: n * @scale

  @spec fp_from_rational(integer(), pos_integer()) :: integer()
  def fp_from_rational(num, den) when is_integer(num) and is_integer(den) and den > 0 do
    Integer.floor_div(num * @scale, den)
  end

  @spec fp_mul(integer(), integer()) :: integer()
  def fp_mul(a, b) when is_integer(a) and is_integer(b) do
    Integer.floor_div(a * b, @scale)
  end

  @spec fp_div(integer(), integer()) :: integer()
  def fp_div(a, b) when is_integer(a) and is_integer(b) and b != 0 do
    if b > 0 do
      Integer.floor_div(a * @scale, b)
    else
      Integer.floor_div(-a * @scale, -b)
    end
  end

  @spec active_slot_log({pos_integer(), pos_integer()}) :: integer()
  def active_slot_log({1, 20}), do: @active_slot_log_1_20

  def active_slot_log({num, den})
      when is_integer(num) and is_integer(den) and num > 0 and den > 0 and num >= den do
    0
  end

  def active_slot_log({num, den})
      when is_integer(num) and is_integer(den) and num > 0 and num < den do
    one_minus_f = @scale - fp_from_rational(num, den)
    ln_fp(one_minus_f)
  end

  @spec check_leader_nat_value(
          non_neg_integer(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()}
        ) :: boolean()
  def check_leader_nat_value(cert_nat, stake_ratio, active_slot_coeff) do
    do_check_leader(cert_nat, @cert_max, stake_ratio, active_slot_coeff)
  end

  @spec check_leader_nat_value_512(
          non_neg_integer(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()}
        ) :: boolean()
  def check_leader_nat_value_512(cert_nat, stake_ratio, active_slot_coeff) do
    do_check_leader(cert_nat, @cert_max_512, stake_ratio, active_slot_coeff)
  end

  @spec evaluate(
          non_neg_integer(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()}
        ) ::
          {:below, integer(), non_neg_integer()}
          | {:above, integer(), non_neg_integer()}
          | {:max_reached, non_neg_integer()}
  def evaluate(cert_nat, stake_ratio, active_slot_coeff) do
    do_evaluate(cert_nat, @cert_max, stake_ratio, active_slot_coeff)
  end

  @spec evaluate_512(
          non_neg_integer(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()}
        ) ::
          {:below, integer(), non_neg_integer()}
          | {:above, integer(), non_neg_integer()}
          | {:max_reached, non_neg_integer()}
  def evaluate_512(cert_nat, stake_ratio, active_slot_coeff) do
    do_evaluate(cert_nat, @cert_max_512, stake_ratio, active_slot_coeff)
  end

  defp do_check_leader(_cert_nat, _cert_max, {_stake_num, _stake_den}, {f_num, f_den})
       when f_num >= f_den do
    true
  end

  defp do_check_leader(cert_nat, cert_max, {stake_num, stake_den}, active_slot_coeff)
       when is_integer(cert_nat) and cert_nat >= 0 and cert_nat < cert_max and
              is_integer(stake_num) and stake_num >= 0 and is_integer(stake_den) and stake_den > 0 do
    case do_evaluate(cert_nat, cert_max, {stake_num, stake_den}, active_slot_coeff) do
      {:below, _acc, _iters} -> true
      _ -> false
    end
  end

  defp do_evaluate(cert_nat, cert_max, {stake_num, stake_den}, active_slot_coeff) do
    sigma_fp = fp_from_rational(stake_num, stake_den)
    c = active_slot_log(active_slot_coeff)
    recip_q = fp_from_rational(cert_max, cert_max - cert_nat)
    x = -fp_mul(sigma_fp, c)
    taylor_exp_cmp(@bound_x, recip_q, x)
  end

  @spec taylor_exp_cmp(integer(), integer(), integer()) ::
          {:below, integer(), non_neg_integer()}
          | {:above, integer(), non_neg_integer()}
          | {:max_reached, non_neg_integer()}
  def taylor_exp_cmp(bound_x, cmp, x) do
    do_taylor_exp_cmp(@max_n, 0, x, @scale, @scale, bound_x, cmp, x)
  end

  defp do_taylor_exp_cmp(max_n, n, _err, _acc, _divisor, _bound_x, _cmp, _x) when max_n == n do
    {:max_reached, n}
  end

  defp do_taylor_exp_cmp(max_n, n, err, acc, divisor, bound_x, cmp, x) do
    acc_next = acc + err
    divisor_next = divisor + @scale
    err_next = fp_div(fp_mul(err, x), divisor_next)
    error_term = abs(fp_mul(err_next, bound_x))

    cond do
      cmp >= acc_next + error_term ->
        {:above, acc_next, n + 1}

      cmp < acc_next - error_term ->
        {:below, acc_next, n + 1}

      true ->
        do_taylor_exp_cmp(max_n, n + 1, err_next, acc_next, divisor_next, bound_x, cmp, x)
    end
  end

  @spec ln_fp(pos_integer()) :: integer()
  def ln_fp(x) when is_integer(x) and x > 0 do
    e = exp_fp(@scale)
    {lower, upper} = bound_e(e, x, fp_div(@scale, e), e, -1, 1)
    n = contract_e(e, x, lower, upper)
    y_pow = ipow_fp(e, n)
    x_rem = fp_div(x, y_pow) - @scale
    fp_from_int(n) + lncf(@max_n, x_rem)
  end

  @spec exp_fp(integer()) :: integer()
  def exp_fp(x) when is_integer(x) and x < 0 do
    fp_div(@scale, exp_fp(-x))
  end

  def exp_fp(x) when is_integer(x) do
    n = fp_ceiling(x)

    if n == 0 do
      @scale
    else
      x_scaled = fp_div(x, fp_from_int(n))
      x_exp = taylor_exp(@max_n, 1, x_scaled, @scale, @scale, @scale)
      ipow_fp(x_exp, n)
    end
  end

  defp fp_ceiling(x) do
    q = Integer.floor_div(x, @scale)
    if q * @scale < x, do: q + 1, else: q
  end

  defp taylor_exp(max_n, n, _x, _last_x, acc, _divisor) when max_n == n, do: acc

  defp taylor_exp(max_n, n, x, last_x, acc, divisor) do
    next_x = fp_div(fp_mul(last_x, x), divisor)

    if abs(next_x) < @eps do
      acc
    else
      taylor_exp(max_n, n + 1, x, next_x, acc + next_x, divisor + @scale)
    end
  end

  defp ipow_fp(x, n) when n < 0, do: fp_div(@scale, ipow_pos(x, -n))
  defp ipow_fp(x, n), do: ipow_pos(x, n)

  defp ipow_pos(_x, 0), do: @scale

  defp ipow_pos(x, n) when rem(n, 2) == 0 do
    y = ipow_pos(x, div(n, 2))
    fp_mul(y, y)
  end

  defp ipow_pos(x, n) do
    fp_mul(x, ipow_pos(x, n - 1))
  end

  defp bound_e(factor, x, x_lo, x_hi, l, u) do
    if x_lo <= x and x <= x_hi do
      {l, u}
    else
      bound_e(factor, x, fp_mul(x_lo, x_lo), fp_mul(x_hi, x_hi), 2 * l, 2 * u)
    end
  end

  defp contract_e(_factor, _x, l, u) when l + 1 == u, do: l

  defp contract_e(factor, x, l, u) do
    mid = l + Integer.floor_div(u - l, 2)
    x_mid = ipow_fp(factor, mid)

    if x < x_mid do
      contract_e(factor, x, l, mid)
    else
      contract_e(factor, x, mid, u)
    end
  end

  defp lncf(max_n, x) when x >= 0 do
    cf(max_n, 0, nil, @scale, 0, 0, @scale, x)
  end

  defp cf(max_n, n, last_val, a_nm2, b_nm2, a_nm1, b_nm1, x) do
    an =
      if n == 0 do
        x
      else
        k = div(n + 1, 2)
        fp_mul(fp_from_int(k * k), x)
      end

    bn = fp_from_int(n + 1)
    a_n = fp_mul(bn, a_nm1) + fp_mul(an, a_nm2)
    b_n = fp_mul(bn, b_nm1) + fp_mul(an, b_nm2)
    xn = fp_div(a_n, b_n)

    cond do
      max_n == n ->
        xn

      last_val != nil and abs(last_val - xn) < @eps ->
        xn

      true ->
        cf(max_n, n + 1, xn, a_nm1, b_nm1, a_n, b_n, x)
    end
  end
end
