defmodule Plutus.Builtins do
  import Bitwise

  alias Plutus.{BigInt, CostModel, Data, Value}

  @max_bytestring_output_length 8192
  @max_write_bits_input_length 4096
  @max_cbytestring_bytes 65_536
  @max_uint64 18_446_744_073_709_551_615
  @min_int64 -9_223_372_036_854_775_808
  @max_int64 9_223_372_036_854_775_807
  @cardano_max_bits 262_143
  @msm_max_bits 4095
  @exp_mod_max_bits 8191
  @bls12_381_scalar_order 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

  @popcount_table List.to_tuple(
                    for i <- 0..255 do
                      Enum.count(0..7, fn b -> band(bsr(i, b), 1) == 1 end)
                    end
                  )

  @ctz_table List.to_tuple(
               for i <- 0..255 do
                 if i == 0 do
                   8
                 else
                   Enum.find(0..7, fn b -> band(bsr(i, b), 1) == 1 end)
                 end
               end
             )

  def apply_builtin(name, args, rem_cpu, rem_mem, costs, logs) do
    case dispatch(name, args, 0, 0, rem_cpu, rem_mem, costs, logs) do
      {:ok, val, spent_cpu, spent_mem, next_logs} ->
        {:ok, val, rem_cpu - spent_cpu, rem_mem - spent_mem, next_logs}

      {:error, _reason} = err ->
        err
    end
  end

  def apply_builtin_spent(name, args, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    dispatch(name, args, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs)
  end

  defp dispatch(
         :add_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :add_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :integer, BigInt.add(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :subtract_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :subtract_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :integer, BigInt.sub(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :multiply_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :multiply_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :integer, BigInt.mul(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :divide_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    dispatch_int_div(:divide_integer, a, b, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs, fn ia,
                                                                                            ib ->
      {q, _r} = floor_div_mod(ia, ib)
      q
    end)
  end

  defp dispatch(
         :quotient_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    dispatch_int_div(:quotient_integer, a, b, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs, &div/2)
  end

  defp dispatch(
         :remainder_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    dispatch_int_div(
      :remainder_integer,
      a,
      b,
      s_cpu,
      s_mem,
      lim_cpu,
      lim_mem,
      costs,
      logs,
      &rem/2
    )
  end

  defp dispatch(
         :mod_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    dispatch_int_div(:mod_integer, a, b, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs, fn ia, ib ->
      {_q, r} = floor_div_mod(ia, ib)
      r
    end)
  end

  defp dispatch(
         :equals_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :equals_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :bool, BigInt.eq?(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :less_than_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :less_than_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :bool, BigInt.lt?(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :less_than_equals_integer,
         [{:con, :integer, a}, {:con, :integer, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :less_than_equals_integer,
               BigInt.integer_size(a),
               BigInt.integer_size(b)
             )
           ) do
      {:ok, {:con, :bool, BigInt.lte?(a, b)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :append_byte_string,
         [{:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :append_byte_string,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bytestring, a <> b}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :cons_byte_string,
         [{:con, :integer, n}, {:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_bounded_int(n, costs),
         :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :cons_byte_string,
               Data.integer_size(n),
               Data.bytestring_size(bs)
             )
           ) do
      if costs.semantics in [:c, :e] do
        if n >= 0 and n <= 255 do
          {:ok, {:con, :bytestring, <<n::8, bs::binary>>}, cpu, mem, logs}
        else
          {:error, :cons_byte_string_out_of_range}
        end
      else
        byte = Integer.mod(n, 256)
        {:ok, {:con, :bytestring, <<byte::8, bs::binary>>}, cpu, mem, logs}
      end
    end
  end

  defp dispatch(
         :slice_byte_string,
         [{:con, :integer, start}, {:con, :integer, len}, {:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_int64(start),
         :ok <- check_int64(len),
         :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :slice_byte_string,
               Data.integer_size(start),
               Data.integer_size(len),
               Data.bytestring_size(bs)
             )
           ) do
      bs_len = byte_size(bs)
      skip = clamp(start, 0, bs_len)
      take = clamp(len, 0, bs_len)
      actual = min(take, bs_len - skip)
      {:ok, {:con, :bytestring, binary_part(bs, skip, actual)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :length_of_byte_string,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :length_of_byte_string)
           ) do
      {:ok, {:con, :integer, byte_size(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :index_byte_string,
         [{:con, :bytestring, bs}, {:con, :integer, idx}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :index_byte_string)
           ) do
      if is_integer(idx) and idx >= 0 and idx < byte_size(bs) do
        {:ok, {:con, :integer, :binary.at(bs, idx)}, cpu, mem, logs}
      else
        {:error, :index_byte_string_out_of_bounds}
      end
    end
  end

  defp dispatch(
         :equals_byte_string,
         [{:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :equals_byte_string,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bool, a == b}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :less_than_byte_string,
         [{:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :less_than_byte_string,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bool, a < b}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :less_than_equals_byte_string,
         [{:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :less_than_equals_byte_string,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bool, a <= b}, cpu, mem, logs}
    end
  end

  defp dispatch(:sha2_256, [{:con, :bytestring, bs}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :sha2_256, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.sha2_256(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(:sha3_256, [{:con, :bytestring, bs}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :sha3_256, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.sha3_256(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :blake2b_256,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :blake2b_256, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.blake2b_256(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :blake2b_224,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :blake2b_224, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.blake2b_224(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :keccak_256,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :keccak_256, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.keccak_256(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :ripemd_160,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :ripemd_160, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :bytestring, Crypto.ripemd_160(bs)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :verify_ed25519_signature,
         [{:con, :bytestring, pk}, {:con, :bytestring, msg}, {:con, :bytestring, sig}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(msg, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :verify_ed25519_signature,
               Data.bytestring_size(pk),
               Data.bytestring_size(msg),
               Data.bytestring_size(sig)
             )
           ) do
      if byte_size(pk) == 32 and byte_size(sig) == 64 do
        {:ok, {:con, :bool, Crypto.ed25519_verify(pk, msg, sig)}, cpu, mem, logs}
      else
        {:error, :invalid_ed25519_args}
      end
    end
  end

  defp dispatch(
         :verify_ecdsa_secp256k1_signature,
         [{:con, :bytestring, pk}, {:con, :bytestring, msg}, {:con, :bytestring, sig}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :verify_ecdsa_secp256k1_signature)
           ) do
      case Crypto.secp256k1_ecdsa_verify(pk, msg, sig) do
        {:ok, valid} -> {:ok, {:con, :bool, valid}, cpu, mem, logs}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp dispatch(
         :verify_schnorr_secp256k1_signature,
         [{:con, :bytestring, pk}, {:con, :bytestring, msg}, {:con, :bytestring, sig}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(msg, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :verify_schnorr_secp256k1_signature,
               Data.bytestring_size(pk),
               Data.bytestring_size(msg),
               Data.bytestring_size(sig)
             )
           ) do
      case Crypto.secp256k1_schnorr_verify(pk, msg, sig) do
        {:ok, valid} -> {:ok, {:con, :bool, valid}, cpu, mem, logs}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp dispatch(
         :append_string,
         [{:con, :string, a}, {:con, :string, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :append_string,
               string_size(a, costs),
               string_size(b, costs)
             )
           ) do
      {:ok, {:con, :string, a <> b}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :equals_string,
         [{:con, :string, a}, {:con, :string, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :equals_string,
               string_size(a, costs),
               string_size(b, costs)
             )
           ) do
      {:ok, {:con, :bool, a == b}, cpu, mem, logs}
    end
  end

  defp dispatch(:encode_utf8, [{:con, :string, s}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :encode_utf8, string_size(s, costs))
           ) do
      {:ok, {:con, :bytestring, s}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :decode_utf8,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :decode_utf8, Data.bytestring_size(bs))
           ) do
      if String.valid?(bs) do
        {:ok, {:con, :string, bs}, cpu, mem, logs}
      else
        {:error, :invalid_utf8}
      end
    end
  end

  defp dispatch(
         :if_then_else,
         [{:con, :bool, cond_val}, t_branch, f_branch],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :if_then_else)) do
      {:ok, if(cond_val, do: t_branch, else: f_branch), cpu, mem, logs}
    end
  end

  defp dispatch(
         :choose_unit,
         [{:con, :unit, :unit}, val],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :choose_unit)) do
      {:ok, val, cpu, mem, logs}
    end
  end

  defp dispatch(:trace, [{:con, :string, msg}, val], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :trace)) do
      {:ok, val, cpu, mem, [msg | logs]}
    end
  end

  defp dispatch(
         :fst_pair,
         [{:con, {:pair, t1, _t2}, {v1, _v2}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :fst_pair)) do
      {:ok, {:con, t1, v1}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :snd_pair,
         [{:con, {:pair, _t1, t2}, {_v1, v2}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :snd_pair)) do
      {:ok, {:con, t2, v2}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :choose_list,
         [{:con, {:list, _t}, items}, empty_branch, cons_branch],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :choose_list)) do
      {:ok, if(items == [], do: empty_branch, else: cons_branch), cpu, mem, logs}
    end
  end

  defp dispatch(
         :mk_cons,
         [{:con, item_type, item_val}, {:con, {:list, list_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :mk_cons)) do
      if item_type == list_type do
        {:ok, {:con, {:list, list_type}, [item_val | items]}, cpu, mem, logs}
      else
        {:error, :mk_cons_type_mismatch}
      end
    end
  end

  defp dispatch(
         :head_list,
         [{:con, {:list, elem_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :head_list)) do
      case items do
        [hd | _] -> {:ok, {:con, elem_type, hd}, cpu, mem, logs}
        [] -> {:error, :empty_list}
      end
    end
  end

  defp dispatch(
         :tail_list,
         [{:con, {:list, elem_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :tail_list)) do
      case items do
        [_ | tl] -> {:ok, {:con, {:list, elem_type}, tl}, cpu, mem, logs}
        [] -> {:error, :empty_list}
      end
    end
  end

  defp dispatch(
         :null_list,
         [{:con, {:list, _t}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :null_list)) do
      {:ok, {:con, :bool, items == []}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :choose_data,
         [{:con, :data, d}, constr_b, map_b, list_b, i_b, b_b],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :choose_data)) do
      chosen =
        case d do
          {:constr, _, _} -> constr_b
          {:map, _} -> map_b
          {:list, _} -> list_b
          {:i, _} -> i_b
          {:b, _} -> b_b
        end

      {:ok, chosen, cpu, mem, logs}
    end
  end

  defp dispatch(
         :constr_data,
         [{:con, :integer, tag}, {:con, {:list, elem_type}, fields}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :constr_data)) do
      cond do
        elem_type != :data ->
          {:error, :type_mismatch}

        costs.constr_data_word64_bounds and (tag < 0 or tag > @max_uint64) ->
          {:error, :constr_tag_out_of_bounds}

        true ->
          {:ok, {:con, :data, {:constr, tag, fields}}, cpu, mem, logs}
      end
    end
  end

  defp dispatch(
         :map_data,
         [{:con, {:list, {:pair, :data, :data}}, pairs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :map_data)) do
      {:ok, {:con, :data, {:map, pairs}}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :list_data,
         [{:con, {:list, elem_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :list_data)) do
      if elem_type == :data do
        {:ok, {:con, :data, {:list, items}}, cpu, mem, logs}
      else
        {:error, :type_mismatch}
      end
    end
  end

  defp dispatch(:i_data, [{:con, :integer, n}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :i_data)),
         {:ok, int} <- BigInt.to_integer(n) do
      {:ok, {:con, :data, {:i, int}}, cpu, mem, logs}
    end
  end

  defp dispatch(:b_data, [{:con, :bytestring, bs}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :b_data)) do
      {:ok, {:con, :data, {:b, bs}}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :un_constr_data,
         [{:con, :data, {:constr, tag, fields}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :un_constr_data)
           ) do
      {:ok, {:con, {:pair, :integer, {:list, :data}}, {tag, fields}}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :un_map_data,
         [{:con, :data, {:map, pairs}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :un_map_data)) do
      {:ok, {:con, {:list, {:pair, :data, :data}}, pairs}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :un_list_data,
         [{:con, :data, {:list, items}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :un_list_data)) do
      {:ok, {:con, {:list, :data}, items}, cpu, mem, logs}
    end
  end

  defp dispatch(:un_i_data, [{:con, :data, {:i, n}}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :un_i_data)) do
      {:ok, {:con, :integer, n}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :un_b_data,
         [{:con, :data, {:b, bs}}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :un_b_data)) do
      {:ok, {:con, :bytestring, bs}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :equals_data,
         [{:con, :data, d1}, {:con, :data, d2}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :equals_data, Data.size(d1), Data.size(d2))
           ) do
      {:ok, {:con, :bool, d1 == d2}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :mk_pair_data,
         [{:con, :data, d1}, {:con, :data, d2}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :mk_pair_data)) do
      {:ok, {:con, {:pair, :data, :data}, {d1, d2}}, cpu, mem, logs}
    end
  end

  defp dispatch(:mk_nil_data, [{:con, :unit, :unit}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :mk_nil_data)) do
      {:ok, {:con, {:list, :data}, []}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :mk_nil_pair_data,
         [{:con, :unit, :unit}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :mk_nil_pair_data)
           ) do
      {:ok, {:con, {:list, {:pair, :data, :data}}, []}, cpu, mem, logs}
    end
  end

  defp dispatch(:serialise_data, [{:con, :data, d}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :serialise_data, Data.size(d))
           ) do
      case Data.to_cbor(d) do
        {:error, reason} -> {:error, reason}
        bin when is_binary(bin) -> {:ok, {:con, :bytestring, bin}, cpu, mem, logs}
      end
    end
  end

  defp dispatch(
         :bls12_381_g1_add,
         [{:con, :bls12_381_g1_element, a}, {:con, :bls12_381_g1_element, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g1_add)
           ),
         {:ok, out} <- Crypto.bls12_381_g1_add_point(a, b) do
      {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_neg,
         [{:con, :bls12_381_g1_element, a}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g1_neg)
           ),
         {:ok, out} <- Crypto.bls12_381_g1_neg_point(a) do
      {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_scalar_mul,
         [{:con, :integer, scalar}, {:con, :bls12_381_g1_element, point}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :bls12_381_g1_scalar_mul, Data.integer_size(scalar), 18)
           ),
         :ok <- check_scalar_mul_bound(scalar, costs),
         {:ok, scalar_int} <- normalize_bls_scalar(scalar),
         {:ok, out} <- Crypto.bls12_381_g1_scalar_mul_point(scalar_int, point) do
      {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_equal,
         [{:con, :bls12_381_g1_element, a}, {:con, :bls12_381_g1_element, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g1_equal)
           ),
         {:ok, eq} <- Crypto.bls12_381_g1_equal_point(a, b) do
      {:ok, {:con, :bool, eq}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_compress,
         [{:con, :bls12_381_g1_element, a}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g1_compress)
           ),
         {:ok, out} <- Crypto.bls12_381_g1_compress_point(a) do
      {:ok, {:con, :bytestring, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_uncompress,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g1_uncompress)
           ),
         {:ok, out} <- Crypto.bls12_381_g1_uncompress_point(bs) do
      {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_hash_to_group,
         [{:con, :bytestring, msg}, {:con, :bytestring, dst}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(msg, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :bls12_381_g1_hash_to_group,
               Data.bytestring_size(msg),
               Data.bytestring_size(dst)
             )
           ),
         {:ok, out} <- Crypto.bls12_381_g1_hash_to_group_point(msg, dst) do
      {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_add,
         [{:con, :bls12_381_g2_element, a}, {:con, :bls12_381_g2_element, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g2_add)
           ),
         {:ok, out} <- Crypto.bls12_381_g2_add_point(a, b) do
      {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_neg,
         [{:con, :bls12_381_g2_element, a}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g2_neg)
           ),
         {:ok, out} <- Crypto.bls12_381_g2_neg_point(a) do
      {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_scalar_mul,
         [{:con, :integer, scalar}, {:con, :bls12_381_g2_element, point}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :bls12_381_g2_scalar_mul, Data.integer_size(scalar), 36)
           ),
         :ok <- check_scalar_mul_bound(scalar, costs),
         {:ok, scalar_int} <- normalize_bls_scalar(scalar),
         {:ok, out} <- Crypto.bls12_381_g2_scalar_mul_point(scalar_int, point) do
      {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_equal,
         [{:con, :bls12_381_g2_element, a}, {:con, :bls12_381_g2_element, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g2_equal)
           ),
         {:ok, eq} <- Crypto.bls12_381_g2_equal_point(a, b) do
      {:ok, {:con, :bool, eq}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_compress,
         [{:con, :bls12_381_g2_element, a}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g2_compress)
           ),
         {:ok, out} <- Crypto.bls12_381_g2_compress_point(a) do
      {:ok, {:con, :bytestring, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_uncompress,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_g2_uncompress)
           ),
         {:ok, out} <- Crypto.bls12_381_g2_uncompress_point(bs) do
      {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g2_hash_to_group,
         [{:con, :bytestring, msg}, {:con, :bytestring, dst}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(msg, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :bls12_381_g2_hash_to_group,
               Data.bytestring_size(msg),
               Data.bytestring_size(dst)
             )
           ),
         {:ok, out} <- Crypto.bls12_381_g2_hash_to_group_point(msg, dst) do
      {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_miller_loop,
         [{:con, :bls12_381_g1_element, g1}, {:con, :bls12_381_g2_element, g2}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_miller_loop)
           ),
         {:ok, out} <- Crypto.bls12_381_miller_loop_term(g1, g2) do
      {:ok, {:con, :bls12_381_ml_result, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_mul_ml_result,
         [{:con, :bls12_381_ml_result, a}, {:con, :bls12_381_ml_result, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_mul_ml_result)
           ),
         {:ok, out} <- Crypto.bls12_381_mul_ml_result_term(a, b) do
      {:ok, {:con, :bls12_381_ml_result, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_final_verify,
         [{:con, :bls12_381_ml_result, a}, {:con, :bls12_381_ml_result, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :bls12_381_final_verify)
           ),
         {:ok, verified} <- Crypto.bls12_381_final_verify_term(a, b) do
      {:ok, {:con, :bool, verified}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :bls12_381_g1_multi_scalar_mul,
         [{:con, {:list, s_type}, scalars}, {:con, {:list, p_type}, points}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :bls12_381_g1_multi_scalar_mul,
               length(scalars),
               length(points)
             )
           ) do
      cond do
        s_type != :integer or p_type != :bls12_381_g1_element ->
          {:error, :type_mismatch}

        true ->
          n = min(length(scalars), length(points))
          taken_s = Enum.take(scalars, n)
          taken_p = Enum.take(points, n)

          with :ok <- check_msm_scalars(scalars),
               {:ok, out} <- Crypto.bls12_381_g1_multi_scalar_mul_points(taken_s, taken_p) do
            {:ok, {:con, :bls12_381_g1_element, out}, cpu, mem, logs}
          end
      end
    end
  end

  defp dispatch(
         :bls12_381_g2_multi_scalar_mul,
         [{:con, {:list, s_type}, scalars}, {:con, {:list, p_type}, points}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :bls12_381_g2_multi_scalar_mul,
               length(scalars),
               length(points)
             )
           ) do
      cond do
        s_type != :integer or p_type != :bls12_381_g2_element ->
          {:error, :type_mismatch}

        true ->
          n = min(length(scalars), length(points))
          taken_s = Enum.take(scalars, n)
          taken_p = Enum.take(points, n)

          with :ok <- check_msm_scalars(scalars),
               {:ok, out} <- Crypto.bls12_381_g2_multi_scalar_mul_points(taken_s, taken_p) do
            {:ok, {:con, :bls12_381_g2_element, out}, cpu, mem, logs}
          end
      end
    end
  end

  defp dispatch(
         :integer_to_byte_string,
         [{:con, :bool, big_endian}, {:con, :integer, size}, {:con, :integer, input}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    cond do
      BigInt.negative?(size) ->
        {:error, :negative_size}

      size > @max_bytestring_output_length ->
        {:error, :size_too_big}

      true ->
        arg1_exmem = if size == 0, do: 0, else: div(size - 1, 8) + 1

        with {:ok, cpu, mem} <-
               spend(
                 s_cpu,
                 s_mem,
                 lim_cpu,
                 lim_mem,
                 CostModel.eval_cost(
                   costs,
                   :integer_to_byte_string,
                   1,
                   arg1_exmem,
                   Data.integer_size(input)
                 )
               ) do
          cond do
            size == 0 and integer_log2(input) >= 8 * @max_bytestring_output_length ->
              {:error, :size_too_big}

            BigInt.negative?(input) ->
              {:error, :negative_input}

            input == 0 ->
              {:ok, {:con, :bytestring, :binary.copy(<<0>>, size)}, cpu, mem, logs}

            true ->
              raw =
                :binary.encode_unsigned(input, if(big_endian, do: :big, else: :little))

              cond do
                size > 0 and byte_size(raw) > size ->
                  {:error, :size_too_small}

                size == 0 ->
                  {:ok, {:con, :bytestring, raw}, cpu, mem, logs}

                true ->
                  pad = :binary.copy(<<0>>, size - byte_size(raw))
                  out = if big_endian, do: pad <> raw, else: raw <> pad
                  {:ok, {:con, :bytestring, out}, cpu, mem, logs}
              end
          end
        end
    end
  end

  defp dispatch(
         :byte_string_to_integer,
         [{:con, :bool, big_endian}, {:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :byte_string_to_integer, 1, Data.bytestring_size(bs))
           ) do
      n = :binary.decode_unsigned(bs, if(big_endian, do: :big, else: :little))
      {:ok, {:con, :integer, n}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :and_byte_string,
         [{:con, :bool, pad}, {:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :and_byte_string,
               1,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bytestring, bitwise_combine(a, b, pad, :and)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :or_byte_string,
         [{:con, :bool, pad}, {:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :or_byte_string,
               1,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bytestring, bitwise_combine(a, b, pad, :or)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :xor_byte_string,
         [{:con, :bool, pad}, {:con, :bytestring, a}, {:con, :bytestring, b}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(a, costs),
         :ok <- check_cbytestring(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :xor_byte_string,
               1,
               Data.bytestring_size(a),
               Data.bytestring_size(b)
             )
           ) do
      {:ok, {:con, :bytestring, bitwise_combine(a, b, pad, :xor)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :complement_byte_string,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :complement_byte_string, Data.bytestring_size(bs))
           ) do
      out = :crypto.exor(bs, :binary.copy(<<0xFF>>, byte_size(bs)))
      {:ok, {:con, :bytestring, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :read_bit,
         [{:con, :bytestring, bs}, {:con, :integer, bit_idx}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :read_bit)) do
      len = byte_size(bs)
      total_bits = len * 8

      cond do
        len == 0 ->
          {:error, :empty_bytestring}

        bit_idx < 0 or bit_idx >= total_bits ->
          {:error, :read_bit_out_of_bounds}

        true ->
          byte_idx = div(bit_idx, 8)
          bit_off = rem(bit_idx, 8)
          byte = :binary.at(bs, len - 1 - byte_idx)
          {:ok, {:con, :bool, band(bsr(byte, bit_off), 1) == 1}, cpu, mem, logs}
      end
    end
  end

  defp dispatch(
         :write_bits,
         [{:con, :bytestring, bs}, {:con, {:list, :integer}, indices}, {:con, :bool, set_bit}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :write_bits, Data.bytestring_size(bs), length(indices), 1)
           ) do
      len = byte_size(bs)

      if costs.semantics in [:d, :e] and len > @max_write_bits_input_length do
        {:error, :write_bits_input_too_long}
      else
        case apply_write_bits(bs, len, indices, set_bit) do
          {:ok, out} -> {:ok, {:con, :bytestring, out}, cpu, mem, logs}
          {:error, _} = err -> err
        end
      end
    end
  end

  defp dispatch(
         :replicate_byte,
         [{:con, :integer, size}, {:con, :integer, byte}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    cond do
      BigInt.negative?(size) ->
        {:error, :negative_size}

      size > @max_bytestring_output_length ->
        {:error, :size_too_big}

      true ->
        arg0_exmem = if size == 0, do: 0, else: div(size - 1, 8) + 1

        with {:ok, cpu, mem} <-
               spend(
                 s_cpu,
                 s_mem,
                 lim_cpu,
                 lim_mem,
                 CostModel.eval_cost(costs, :replicate_byte, arg0_exmem, Data.integer_size(byte))
               ) do
          if byte >= 0 and byte <= 255 do
            {:ok, {:con, :bytestring, :binary.copy(<<byte::8>>, size)}, cpu, mem, logs}
          else
            {:error, :byte_out_of_bounds}
          end
        end
    end
  end

  defp dispatch(
         :shift_byte_string,
         [{:con, :bytestring, bs}, {:con, :integer, shift}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, shift_cost} <- shift_amount_cost(shift, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :shift_byte_string, Data.bytestring_size(bs), shift_cost)
           ) do
      len = byte_size(bs)
      total_bits = len * 8

      out =
        cond do
          len == 0 or shift == 0 ->
            bs

          BigInt.is_big(shift) ->
            :binary.copy(<<0>>, len)

          abs(shift) >= total_bits ->
            :binary.copy(<<0>>, len)

          shift > 0 ->
            shift_abs = abs(shift)
            <<_::bits-size(shift_abs), tail::bits>> = bs
            <<tail::bits, 0::size(shift_abs)>>

          true ->
            shift_abs = abs(shift)
            keep = total_bits - shift_abs
            <<head::bits-size(keep), _::bits>> = bs
            <<0::size(shift_abs), head::bits>>
        end

      {:ok, {:con, :bytestring, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :rotate_byte_string,
         [{:con, :bytestring, bs}, {:con, :integer, shift}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, shift_cost} <- shift_amount_cost(shift, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :rotate_byte_string, Data.bytestring_size(bs), shift_cost)
           ) do
      len = byte_size(bs)

      if len == 0 do
        {:ok, bs}
      else
        with {:ok, shift_int} <- BigInt.to_integer(shift) do
          total_bits = len * 8
          k = Integer.mod(shift_int, total_bits)

          if k == 0 do
            {:ok, bs}
          else
            <<head::bits-size(k), tail::bits>> = bs
            {:ok, <<tail::bits, head::bits>>}
          end
        end
      end
      |> case do
        {:ok, out} -> {:ok, {:con, :bytestring, out}, cpu, mem, logs}
        {:error, _} = err -> err
      end
    end
  end

  defp dispatch(
         :count_set_bits,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :count_set_bits, Data.bytestring_size(bs))
           ) do
      {:ok, {:con, :integer, count_bits(bs, 0)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :find_first_set_bit,
         [{:con, :bytestring, bs}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with :ok <- check_cbytestring(bs, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :find_first_set_bit, Data.bytestring_size(bs))
           ) do
      len = byte_size(bs)
      {:ok, {:con, :integer, find_first_bit(bs, len - 1, 0)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :exp_mod_integer,
         [{:con, :integer, base}, {:con, :integer, exp}, {:con, :integer, mod}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :exp_mod_integer,
               Data.integer_size(base),
               Data.integer_size(exp),
               Data.integer_size(mod)
             )
           ) do
      cond do
        BigInt.lte?(mod, 0) ->
          {:error, :non_positive_modulus}

        not fits_signed_bits?(mod, @exp_mod_max_bits) ->
          {:error, :exp_mod_out_of_bounds}

        mod == 1 ->
          {:ok, {:con, :integer, 0}, cpu, mem, logs}

        base == 0 and BigInt.negative?(exp) ->
          {:error, :not_invertible}

        not fits_signed_bits?(base, @exp_mod_max_bits) or
            not fits_signed_bits?(exp, @exp_mod_max_bits) ->
          {:error, :exp_mod_out_of_bounds}

        true ->
          norm_base = Integer.mod(base, mod)

          if exp < 0 do
            {g, inv, _} = extended_gcd(norm_base, mod)

            if g != 1 do
              {:error, :not_invertible}
            else
              res = mod_pow(Integer.mod(inv, mod), -exp, mod)
              {:ok, {:con, :integer, res}, cpu, mem, logs}
            end
          else
            res = mod_pow(norm_base, exp, mod)
            {:ok, {:con, :integer, res}, cpu, mem, logs}
          end
      end
    end
  end

  defp dispatch(
         :drop_list,
         [{:con, :integer, n}, {:con, {:list, elem_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    arg0 = if BigInt.is_big(n), do: @max_int64, else: min(abs(n), @max_int64)

    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :drop_list, arg0, length(items))
           ) do
      remaining =
        cond do
          BigInt.negative?(n) or n == 0 -> items
          BigInt.is_big(n) -> []
          true -> drop_items(items, n)
        end

      {:ok, {:con, {:list, elem_type}, remaining}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :length_of_array,
         [{:con, {:array, _t}, arr}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost_const(costs, :length_of_array)
           ) do
      {:ok, {:con, :integer, tuple_size(arr)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :list_to_array,
         [{:con, {:list, elem_type}, items}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :list_to_array, length(items))
           ) do
      {:ok, {:con, {:array, elem_type}, List.to_tuple(items)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :index_array,
         [{:con, {:array, elem_type}, arr}, {:con, :integer, idx}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(s_cpu, s_mem, lim_cpu, lim_mem, CostModel.eval_cost_const(costs, :index_array)) do
      if idx >= 0 and idx < tuple_size(arr) do
        {:ok, {:con, elem_type, elem(arr, idx)}, cpu, mem, logs}
      else
        {:error, :index_array_out_of_bounds}
      end
    end
  end

  defp dispatch(
         :insert_coin,
         [
           {:con, :bytestring, ccy},
           {:con, :bytestring, tok},
           {:con, :integer, qty},
           {:con, :value, val}
         ],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :insert_coin, 0, 0, 0, Value.size_log(val))
           ),
         {:ok, next_val} <- Value.insert_coin(ccy, tok, qty, val) do
      {:ok, {:con, :value, next_val}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :lookup_coin,
         [{:con, :bytestring, ccy}, {:con, :bytestring, tok}, {:con, :value, val}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :lookup_coin, 0, 0, Value.size_log(val))
           ) do
      {:ok, {:con, :integer, Value.lookup_coin(val, ccy, tok)}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :union_value,
         [{:con, :value, v1}, {:con, :value, v2}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :union_value, Value.total_size(v1), Value.total_size(v2))
           ),
         {:ok, out} <- Value.union_value(v1, v2) do
      {:ok, {:con, :value, out}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :value_contains,
         [{:con, :value, v1}, {:con, :value, v2}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :value_contains,
               Value.total_size(v1),
               Value.total_size(v2)
             )
           ),
         {:ok, res} <- Value.value_contains(v1, v2) do
      {:ok, {:con, :bool, res}, cpu, mem, logs}
    end
  end

  defp dispatch(:value_data, [{:con, :value, val}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :value_data, Value.total_size(val))
           ),
         {:ok, data} <- Value.value_data(val) do
      {:ok, {:con, :data, data}, cpu, mem, logs}
    end
  end

  defp dispatch(:un_value_data, [{:con, :data, d}], s_cpu, s_mem, lim_cpu, lim_mem, costs, logs) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, :un_value_data, Data.node_count(d))
           ),
         {:ok, val} <- Value.un_value_data(d) do
      {:ok, {:con, :value, val}, cpu, mem, logs}
    end
  end

  defp dispatch(
         :scale_value,
         [{:con, :integer, scalar}, {:con, :value, val}],
         s_cpu,
         s_mem,
         lim_cpu,
         lim_mem,
         costs,
         logs
       ) do
    with {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(
               costs,
               :scale_value,
               Data.integer_size(scalar),
               Value.total_size(val)
             )
           ),
         {:ok, out} <- Value.scale_value(scalar, val) do
      {:ok, {:con, :value, out}, cpu, mem, logs}
    end
  end

  defp dispatch(_name, _args, _s_cpu, _s_mem, _lim_cpu, _lim_mem, _costs, _logs),
    do: {:error, :type_mismatch}

  defp spend(s_cpu, s_mem, lim_cpu, lim_mem, {cost_cpu, cost_mem}) do
    next_cpu = s_cpu + cost_cpu
    next_mem = s_mem + cost_mem

    if next_cpu > lim_cpu or next_mem > lim_mem do
      {:error, :out_of_budget}
    else
      {:ok, next_cpu, next_mem}
    end
  end

  defp check_bounded_int(n, %CostModel{semantics: sem}) when sem in [:d, :e] do
    if fits_signed_bits?(n, @cardano_max_bits) do
      :ok
    else
      {:error, :integer_out_of_bounds}
    end
  end

  defp check_bounded_int(_n, _costs), do: :ok

  defp check_int64(n) when is_integer(n) and n >= @min_int64 and n <= @max_int64, do: :ok
  defp check_int64(_n), do: {:error, :integer_out_of_bounds}

  defp check_cbytestring(bs, %CostModel{semantics: sem}) when sem in [:d, :e] do
    if byte_size(bs) <= @max_cbytestring_bytes do
      :ok
    else
      {:error, :bytestring_overflow}
    end
  end

  defp check_cbytestring(_bs, _costs), do: :ok

  defp check_scalar_mul_bound(scalar, %CostModel{semantics: sem}) when sem in [:d, :e] do
    check_msm_scalars([scalar])
  end

  defp check_scalar_mul_bound(_scalar, _costs), do: :ok

  defp normalize_bls_scalar(scalar) when is_integer(scalar), do: {:ok, scalar}
  defp normalize_bls_scalar({:big, 0, []}), do: {:ok, 0}

  defp normalize_bls_scalar({:big, sign, limbs}) when sign in [-1, 1] and is_list(limbs) do
    rem_val =
      Enum.reduce(Enum.reverse(limbs), 0, fn limb, acc ->
        rem(bsl(acc, 1_900_000) + limb, @bls12_381_scalar_order)
      end)

    {:ok, sign * rem_val}
  end

  defp check_msm_scalars([]), do: :ok

  defp check_msm_scalars([s | rest]) do
    if fits_signed_bits?(s, @msm_max_bits) do
      check_msm_scalars(rest)
    else
      {:error, :msm_scalar_out_of_bounds}
    end
  end

  defp fits_signed_bits?(n, max_bits)
       when is_integer(n) and max_bits >= 60 and n > -576_460_752_303_423_488 and
              n < 576_460_752_303_423_488 do
    true
  end

  defp fits_signed_bits?({:big, _, _}, _max_bits), do: false
  defp fits_signed_bits?(0, _max_bits), do: true

  defp fits_signed_bits?(n, max_bits) do
    a = abs(n)
    bits = Data.bit_length(a)

    cond do
      bits <= max_bits -> true
      bits == max_bits + 1 and n < 0 -> a == bsl(1, max_bits)
      true -> false
    end
  end

  defp string_size(s, %CostModel{semantics: sem}) when sem in [:d, :e] do
    div(byte_size(s), 4)
  end

  defp string_size(s, _costs), do: utf8_codepoints(s, 0)

  defp utf8_codepoints(<<>>, count), do: count

  defp utf8_codepoints(<<b::8, rest::binary>>, count) when band(b, 0xC0) != 0x80 do
    utf8_codepoints(rest, count + 1)
  end

  defp utf8_codepoints(<<_::8, rest::binary>>, count) do
    utf8_codepoints(rest, count)
  end

  defp shift_amount_cost(shift, %CostModel{semantics: sem}) do
    cond do
      shift >= @min_int64 and shift <= @max_int64 ->
        {:ok, min(abs(shift), @max_int64)}

      sem in [:d, :e] ->
        {:error, :shift_out_of_bounds}

      true ->
        {:ok, @max_int64}
    end
  end

  defp dispatch_int_div(op, a, b, s_cpu, s_mem, lim_cpu, lim_mem, costs, logs, fun) do
    with :ok <- check_bounded_int(a, costs),
         :ok <- check_bounded_int(b, costs),
         {:ok, cpu, mem} <-
           spend(
             s_cpu,
             s_mem,
             lim_cpu,
             lim_mem,
             CostModel.eval_cost(costs, op, BigInt.integer_size(a), BigInt.integer_size(b))
           ),
         {:ok, ia} <- BigInt.to_integer(a),
         {:ok, ib} <- BigInt.to_integer(b) do
      if ib == 0 do
        {:error, :division_by_zero}
      else
        {:ok, {:con, :integer, fun.(ia, ib)}, cpu, mem, logs}
      end
    end
  end

  defp floor_div_mod(a, b) do
    q = div(a, b)
    r = rem(a, b)

    if r != 0 and a < 0 != b < 0 do
      {q - 1, r + b}
    else
      {q, r}
    end
  end

  defp clamp(n, lo, hi) do
    cond do
      BigInt.lt?(n, lo) -> lo
      BigInt.lt?(hi, n) -> hi
      true -> n
    end
  end

  defp integer_log2(0), do: 0
  defp integer_log2({:big, _, _} = b), do: BigInt.bit_length(b) - 1
  defp integer_log2(n), do: Data.bit_length(abs(n)) - 1

  defp bitwise_combine(a, b, false, op) do
    len = min(byte_size(a), byte_size(b))
    combine_same(binary_part(a, 0, len), binary_part(b, 0, len), op)
  end

  defp bitwise_combine(a, b, true, op) do
    la = byte_size(a)
    lb = byte_size(b)
    pad_byte = if op == :and, do: 0xFF, else: 0x00

    cond do
      la == lb ->
        combine_same(a, b, op)

      la < lb ->
        a_padded = a <> :binary.copy(<<pad_byte>>, lb - la)
        combine_same(a_padded, b, op)

      true ->
        b_padded = b <> :binary.copy(<<pad_byte>>, la - lb)
        combine_same(a, b_padded, op)
    end
  end

  @bitwise_chunk_bytes 32_768

  defp combine_same(<<>>, <<>>, _op), do: <<>>

  defp combine_same(a, b, :xor) do
    :crypto.exor(a, b)
  end

  defp combine_same(a, b, op) when op in [:and, :or] do
    combine_chunked(a, b, 0, byte_size(a), op, [])
  end

  defp combine_chunked(_a, _b, pos, total, _op, acc) when pos >= total do
    IO.iodata_to_binary(Enum.reverse(acc))
  end

  defp combine_chunked(a, b, pos, total, op, acc) do
    len = min(@bitwise_chunk_bytes, total - pos)
    bits = len * 8
    ia = :binary.decode_unsigned(binary_part(a, pos, len), :big)
    ib = :binary.decode_unsigned(binary_part(b, pos, len), :big)
    res = if op == :and, do: band(ia, ib), else: bor(ia, ib)
    combine_chunked(a, b, pos + len, total, op, [<<res::unsigned-size(bits)>> | acc])
  end

  defp apply_write_bits(bs, _len, [], _set_bit), do: {:ok, bs}

  defp apply_write_bits(bs, len, indices, set_bit) do
    total_bits = len * 8

    case collect_bit_updates(indices, len, total_bits, set_bit, %{}) do
      {:ok, updates} ->
        sorted = updates |> Enum.sort_by(&elem(&1, 0))
        {chunks_rev, cursor} = splice_bit_updates(sorted, bs, 0, [])

        tail =
          if cursor < len do
            [binary_part(bs, cursor, len - cursor)]
          else
            []
          end

        {:ok, IO.iodata_to_binary(Enum.reverse(chunks_rev, tail))}

      {:error, _} = err ->
        err
    end
  end

  defp splice_bit_updates([], _bs, cursor, acc), do: {acc, cursor}

  defp splice_bit_updates([{byte_idx, {or_mask, and_mask}} | rest], bs, cursor, acc) do
    next_acc =
      if byte_idx > cursor do
        [binary_part(bs, cursor, byte_idx - cursor) | acc]
      else
        acc
      end

    updated = bs |> :binary.at(byte_idx) |> bor(or_mask) |> band(and_mask)
    splice_bit_updates(rest, bs, byte_idx + 1, [<<updated::8>> | next_acc])
  end

  defp collect_bit_updates([], _len, _total, _set_bit, acc), do: {:ok, acc}

  defp collect_bit_updates([idx | rest], len, total, set_bit, acc) do
    if idx < 0 or idx >= total do
      {:error, :write_bits_out_of_bounds}
    else
      byte_idx = len - 1 - div(idx, 8)
      mask = bsl(1, rem(idx, 8))
      {or_m, and_m} = Map.get(acc, byte_idx, {0, 0xFF})

      next_masks =
        if set_bit do
          {bor(or_m, mask), bor(and_m, mask)}
        else
          {band(or_m, bxor(mask, 0xFF)), band(and_m, bxor(mask, 0xFF))}
        end

      collect_bit_updates(rest, len, total, set_bit, Map.put(acc, byte_idx, next_masks))
    end
  end

  defp count_bits(<<>>, acc), do: acc

  defp count_bits(<<b::8, rest::binary>>, acc) do
    count_bits(rest, acc + elem(@popcount_table, b))
  end

  defp find_first_bit(_bs, pos, _byte_offset) when pos < 0, do: -1

  defp find_first_bit(bs, pos, byte_offset) do
    case :binary.at(bs, pos) do
      0 -> find_first_bit(bs, pos - 1, byte_offset + 8)
      b -> byte_offset + elem(@ctz_table, b)
    end
  end

  defp extended_gcd(a, b), do: extended_gcd_loop(a, b, 1, 0, 0, 1)

  defp extended_gcd_loop(old_r, 0, old_s, _s, old_t, _t), do: {abs(old_r), old_s, old_t}

  defp extended_gcd_loop(old_r, r, old_s, s, old_t, t) do
    q = div(old_r, r)
    extended_gcd_loop(r, old_r - q * r, s, old_s - q * s, t, old_t - q * t)
  end

  defp mod_pow(_base, _exp, 1), do: 0

  defp mod_pow(base, exp, mod) do
    mod_pow_loop(rem(base, mod), exp, mod, 1)
  end

  defp mod_pow_loop(_base, 0, _mod, acc), do: acc

  defp mod_pow_loop(base, exp, mod, acc) do
    next_acc = if band(exp, 1) == 1, do: rem(acc * base, mod), else: acc
    mod_pow_loop(rem(base * base, mod), bsr(exp, 1), mod, next_acc)
  end

  defp drop_items([], _n), do: []
  defp drop_items(list, 0), do: list
  defp drop_items([_ | rest], n), do: drop_items(rest, n - 1)
end
