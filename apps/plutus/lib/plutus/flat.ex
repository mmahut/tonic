defmodule Plutus.Flat do
  import Bitwise

  alias Cbor.Annotated
  alias Plutus.{BuiltinInfo, Data, Value}

  @max_constr_fields_pv11 1024
  @max_type_header_tags_pv11 32
  @max_uint64 18_446_744_073_709_551_615

  @builtin_atoms (for id <- 0..100 do
                    {:ok, atom} = BuiltinInfo.from_id(id)
                    atom
                  end)
                 |> List.to_tuple()

  @builtin_tables Map.merge(
                    %{
                      {:all, false} =>
                        (for idx <- 0..302 do
                           cond do
                             idx < 101 ->
                               {:builtin, elem(@builtin_atoms, idx)}

                             idx < 202 ->
                               {:force, {:builtin, elem(@builtin_atoms, idx - 101)}}

                             true ->
                               {:force, {:force, {:builtin, elem(@builtin_atoms, idx - 202)}}}
                           end
                         end ++ [false])
                        |> List.to_tuple(),
                      {:all, true} =>
                        (for idx <- 0..302 do
                           cond do
                             idx < 101 ->
                               {:builtin, elem(@builtin_atoms, idx)}

                             idx < 202 ->
                               {:force, {:builtin, elem(@builtin_atoms, idx - 101)}}

                             true ->
                               {:force, {:force, {:builtin, elem(@builtin_atoms, idx - 202)}}}
                           end
                         end ++ [true])
                        |> List.to_tuple()
                    },
                    for pv_ver <- [:v1, :v2, :v3, :v4],
                        pv <- 5..12,
                        v11 <- [false, true],
                        into: %{} do
                      tbl =
                        (for idx <- 0..302 do
                           id = rem(idx, 101)
                           atom = elem(@builtin_atoms, id)

                           if BuiltinInfo.available?(atom, pv_ver, pv) do
                             cond do
                               idx < 101 -> {:builtin, atom}
                               idx < 202 -> {:force, {:builtin, atom}}
                               true -> {:force, {:force, {:builtin, atom}}}
                             end
                           else
                             {:not_available, atom}
                           end
                         end ++ [v11])
                        |> List.to_tuple()

                      {{pv_ver, pv, v11}, tbl}
                    end
                  )

  @var_tuples for(i <- 0..255, do: {:var, i}) |> List.to_tuple()
  @force_var_tuples for(i <- 0..255, do: {:force, elem(@var_tuples, i)}) |> List.to_tuple()
  @lam_var_tuples for(i <- 0..255, do: {:lam, elem(@var_tuples, i)}) |> List.to_tuple()
  @delay_var_tuples for(i <- 0..255, do: {:delay, elem(@var_tuples, i)}) |> List.to_tuple()
  @app_vv_64 (for i <- 1..64, j <- 1..64 do
                {:apply, elem(@var_tuples, i), elem(@var_tuples, j)}
              end)
             |> List.to_tuple()
  @app_bv_32 (for id <- 0..100, idx <- 1..32 do
                {:apply, {:builtin, elem(@builtin_atoms, id)}, elem(@var_tuples, idx)}
              end)
             |> List.to_tuple()
  @app_fv_v_32 (for i <- 1..32, j <- 1..32 do
                  {:apply, elem(@force_var_tuples, i), elem(@var_tuples, j)}
                end)
               |> List.to_tuple()
  @app_f1b_v_32 (for id <- 0..100, idx <- 1..32 do
                   {:apply, {:force, {:builtin, elem(@builtin_atoms, id)}},
                    elem(@var_tuples, idx)}
                 end)
                |> List.to_tuple()
  @app_f2b_v_32 (for id <- 0..100, idx <- 1..32 do
                   {:apply, {:force, {:force, {:builtin, elem(@builtin_atoms, id)}}},
                    elem(@var_tuples, idx)}
                 end)
                |> List.to_tuple()
  @constr_empty_tuples for(t <- 0..15, do: {:constr, t, []}) |> List.to_tuple()
  @con_unit {:con, :unit, :unit}
  @con_false {:con, :bool, false}
  @con_true {:con, :bool, true}
  @con_empty_list_data {:con, {:list, :data}, []}
  @con_empty_list_pair_data {:con, {:list, {:pair, :data, :data}}, []}
  @delay_error {:delay, :error}
  @lam_error {:lam, :error}
  @app_v_unit_64 for(i <- 1..64, do: {:apply, elem(@var_tuples, i), @con_unit}) |> List.to_tuple()
  @app_fv_unit_64 for(i <- 1..64, do: {:apply, elem(@force_var_tuples, i), @con_unit})
                  |> List.to_tuple()

  @int_u7_cons (for u <- 0..127 do
                  n =
                    if band(u, 1) == 0 do
                      bsr(u, 1)
                    else
                      -bsr(u, 1) - 1
                    end

                  {:con, :integer, n}
                end)
               |> List.to_tuple()

  @app_b_int_32 (for id <- 0..100, u <- 0..31 do
                   {:apply, {:builtin, elem(@builtin_atoms, id)}, elem(@int_u7_cons, u)}
                 end)
                |> List.to_tuple()

  @compile {:inline,
            decode_builtin: 2,
            decode_f1_builtin: 2,
            decode_f2_builtin: 2,
            unzigzag: 1,
            read_filler: 1}

  defmacrop finish_term(val, rest, btbl, ctx, depth, stack) do
    quote do
      v = unquote(val)

      case unquote(stack) do
        [:app1 | s] ->
          decode_k(unquote(rest), unquote(btbl), unquote(ctx), unquote(depth), [v | s])

        [fun, :app1 | s]
        when is_tuple(fun) and elem(fun, 0) != :__constr and elem(fun, 0) != :__case_br ->
          decode_k(
            unquote(rest),
            unquote(btbl),
            unquote(ctx),
            unquote(depth),
            [{:apply, fun, v} | s]
          )

        _ ->
          case reduce_stack(v, unquote(depth), false, unquote(stack)) do
            [d2 | s2] when is_integer(d2) ->
              decode_k(unquote(rest), unquote(btbl), unquote(ctx), d2, s2)

            [_ | _] = s2 ->
              decode_k(unquote(rest), unquote(btbl), unquote(ctx), unquote(depth), s2)

            {:constr_next, tag, cnt, rev, d2, s2} ->
              decode_constr_bit_k(
                unquote(rest),
                unquote(btbl),
                unquote(ctx),
                d2,
                tag,
                cnt,
                rev,
                s2
              )

            {:case_next, scrut, rev, d2, s2} ->
              decode_case_bit_k(
                unquote(rest),
                unquote(btbl),
                unquote(ctx),
                d2,
                scrut,
                rev,
                s2
              )

            {:done, root} ->
              {root, unquote(rest)}
          end
      end
    end
  end

  defguardp is_fun_term(fun)
            when is_tuple(fun) and elem(fun, 0) != :__constr and elem(fun, 0) != :__case_br

  defmacrop finish_term_f(val, rest, btbl, depth, stack) do
    quote do
      v = unquote(val)

      case unquote(stack) do
        [] ->
          {v, unquote(rest)}

        [:app1 | s] ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth), [v | s])

        [fun, :app1 | s] when is_fun_term(fun) ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth), [{:apply, fun, v} | s])

        [fun1, fun2, :app1 | s] when is_fun_term(fun1) and is_fun_term(fun2) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth),
            [{:apply, fun2, {:apply, fun1, v}} | s]
          )

        [fun1, fun2, :beta_lam | s] when is_fun_term(fun1) and is_fun_term(fun2) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 1,
            [{:lam, {:apply, fun2, {:apply, fun1, v}}} | s]
          )

        [fun, :beta_lam | s] when is_fun_term(fun) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 1,
            [{:lam, {:apply, fun, v}} | s]
          )

        [fun, :lam, :app1 | s] when is_fun_term(fun) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 1,
            [{:lam, {:apply, fun, v}} | s]
          )

        [fun, :force, :app1 | s] when is_fun_term(fun) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth),
            [{:force, {:apply, fun, v}} | s]
          )

        [fun, :delay, :app1 | s] when is_fun_term(fun) ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth),
            [{:delay, {:apply, fun, v}} | s]
          )

        [:beta_lam | s] ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth) - 1, [{:lam, v} | s])

        [:lam, :app1 | s] ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth) - 1, [{:lam, v} | s])

        [:lam2, :app1 | s] ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 2,
            [{:lam, {:lam, v}} | s]
          )

        [:lam3, :app1 | s] ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 3,
            [{:lam, {:lam, {:lam, v}}} | s]
          )

        [:delay, :app1 | s] ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth), [{:delay, v} | s])

        [:force, :app1 | s] ->
          decode_f(unquote(rest), unquote(btbl), unquote(depth), [{:force, v} | s])

        [:delay_lam, :app1 | s] ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 1,
            [{:delay, {:lam, v}} | s]
          )

        [:lam_delay, :app1 | s] ->
          decode_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth) - 1,
            [{:lam, {:delay, v}} | s]
          )

        [fun, {:__constr, tag, cnt, rev} | s] when is_fun_term(fun) ->
          decode_constr_bit_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth),
            tag,
            cnt + 1,
            [{:apply, fun, v} | rev],
            s
          )

        [{:__constr, tag, cnt, rev} | s] ->
          decode_constr_bit_f(
            unquote(rest),
            unquote(btbl),
            unquote(depth),
            tag,
            cnt + 1,
            [v | rev],
            s
          )

        [:case_scrut | s] ->
          decode_case_bit_f(unquote(rest), unquote(btbl), unquote(depth), v, [], s)

        [{:__case_br, scrut, rev} | s] ->
          decode_case_bit_f(unquote(rest), unquote(btbl), unquote(depth), scrut, [v | rev], s)

        _ ->
          case reduce_stack(v, unquote(depth), false, unquote(stack)) do
            [d2 | s2] when is_integer(d2) ->
              decode_f(unquote(rest), unquote(btbl), d2, s2)

            [_ | _] = s2 ->
              decode_f(unquote(rest), unquote(btbl), unquote(depth), s2)

            {:constr_next, tag, cnt, rev, d2, s2} ->
              decode_constr_bit_f(
                unquote(rest),
                unquote(btbl),
                d2,
                tag,
                cnt,
                rev,
                s2
              )

            {:case_next, scrut, rev, d2, s2} ->
              decode_case_bit_f(
                unquote(rest),
                unquote(btbl),
                d2,
                scrut,
                rev,
                s2
              )

            {:done, root} ->
              {root, unquote(rest)}
          end
      end
    end
  end

  def decode(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)
    protocol_version = Keyword.get(opts, :protocol_version, 10)
    check_trailing = Keyword.get(opts, :check_trailing, true)
    check_builtins = Keyword.get(opts, :check_builtins, true)
    check_scope = Keyword.get(opts, :check_scope, true)

    {major, bits} = read_big_word(binary, 0, 0)
    {minor, bits} = read_big_word(bits, 0, 0)
    {patch, bits} = read_big_word(bits, 0, 0)

    has_v11 = {major, minor} >= {1, 1}

    btbl =
      if check_builtins do
        Map.get_lazy(@builtin_tables, {plutus_version, protocol_version, has_v11}, fn ->
          build_builtin_table(plutus_version, protocol_version, has_v11)
        end)
      else
        Map.fetch!(@builtin_tables, {:all, has_v11})
      end

    max_constr_fields = if protocol_version >= 11, do: @max_constr_fields_pv11, else: :infinity
    max_type_tags = if protocol_version >= 11, do: @max_type_header_tags_pv11, else: :infinity

    {term, bits} =
      if check_scope and max_constr_fields == @max_constr_fields_pv11 and
           max_type_tags == @max_type_header_tags_pv11 do
        decode_f(bits, btbl, 0, [])
      else
        ctx = {has_v11, max_constr_fields, max_type_tags, check_scope}
        decode_k(bits, btbl, ctx, 0, [])
      end

    rest = read_filler(bits)

    if check_trailing and byte_size(rest) > 0 do
      {:error, {:trailing_bytes, byte_size(rest)}}
    else
      {:ok, {:program, {major, minor, patch}, term}}
    end
  catch
    {:flat_error, reason} -> {:error, reason}
  end

  defp build_builtin_table(plutus_version, protocol_version, has_v11) do
    (for idx <- 0..302 do
       id = rem(idx, 101)
       atom = elem(@builtin_atoms, id)

       if BuiltinInfo.available?(atom, plutus_version, protocol_version) do
         cond do
           idx < 101 -> {:builtin, atom}
           idx < 202 -> {:force, {:builtin, atom}}
           true -> {:force, {:force, {:builtin, atom}}}
         end
       else
         {:not_available, atom}
       end
     end ++ [has_v11])
    |> List.to_tuple()
  end

  def unwrap_cbor(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)

    decoded =
      if plutus_version in [:v1, :v2] do
        case Cbor.decode_prefix(binary) do
          {:ok, ann, _rest} -> {:ok, ann}
          {:error, _} = err -> err
        end
      else
        Cbor.decode(binary)
      end

    case decoded do
      {:ok, %Annotated{term: {:bytes, flat_bytes}}} ->
        {:ok, flat_bytes}

      {:ok, _} ->
        {:error, :expected_cbor_bytestring}

      {:error, _} = err ->
        err
    end
  end

  def decode_turbo(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    with {:ok, flat_bytes} <- unwrap_cbor(binary, opts) do
      decode(flat_bytes, opts)
    end
  end

  def encode({:program, {major, minor, patch}, term}) do
    bits =
      <<>>
      |> write_word(major)
      |> write_word(minor)
      |> write_word(patch)
      |> encode_term(term)
      |> write_filler()

    {:ok, bits}
  catch
    {:encode_error, reason} -> {:error, reason}
  end

  defp decode_builtin(id, btbl) when id < 101 do
    case elem(btbl, id) do
      {:not_available, builtin} -> throw({:flat_error, {:builtin_not_available, builtin}})
      term -> term
    end
  end

  defp decode_builtin(_id, _btbl) do
    throw({:flat_error, :unknown_builtin_id})
  end

  defp decode_f1_builtin(id, btbl) when id < 101 do
    case elem(btbl, id + 101) do
      {:not_available, builtin} -> throw({:flat_error, {:builtin_not_available, builtin}})
      term -> term
    end
  end

  defp decode_f1_builtin(_id, _btbl) do
    throw({:flat_error, :unknown_builtin_id})
  end

  defp decode_f2_builtin(id, btbl) when id < 101 do
    case elem(btbl, id + 202) do
      {:not_available, builtin} -> throw({:flat_error, {:builtin_not_available, builtin}})
      term -> term
    end
  end

  defp decode_f2_builtin(_id, _btbl) do
    throw({:flat_error, :unknown_builtin_id})
  end

  defp decode_f(<<0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    finish_term_f(elem(@var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(<<0::4, 1::1, c0::7, 0::1, 1::7, rest::bitstring>>, btbl, depth, stack) do
    idx = bor(c0, 128)

    if idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term_f(elem(@var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(<<0::4, 1::1, c0::7, 0::1, c1::7, rest::bitstring>>, btbl, depth, stack) do
    idx = bor(c0, bsl(c1, 7))

    if idx < 1 or idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term_f({:var, idx}, rest, btbl, depth, stack)
  end

  defp decode_f(<<0::4, 0::1, idx::7, _rest::bitstring>>, _btbl, depth, _stack) do
    throw({:flat_error, {:free_variable, idx, depth}})
  end

  defp decode_f(<<0::4, rest::bitstring>>, btbl, depth, stack) do
    decode_var_word64_f(rest, 0, 0, btbl, depth, stack)
  end

  defp decode_f(<<1::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    finish_term_f(elem(@delay_var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(<<1::4, 6::4, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(@delay_error, rest, btbl, depth, stack)
  end

  defp decode_f(<<1::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:delay_lam | stack])
  end

  defp decode_f(<<1::4, 3::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@var_tuples, idx), :delay | stack])
  end

  defp decode_f(<<1::4, 3::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_builtin(id, btbl), :delay | stack])
  end

  defp decode_f(<<1::4, 3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f1_builtin(id, btbl), :delay | stack])
  end

  defp decode_f(<<1::4, 3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f2_builtin(id, btbl), :delay | stack])
  end

  defp decode_f(<<1::4, 3::4, 5::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@force_var_tuples, idx), :delay | stack])
  end

  defp decode_f(<<1::4, 3::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1, :app1, :delay | stack])
  end

  defp decode_f(<<1::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:delay | stack])
  end

  defp decode_f(<<2::4, 2::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 3, [:lam3 | stack])
  end

  defp decode_f(<<2::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 2, [:lam2 | stack])
  end

  defp decode_f(<<2::4, 1::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:lam_delay | stack])
  end

  defp decode_f(<<2::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth + 1 do
    finish_term_f(elem(@lam_var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(<<2::4, 3::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth + 1 do
    decode_f(rest, btbl, depth + 1, [elem(@var_tuples, idx), :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [decode_builtin(id, btbl), :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [decode_f1_builtin(id, btbl), :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [decode_f2_builtin(id, btbl), :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 5::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth + 1 do
    decode_f(rest, btbl, depth + 1, [elem(@force_var_tuples, idx), :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 2, [:beta_lam, :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:app1, :app1, :lam | stack])
  end

  defp decode_f(<<2::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:app1, :lam | stack])
  end

  defp decode_f(<<2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:lam | stack])
  end

  defp decode_f(
         <<3::4, 0::4, 0::1, idx1::7, 0::4, 0::1, idx2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx1 >= 1 and idx1 <= 64 and idx2 >= 1 and idx2 <= 64 and idx1 <= depth and
              idx2 <= depth do
    finish_term_f(
      elem(@app_vv_64, bsl(idx1 - 1, 6) + idx2 - 1),
      rest,
      btbl,
      depth,
      stack
    )
  end

  defp decode_f(
         <<3::4, 0::4, 0::1, idx1::7, 0::4, 0::1, idx2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx1 >= 1 and idx1 <= depth and idx2 >= 1 and idx2 <= depth do
    finish_term_f(
      {:apply, elem(@var_tuples, idx1), elem(@var_tuples, idx2)},
      rest,
      btbl,
      depth,
      stack
    )
  end

  defp decode_f(
         <<3::4, 0::4, 0::1, idx::7, 4::4, 1::1, 3::4, 0::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    term =
      if idx <= 64,
        do: elem(@app_v_unit_64, idx - 1),
        else: {:apply, elem(@var_tuples, idx), @con_unit}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(<<3::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@var_tuples, idx) | stack])
  end

  defp decode_f(
         <<3::4, 7::4, id::7, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    b = decode_builtin(id, btbl)

    term =
      if idx <= 32,
        do: elem(@app_bv_32, bsl(id, 5) + idx - 1),
        else: {:apply, b, elem(@var_tuples, idx)}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(
         <<3::4, 7::4, id::7, 4::4, 1::1, 0::4, 0::1, 0::1, u::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    b = decode_builtin(id, btbl)

    term =
      if u < 32,
        do: elem(@app_b_int_32, bsl(id, 5) + u),
        else: {:apply, b, elem(@int_u7_cons, u)}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(<<3::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    b = decode_builtin(id, btbl)
    decode_f(rest, btbl, depth, [b | stack])
  end

  defp decode_f(
         <<3::4, 5::4, 7::4, id::7, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    f1b = decode_f1_builtin(id, btbl)

    term =
      if idx <= 32,
        do: elem(@app_f1b_v_32, bsl(id, 5) + idx - 1),
        else: {:apply, f1b, elem(@var_tuples, idx)}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(<<3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f1_builtin(id, btbl) | stack])
  end

  defp decode_f(
         <<3::4, 5::4, 5::4, 7::4, id::7, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    f2b = decode_f2_builtin(id, btbl)

    term =
      if idx <= 32,
        do: elem(@app_f2b_v_32, bsl(id, 5) + idx - 1),
        else: {:apply, f2b, elem(@var_tuples, idx)}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(<<3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f2_builtin(id, btbl) | stack])
  end

  defp decode_f(
         <<3::4, 5::4, 0::4, 0::1, i1::7, 0::4, 0::1, i2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when i1 >= 1 and i1 <= 32 and i2 >= 1 and i2 <= 32 and i1 <= depth and i2 <= depth do
    finish_term_f(
      elem(@app_fv_v_32, bsl(i1 - 1, 5) + i2 - 1),
      rest,
      btbl,
      depth,
      stack
    )
  end

  defp decode_f(
         <<3::4, 5::4, 0::4, 0::1, i1::7, 0::4, 0::1, i2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when i1 >= 1 and i1 <= depth and i2 >= 1 and i2 <= depth do
    finish_term_f(
      {:apply, elem(@force_var_tuples, i1), elem(@var_tuples, i2)},
      rest,
      btbl,
      depth,
      stack
    )
  end

  defp decode_f(
         <<3::4, 5::4, 0::4, 0::1, idx::7, 4::4, 1::1, 3::4, 0::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    term =
      if idx <= 64,
        do: elem(@app_fv_unit_64, idx - 1),
        else: {:apply, elem(@force_var_tuples, idx), @con_unit}

    finish_term_f(term, rest, btbl, depth, stack)
  end

  defp decode_f(<<3::4, 5::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@force_var_tuples, idx) | stack])
  end

  defp decode_f(
         <<3::4, 5::4, 0::4, 1::1, c0::7, 0::1, 1::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    idx = bor(c0, 128)

    if idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    decode_f(rest, btbl, depth, [elem(@force_var_tuples, idx) | stack])
  end

  defp decode_f(
         <<3::4, 3::4, 0::4, 0::1, i1::7, 0::4, 0::1, i2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when i1 >= 1 and i1 <= 64 and i2 >= 1 and i2 <= 64 and i1 <= depth and i2 <= depth do
    decode_f(
      rest,
      btbl,
      depth,
      [elem(@app_vv_64, bsl(i1 - 1, 6) + i2 - 1) | stack]
    )
  end

  defp decode_f(
         <<3::4, 3::4, 0::4, 0::1, i1::7, 0::4, 0::1, i2::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when i1 >= 1 and i1 <= depth and i2 >= 1 and i2 <= depth do
    decode_f(
      rest,
      btbl,
      depth,
      [{:apply, elem(@var_tuples, i1), elem(@var_tuples, i2)} | stack]
    )
  end

  defp decode_f(
         <<3::4, 3::4, 7::4, id::7, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    b = decode_builtin(id, btbl)

    term =
      if idx <= 32,
        do: elem(@app_bv_32, bsl(id, 5) + idx - 1),
        else: {:apply, b, elem(@var_tuples, idx)}

    decode_f(rest, btbl, depth, [term | stack])
  end

  defp decode_f(<<3::4, 3::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@var_tuples, idx), :app1 | stack])
  end

  defp decode_f(<<3::4, 3::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_builtin(id, btbl), :app1 | stack])
  end

  defp decode_f(<<3::4, 3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f1_builtin(id, btbl), :app1 | stack])
  end

  defp decode_f(<<3::4, 3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f2_builtin(id, btbl), :app1 | stack])
  end

  defp decode_f(<<3::4, 3::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:beta_lam, :app1 | stack])
  end

  defp decode_f(<<3::4, 2::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth + 1, [:beta_lam | stack])
  end

  defp decode_f(<<3::4, 3::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1, :app1, :app1 | stack])
  end

  defp decode_f(<<3::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1, :app1 | stack])
  end

  defp decode_f(<<3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1 | stack])
  end

  defp decode_f(<<4::4, 1::1, 0::4, 0::1, 0::1, u::7, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(elem(@int_u7_cons, u), rest, btbl, depth, stack)
  end

  defp decode_f(
         <<4::4, 1::1, 0::4, 0::1, 1::1, c0::7, 0::1, c1::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    finish_term_f({:con, :integer, unzigzag(bor(c0, bsl(c1, 7)))}, rest, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 0::4, 0::1, rest::bitstring>>, btbl, depth, stack) do
    {n, rest2} = read_integer(rest)
    finish_term_f({:con, :integer, n}, rest2, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 1::4, 0::1, rest::bitstring>>, btbl, depth, stack) do
    {bin, rest2} = read_bytes(rest)
    finish_term_f({:con, :bytestring, bin}, rest2, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 2::4, 0::1, rest::bitstring>>, btbl, depth, stack) do
    {bin, rest2} = read_bytes(rest)

    if String.valid?(bin) do
      finish_term_f({:con, :string, bin}, rest2, btbl, depth, stack)
    else
      throw({:flat_error, :invalid_utf8})
    end
  end

  defp decode_f(<<4::4, 1::1, 3::4, 0::1, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(@con_unit, rest, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 4::4, 0::1, 0::1, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(@con_false, rest, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 4::4, 0::1, 1::1, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(@con_true, rest, btbl, depth, stack)
  end

  defp decode_f(<<4::4, 1::1, 8::4, 0::1, rest::bitstring>>, btbl, depth, stack) do
    {cbor_bytes, rest2} = read_bytes(rest)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> finish_term_f({:con, :data, data}, rest2, btbl, depth, stack)
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_f(
         <<4::4, 1::1, 7::4, 1::1, 5::4, 1::1, 8::4, 0::1, 0::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    finish_term_f(@con_empty_list_data, rest, btbl, depth, stack)
  end

  defp decode_f(
         <<4::4, 1::1, 7::4, 1::1, 5::4, 1::1, 8::4, 0::1, 1::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    {items, rest2} = decode_const_data_list(rest, [])
    finish_term_f({:con, {:list, :data}, items}, rest2, btbl, depth, stack)
  end

  defp decode_f(
         <<4::4, 1::1, 7::4, 1::1, 5::4, 1::1, 7::4, 1::1, 7::4, 1::1, 6::4, 1::1, 8::4, 1::1,
           8::4, 0::1, 0::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    finish_term_f(@con_empty_list_pair_data, rest, btbl, depth, stack)
  end

  defp decode_f(
         <<4::4, 1::1, 7::4, 1::1, 5::4, 1::1, 7::4, 1::1, 7::4, 1::1, 6::4, 1::1, 8::4, 1::1,
           8::4, 0::1, 1::1, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    {pairs, rest2} = decode_const_pair_data_list(rest, [])
    finish_term_f({:con, {:list, {:pair, :data, :data}}, pairs}, rest2, btbl, depth, stack)
  end

  defp decode_f(<<4::4, rest::bitstring>>, btbl, depth, stack) do
    {con, rest2} = decode_constant(rest, @max_type_header_tags_pv11)
    finish_term_f(con, rest2, btbl, depth, stack)
  end

  defp decode_f(<<5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(decode_f2_builtin(id, btbl), rest, btbl, depth, stack)
  end

  defp decode_f(<<5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(decode_f1_builtin(id, btbl), rest, btbl, depth, stack)
  end

  defp decode_f(<<5::4, 0::4, 0::1, idx::7, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    finish_term_f(elem(@force_var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(
         <<5::4, 0::4, 1::1, c0::7, 0::1, 1::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       ) do
    idx = bor(c0, 128)

    if idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term_f(elem(@force_var_tuples, idx), rest, btbl, depth, stack)
  end

  defp decode_f(
         <<5::4, 3::4, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@var_tuples, idx), :force | stack])
  end

  defp decode_f(
         <<5::4, 3::4, 5::4, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         depth,
         stack
       )
       when idx >= 1 and idx <= depth do
    decode_f(rest, btbl, depth, [elem(@force_var_tuples, idx), :force | stack])
  end

  defp decode_f(<<5::4, 3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_f1_builtin(id, btbl), :force | stack])
  end

  defp decode_f(<<5::4, 3::4, 7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [decode_builtin(id, btbl), :force | stack])
  end

  defp decode_f(<<5::4, 3::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1, :app1, :force | stack])
  end

  defp decode_f(<<5::4, 3::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:app1, :force | stack])
  end

  defp decode_f(<<5::4, rest::bitstring>>, btbl, depth, stack) do
    decode_f(rest, btbl, depth, [:force | stack])
  end

  defp decode_f(<<6::4, rest::bitstring>>, _btbl, _depth, []) do
    {:error, rest}
  end

  defp decode_f(<<6::4, rest::bitstring>>, btbl, depth, [:app1 | s]) do
    decode_f(rest, btbl, depth, [:__app_err | s])
  end

  defp decode_f(<<6::4, rest::bitstring>>, btbl, depth, [:beta_lam | s]) do
    decode_f(rest, btbl, depth - 1, [@lam_error | s])
  end

  defp decode_f(<<6::4, rest::bitstring>>, btbl, depth, [:lam, :app1 | s]) do
    decode_f(rest, btbl, depth - 1, [@lam_error | s])
  end

  defp decode_f(<<6::4, rest::bitstring>>, btbl, depth, stack) do
    case reduce_stack(:error, depth, false, stack) do
      [d2 | s2] when is_integer(d2) ->
        decode_f(rest, btbl, d2, s2)

      [_ | _] = s2 ->
        decode_f(rest, btbl, depth, s2)

      {:constr_next, tag, cnt, rev, d2, s2} ->
        decode_constr_bit_f(rest, btbl, d2, tag, cnt, rev, s2)

      {:case_next, scrut, rev, d2, s2} ->
        decode_case_bit_f(rest, btbl, d2, scrut, rev, s2)

      {:done, root} ->
        {root, rest}
    end
  end

  defp decode_f(<<7::4, id::7, rest::bitstring>>, btbl, depth, stack) do
    finish_term_f(decode_builtin(id, btbl), rest, btbl, depth, stack)
  end

  defp decode_f(<<8::4, 0::1, tag::7, 0::1, rest::bitstring>>, btbl, depth, stack) do
    unless elem(btbl, 303), do: throw({:flat_error, :constr_not_available})
    val = if tag <= 15, do: elem(@constr_empty_tuples, tag), else: {:constr, tag, []}
    finish_term_f(val, rest, btbl, depth, stack)
  end

  defp decode_f(<<8::4, 0::1, tag::7, 1::1, rest::bitstring>>, btbl, depth, stack) do
    unless elem(btbl, 303), do: throw({:flat_error, :constr_not_available})
    decode_f(rest, btbl, depth, [{:__constr, tag, 0, []} | stack])
  end

  defp decode_f(<<8::4, rest::bitstring>>, btbl, depth, stack) do
    unless elem(btbl, 303), do: throw({:flat_error, :constr_not_available})
    {tag, rest1} = read_word64(rest, 0, 0)

    if tag > @max_uint64 do
      throw({:flat_error, :invalid_constr_tag})
    end

    decode_constr_bit_f(rest1, btbl, depth, tag, 0, [], stack)
  end

  defp decode_f(<<9::4, 0::4, 0::1, idx::7, 0::1, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    unless elem(btbl, 303), do: throw({:flat_error, :case_not_available})
    finish_term_f({:case, elem(@var_tuples, idx), {}}, rest, btbl, depth, stack)
  end

  defp decode_f(<<9::4, 0::4, 0::1, idx::7, 1::1, rest::bitstring>>, btbl, depth, stack)
       when idx >= 1 and idx <= depth do
    unless elem(btbl, 303), do: throw({:flat_error, :case_not_available})
    decode_f(rest, btbl, depth, [{:__case_br, elem(@var_tuples, idx), []} | stack])
  end

  defp decode_f(<<9::4, rest::bitstring>>, btbl, depth, stack) do
    unless elem(btbl, 303), do: throw({:flat_error, :case_not_available})
    decode_f(rest, btbl, depth, [:case_scrut | stack])
  end

  defp decode_f(<<tag::4, _::bitstring>>, _btbl, _depth, _stack) do
    throw({:flat_error, {:unknown_term_tag, tag}})
  end

  defp decode_f(_, _btbl, _depth, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_var_word64_f(<<1::1, _chunk::7, _rest::bitstring>>, _acc, 63, _btbl, _depth, _stack) do
    throw({:flat_error, :word64_overflow})
  end

  defp decode_var_word64_f(<<0::1, chunk::7, _rest::bitstring>>, _acc, 63, _btbl, _depth, _stack)
       when chunk > 1 do
    throw({:flat_error, :word64_overflow})
  end

  defp decode_var_word64_f(
         <<0::1, chunk::7, rest::bitstring>>,
         acc,
         63,
         btbl,
         depth,
         stack
       ) do
    idx = bor(acc, bsl(chunk, 63))

    if idx < 1 or idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term_f({:var, idx}, rest, btbl, depth, stack)
  end

  defp decode_var_word64_f(<<1::1, chunk::7, rest::bitstring>>, acc, shift, btbl, depth, stack) do
    decode_var_word64_f(rest, bor(acc, bsl(chunk, shift)), shift + 7, btbl, depth, stack)
  end

  defp decode_var_word64_f(<<0::1, chunk::7, rest::bitstring>>, acc, shift, btbl, depth, stack) do
    idx = bor(acc, bsl(chunk, shift))

    if idx < 1 or idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term_f({:var, idx}, rest, btbl, depth, stack)
  end

  defp decode_var_word64_f(_, _acc, _shift, _btbl, _depth, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_constr_bit_f(<<0::1, rest::bitstring>>, btbl, depth, tag, _cnt, [a], stack) do
    finish_term_f({:constr, tag, [a]}, rest, btbl, depth, stack)
  end

  defp decode_constr_bit_f(<<0::1, rest::bitstring>>, btbl, depth, tag, _cnt, [b, a], stack) do
    finish_term_f({:constr, tag, [a, b]}, rest, btbl, depth, stack)
  end

  defp decode_constr_bit_f(
         <<0::1, rest::bitstring>>,
         btbl,
         depth,
         tag,
         _cnt,
         [c, b, a],
         stack
       ) do
    finish_term_f({:constr, tag, [a, b, c]}, rest, btbl, depth, stack)
  end

  defp decode_constr_bit_f(
         <<0::1, rest::bitstring>>,
         btbl,
         depth,
         tag,
         _cnt,
         [d, c, b, a],
         stack
       ) do
    finish_term_f({:constr, tag, [a, b, c, d]}, rest, btbl, depth, stack)
  end

  defp decode_constr_bit_f(<<0::1, rest::bitstring>>, btbl, depth, tag, cnt, rev, stack) do
    if cnt > @max_constr_fields_pv11 do
      throw({:flat_error, :constructor_too_wide})
    end

    finish_term_f({:constr, tag, :lists.reverse(rev)}, rest, btbl, depth, stack)
  end

  defp decode_constr_bit_f(<<1::1, rest::bitstring>>, btbl, depth, tag, cnt, rev, stack) do
    decode_f(rest, btbl, depth, [{:__constr, tag, cnt, rev} | stack])
  end

  defp decode_constr_bit_f(_, _btbl, _depth, _tag, _cnt, _rev, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_case_bit_f(<<0::1, rest::bitstring>>, btbl, depth, scrut, [b1], stack) do
    finish_term_f({:case, scrut, {b1}}, rest, btbl, depth, stack)
  end

  defp decode_case_bit_f(<<0::1, rest::bitstring>>, btbl, depth, scrut, [b2, b1], stack) do
    finish_term_f({:case, scrut, {b1, b2}}, rest, btbl, depth, stack)
  end

  defp decode_case_bit_f(<<0::1, rest::bitstring>>, btbl, depth, scrut, [b3, b2, b1], stack) do
    finish_term_f({:case, scrut, {b1, b2, b3}}, rest, btbl, depth, stack)
  end

  defp decode_case_bit_f(
         <<0::1, rest::bitstring>>,
         btbl,
         depth,
         scrut,
         [b4, b3, b2, b1],
         stack
       ) do
    finish_term_f({:case, scrut, {b1, b2, b3, b4}}, rest, btbl, depth, stack)
  end

  defp decode_case_bit_f(<<0::1, rest::bitstring>>, btbl, depth, scrut, rev, stack) do
    branches = rev |> :lists.reverse() |> List.to_tuple()
    finish_term_f({:case, scrut, branches}, rest, btbl, depth, stack)
  end

  defp decode_case_bit_f(<<1::1, rest::bitstring>>, btbl, depth, scrut, rev, stack) do
    decode_f(rest, btbl, depth, [{:__case_br, scrut, rev} | stack])
  end

  defp decode_case_bit_f(_, _btbl, _depth, _scrut, _rev, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_k(
         <<0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term(elem(@var_tuples, idx), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(
         <<0::4, 1::1, c0::7, 0::1, 1::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    idx = bor(c0, 128)

    if check_scope and idx > depth do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term(elem(@var_tuples, idx), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(
         <<0::4, 1::1, c0::7, 0::1, c1::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    idx = bor(c0, bsl(c1, 7))

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term({:var, idx}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<0::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_var_word64_k(rest, 0, 0, btbl, ctx, depth, stack)
  end

  defp decode_k(<<1::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [:delay | stack])
  end

  defp decode_k(<<2::4, 2::4, 2::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth + 3, [:lam3 | stack])
  end

  defp decode_k(<<2::4, 2::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth + 2, [:lam2 | stack])
  end

  defp decode_k(<<2::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth + 1, [:lam | stack])
  end

  defp decode_k(
         <<3::4, 0::4, 0::1, idx1::7, 0::4, 0::1, idx2::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    if check_scope and (idx1 < 1 or idx1 > depth) do
      throw({:flat_error, {:free_variable, idx1, depth}})
    end

    if check_scope and (idx2 < 1 or idx2 > depth) do
      throw({:flat_error, {:free_variable, idx2, depth}})
    end

    finish_term(
      {:apply, elem(@var_tuples, idx1), elem(@var_tuples, idx2)},
      rest,
      btbl,
      ctx,
      depth,
      stack
    )
  end

  defp decode_k(
         <<3::4, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    decode_k(rest, btbl, ctx, depth, [elem(@var_tuples, idx) | stack])
  end

  defp decode_k(
         <<3::4, 7::4, id::7, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    b = decode_builtin(id, btbl)

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term({:apply, b, elem(@var_tuples, idx)}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<3::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    b = decode_builtin(id, btbl)
    decode_k(rest, btbl, ctx, depth, [b | stack])
  end

  defp decode_k(<<3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [decode_f1_builtin(id, btbl) | stack])
  end

  defp decode_k(<<3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [decode_f2_builtin(id, btbl) | stack])
  end

  defp decode_k(<<3::4, 2::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth + 1, [:beta_lam | stack])
  end

  defp decode_k(<<3::4, 3::4, 3::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [:app1, :app1, :app1 | stack])
  end

  defp decode_k(<<3::4, 3::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [:app1, :app1 | stack])
  end

  defp decode_k(<<3::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [:app1 | stack])
  end

  defp decode_k(
         <<4::4, 1::1, 0::4, 0::1, 0::1, u::7, rest::bitstring>>,
         btbl,
         ctx,
         depth,
         stack
       ) do
    finish_term(elem(@int_u7_cons, u), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(
         <<4::4, 1::1, 0::4, 0::1, 1::1, c0::7, 0::1, c1::7, rest::bitstring>>,
         btbl,
         ctx,
         depth,
         stack
       ) do
    finish_term({:con, :integer, unzigzag(bor(c0, bsl(c1, 7)))}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 0::4, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    {n, rest2} = read_integer(rest)
    finish_term({:con, :integer, n}, rest2, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 1::4, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    {bin, rest2} = read_bytes(rest)
    finish_term({:con, :bytestring, bin}, rest2, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 2::4, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    {bin, rest2} = read_bytes(rest)

    if String.valid?(bin) do
      finish_term({:con, :string, bin}, rest2, btbl, ctx, depth, stack)
    else
      throw({:flat_error, :invalid_utf8})
    end
  end

  defp decode_k(<<4::4, 1::1, 3::4, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term({:con, :unit, :unit}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 4::4, 0::1, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term({:con, :bool, false}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 4::4, 0::1, 1::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term({:con, :bool, true}, rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<4::4, 1::1, 8::4, 0::1, rest::bitstring>>, btbl, ctx, depth, stack) do
    {cbor_bytes, rest2} = read_bytes(rest)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> finish_term({:con, :data, data}, rest2, btbl, ctx, depth, stack)
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_k(
         <<4::4, rest::bitstring>>,
         btbl,
         {_v11, _mc, max_type_tags, _cs} = ctx,
         depth,
         stack
       ) do
    {con, rest2} = decode_constant(rest, max_type_tags)
    finish_term(con, rest2, btbl, ctx, depth, stack)
  end

  defp decode_k(<<5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term(decode_f2_builtin(id, btbl), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term(decode_f1_builtin(id, btbl), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<5::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    decode_k(rest, btbl, ctx, depth, [:force | stack])
  end

  defp decode_k(<<6::4, rest::bitstring>>, btbl, ctx, depth, [:app1 | s]) do
    decode_k(rest, btbl, ctx, depth, [:__app_err | s])
  end

  defp decode_k(<<6::4, rest::bitstring>>, btbl, ctx, depth, stack) do
    case reduce_stack(:error, depth, false, stack) do
      [d2 | s2] when is_integer(d2) ->
        decode_k(rest, btbl, ctx, d2, s2)

      [_ | _] = s2 ->
        decode_k(rest, btbl, ctx, depth, s2)

      {:constr_next, tag, cnt, rev, d2, s2} ->
        decode_constr_bit_k(rest, btbl, ctx, d2, tag, cnt, rev, s2)

      {:case_next, scrut, rev, d2, s2} ->
        decode_case_bit_k(rest, btbl, ctx, d2, scrut, rev, s2)

      {:done, root} ->
        {root, rest}
    end
  end

  defp decode_k(<<7::4, id::7, rest::bitstring>>, btbl, ctx, depth, stack) do
    finish_term(decode_builtin(id, btbl), rest, btbl, ctx, depth, stack)
  end

  defp decode_k(<<8::4, rest::bitstring>>, btbl, {has_v11, _mc, _mt, _cs} = ctx, depth, stack) do
    unless has_v11 do
      throw({:flat_error, :constr_not_available})
    end

    {tag, rest1} = read_word64(rest, 0, 0)

    if tag > @max_uint64 do
      throw({:flat_error, :invalid_constr_tag})
    end

    decode_constr_bit_k(rest1, btbl, ctx, depth, tag, 0, [], stack)
  end

  defp decode_k(<<9::4, rest::bitstring>>, btbl, {has_v11, _mc, _mt, _cs} = ctx, depth, stack) do
    unless has_v11 do
      throw({:flat_error, :case_not_available})
    end

    decode_k(rest, btbl, ctx, depth, [:case_scrut | stack])
  end

  defp decode_k(<<tag::4, _::bitstring>>, _btbl, _ctx, _depth, _stack) do
    throw({:flat_error, {:unknown_term_tag, tag}})
  end

  defp decode_k(_, _btbl, _ctx, _depth, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_var_word64_k(
         <<1::1, _chunk::7, _rest::bitstring>>,
         _acc,
         63,
         _btbl,
         _ctx,
         _depth,
         _stack
       ) do
    throw({:flat_error, :word64_overflow})
  end

  defp decode_var_word64_k(
         <<0::1, chunk::7, _rest::bitstring>>,
         _acc,
         63,
         _btbl,
         _ctx,
         _depth,
         _stack
       )
       when chunk > 1 do
    throw({:flat_error, :word64_overflow})
  end

  defp decode_var_word64_k(
         <<0::1, chunk::7, rest::bitstring>>,
         acc,
         63,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    idx = bor(acc, bsl(chunk, 63))

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term({:var, idx}, rest, btbl, ctx, depth, stack)
  end

  defp decode_var_word64_k(
         <<1::1, chunk::7, rest::bitstring>>,
         acc,
         shift,
         btbl,
         ctx,
         depth,
         stack
       ) do
    decode_var_word64_k(
      rest,
      bor(acc, bsl(chunk, shift)),
      shift + 7,
      btbl,
      ctx,
      depth,
      stack
    )
  end

  defp decode_var_word64_k(
         <<0::1, chunk::7, rest::bitstring>>,
         acc,
         shift,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth,
         stack
       ) do
    idx = bor(acc, bsl(chunk, shift))

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    finish_term({:var, idx}, rest, btbl, ctx, depth, stack)
  end

  defp decode_var_word64_k(_, _acc, _shift, _btbl, _ctx, _depth, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_constr_bit_k(
         <<0::1, rest::bitstring>>,
         btbl,
         {_v11, max_fields, _mt, _cs} = ctx,
         depth,
         tag,
         cnt,
         rev,
         stack
       ) do
    if max_fields != :infinity and cnt > max_fields do
      throw({:flat_error, :constructor_too_wide})
    end

    finish_term({:constr, tag, :lists.reverse(rev)}, rest, btbl, ctx, depth, stack)
  end

  defp decode_constr_bit_k(
         <<1::1, rest::bitstring>>,
         btbl,
         ctx,
         depth,
         tag,
         cnt,
         rev,
         stack
       ) do
    decode_k(rest, btbl, ctx, depth, [{:__constr, tag, cnt, rev} | stack])
  end

  defp decode_constr_bit_k(_, _btbl, _ctx, _depth, _tag, _cnt, _rev, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_case_bit_k(<<0::1, rest::bitstring>>, btbl, ctx, depth, scrut, rev, stack) do
    branches = rev |> :lists.reverse() |> List.to_tuple()
    finish_term({:case, scrut, branches}, rest, btbl, ctx, depth, stack)
  end

  defp decode_case_bit_k(<<1::1, rest::bitstring>>, btbl, ctx, depth, scrut, rev, stack) do
    decode_k(rest, btbl, ctx, depth, [{:__case_br, scrut, rev} | stack])
  end

  defp decode_case_bit_k(_, _btbl, _ctx, _depth, _scrut, _rev, _stack) do
    throw({:flat_error, :unexpected_eof})
  end

  defp reduce_stack(val, _depth, _changed, []), do: {:done, val}

  defp reduce_stack(val, depth, _changed, [:lam | s]),
    do: reduce_stack({:lam, val}, depth - 1, true, s)

  defp reduce_stack(val, depth, _changed, [:lam2 | s]),
    do: reduce_stack({:lam, {:lam, val}}, depth - 2, true, s)

  defp reduce_stack(val, depth, _changed, [:lam3 | s]),
    do: reduce_stack({:lam, {:lam, {:lam, val}}}, depth - 3, true, s)

  defp reduce_stack(val, depth, _changed, [:beta_lam | s]),
    do: [depth - 1, {:lam, val} | s]

  defp reduce_stack(val, depth, _changed, [:delay_lam | s]),
    do: reduce_stack({:delay, {:lam, val}}, depth - 1, true, s)

  defp reduce_stack(val, depth, _changed, [:lam_delay | s]),
    do: reduce_stack({:lam, {:delay, val}}, depth - 1, true, s)

  defp reduce_stack(val, depth, changed, [:delay | s]),
    do: reduce_stack({:delay, val}, depth, changed, s)

  defp reduce_stack(val, depth, changed, [:force | s]),
    do: reduce_stack({:force, val}, depth, changed, s)

  defp reduce_stack(:error, depth, true, [:app1 | s]), do: [depth, :__app_err | s]
  defp reduce_stack(:error, _depth, false, [:app1 | s]), do: [:__app_err | s]
  defp reduce_stack(val, depth, true, [:app1 | s]), do: [depth, val | s]
  defp reduce_stack(val, _depth, false, [:app1 | s]), do: [val | s]

  defp reduce_stack(val, depth, changed, [:__app_err | s]),
    do: reduce_stack({:apply, :error, val}, depth, changed, s)

  defp reduce_stack(val, depth, _changed, [{:__constr, tag, cnt, rev} | s]),
    do: {:constr_next, tag, cnt + 1, [val | rev], depth, s}

  defp reduce_stack(val, depth, _changed, [:case_scrut | s]),
    do: {:case_next, val, [], depth, s}

  defp reduce_stack(val, depth, _changed, [{:__case_br, scrut, rev} | s]),
    do: {:case_next, scrut, [val | rev], depth, s}

  defp reduce_stack(val, depth, changed, [fun | s]) when is_tuple(fun),
    do: reduce_stack({:apply, fun, val}, depth, changed, s)

  defp decode_constant(<<0::1, _rest::bitstring>>, _max_type_tags) do
    throw({:flat_error, :missing_type_tag})
  end

  defp decode_constant(bits, max_type_tags) do
    {tags, count, rest} = read_type_tags(bits, 0, [])

    if max_type_tags != :infinity and count > max_type_tags do
      throw({:flat_error, :type_header_too_long})
    end

    case parse_type_tags(tags) do
      {:ok, type, []} ->
        {val, rest2} = decode_constant_value(rest, type)
        {{:con, type, val}, rest2}

      {:ok, _type, _remaining} ->
        throw({:flat_error, {:unknown_type_tags, tags}})

      {:error, reason} ->
        throw({:flat_error, reason})
    end
  end

  defp read_type_tags(<<0::1, rest::bitstring>>, count, acc) do
    {:lists.reverse(acc), count, rest}
  end

  defp read_type_tags(<<1::1, tag::4, rest::bitstring>>, count, acc) do
    read_type_tags(rest, count + 1, [tag | acc])
  end

  defp read_type_tags(_, _count, _acc) do
    throw({:flat_error, :unexpected_eof})
  end

  defp parse_type_tags([0 | rest]), do: {:ok, :integer, rest}
  defp parse_type_tags([1 | rest]), do: {:ok, :bytestring, rest}
  defp parse_type_tags([2 | rest]), do: {:ok, :string, rest}
  defp parse_type_tags([3 | rest]), do: {:ok, :unit, rest}
  defp parse_type_tags([4 | rest]), do: {:ok, :bool, rest}
  defp parse_type_tags([8 | rest]), do: {:ok, :data, rest}
  defp parse_type_tags([9 | rest]), do: {:ok, :bls12_381_g1_element, rest}
  defp parse_type_tags([10 | rest]), do: {:ok, :bls12_381_g2_element, rest}
  defp parse_type_tags([11 | rest]), do: {:ok, :bls12_381_ml_result, rest}
  defp parse_type_tags([13 | rest]), do: {:ok, :value, rest}

  defp parse_type_tags([7, 5 | rest]) do
    with {:ok, inner, rest} <- parse_type_tags(rest) do
      {:ok, {:list, inner}, rest}
    end
  end

  defp parse_type_tags([7, 12 | rest]) do
    with {:ok, inner, rest} <- parse_type_tags(rest) do
      {:ok, {:array, inner}, rest}
    end
  end

  defp parse_type_tags([7, 7, 6 | rest]) do
    with {:ok, t1, rest} <- parse_type_tags(rest),
         {:ok, t2, rest} <- parse_type_tags(rest) do
      {:ok, {:pair, t1, t2}, rest}
    end
  end

  defp parse_type_tags([]), do: {:error, :missing_type_tag}
  defp parse_type_tags(other), do: {:error, {:unknown_type_tags, other}}

  defp decode_constant_value(bits, :integer), do: read_integer(bits)
  defp decode_constant_value(bits, :bytestring), do: read_bytes(bits)

  defp decode_constant_value(bits, :string) do
    {bin, rest} = read_bytes(bits)

    if String.valid?(bin) do
      {bin, rest}
    else
      throw({:flat_error, :invalid_utf8})
    end
  end

  defp decode_constant_value(bits, :unit), do: {:unit, bits}

  defp decode_constant_value(<<0::1, rest::bitstring>>, :bool), do: {false, rest}
  defp decode_constant_value(<<1::1, rest::bitstring>>, :bool), do: {true, rest}
  defp decode_constant_value(_, :bool), do: throw({:flat_error, :unexpected_eof})

  defp decode_constant_value(bits, {:list, inner}) do
    decode_const_list(bits, inner, [])
  end

  defp decode_constant_value(bits, {:array, inner}) do
    {items, rest} = decode_const_list(bits, inner, [])
    {List.to_tuple(items), rest}
  end

  defp decode_constant_value(bits, {:pair, t1, t2}) do
    {v1, rest1} = decode_constant_value(bits, t1)
    {v2, rest2} = decode_constant_value(rest1, t2)
    {{v1, v2}, rest2}
  end

  defp decode_constant_value(bits, :data) do
    {cbor_bytes, rest} = read_bytes(bits)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> {data, rest}
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_constant_value(_bits, type)
       when type in [:bls12_381_g1_element, :bls12_381_g2_element, :bls12_381_ml_result] do
    throw({:flat_error, :bls_value_not_supported})
  end

  defp decode_constant_value(bits, :value) do
    {entries, rest} = read_value_entries(bits, [])

    case Value.from_entries(entries) do
      {:ok, val} -> {val, rest}
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_const_list(<<0::1, rest::bitstring>>, _inner, acc) do
    {:lists.reverse(acc), rest}
  end

  defp decode_const_list(<<1::1, rest::bitstring>>, inner, acc) do
    {item, rest1} = decode_constant_value(rest, inner)
    decode_const_list(rest1, inner, [item | acc])
  end

  defp decode_const_list(_, _inner, _acc) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_const_data_list(bits, acc) do
    {cbor_bytes, rest1} = read_bytes(bits)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> decode_const_data_list_next(rest1, [data | acc])
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_const_data_list_next(<<0::1, rest::bitstring>>, [a]), do: {[a], rest}
  defp decode_const_data_list_next(<<0::1, rest::bitstring>>, [b, a]), do: {[a, b], rest}

  defp decode_const_data_list_next(<<0::1, rest::bitstring>>, acc),
    do: {:lists.reverse(acc), rest}

  defp decode_const_data_list_next(<<1::1, rest::bitstring>>, acc),
    do: decode_const_data_list(rest, acc)

  defp decode_const_data_list_next(_, _acc),
    do: throw({:flat_error, :unexpected_eof})

  defp decode_const_pair_data_list(bits, acc) do
    {b1, r1} = read_bytes(bits)

    k =
      case Data.from_cbor(b1) do
        {:ok, d} -> d
        {:error, reason} -> throw({:flat_error, reason})
      end

    {b2, r2} = read_bytes(r1)

    v =
      case Data.from_cbor(b2) do
        {:ok, d} -> d
        {:error, reason} -> throw({:flat_error, reason})
      end

    decode_const_pair_data_list_next(r2, [{k, v} | acc])
  end

  defp decode_const_pair_data_list_next(<<0::1, rest::bitstring>>, [a]), do: {[a], rest}
  defp decode_const_pair_data_list_next(<<0::1, rest::bitstring>>, [b, a]), do: {[a, b], rest}

  defp decode_const_pair_data_list_next(<<0::1, rest::bitstring>>, acc),
    do: {:lists.reverse(acc), rest}

  defp decode_const_pair_data_list_next(<<1::1, rest::bitstring>>, acc),
    do: decode_const_pair_data_list(rest, acc)

  defp decode_const_pair_data_list_next(_, _acc),
    do: throw({:flat_error, :unexpected_eof})

  defp read_value_entries(<<0::1, rest::bitstring>>, acc), do: {:lists.reverse(acc), rest}

  defp read_value_entries(<<1::1, rest::bitstring>>, acc) do
    {ccy, rest1} = read_bytes(rest)
    {tokens, rest2} = read_value_tokens(rest1, [])
    read_value_entries(rest2, [{ccy, tokens} | acc])
  end

  defp read_value_entries(_, _acc), do: throw({:flat_error, :unexpected_eof})

  defp read_value_tokens(<<0::1, rest::bitstring>>, acc), do: {:lists.reverse(acc), rest}

  defp read_value_tokens(<<1::1, rest::bitstring>>, acc) do
    {tok, rest1} = read_bytes(rest)
    {qty, rest2} = read_integer(rest1)
    read_value_tokens(rest2, [{tok, qty} | acc])
  end

  defp read_value_tokens(_, _acc), do: throw({:flat_error, :unexpected_eof})

  defp read_word64(<<1::1, _chunk::7, _rest::bitstring>>, _acc, 63) do
    throw({:flat_error, :word64_overflow})
  end

  defp read_word64(<<0::1, chunk::7, _rest::bitstring>>, _acc, 63) when chunk > 1 do
    throw({:flat_error, :word64_overflow})
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, 63) do
    {bor(acc, bsl(chunk, 63)), rest}
  end

  defp read_word64(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_word64(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_word64(_, _acc, _shift), do: throw({:flat_error, :unexpected_eof})

  defp read_big_word(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_big_word(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_big_word(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_big_word(_, _acc, _shift), do: throw({:flat_error, :unexpected_eof})

  defp read_integer(<<0::1, u::7, rest::bitstring>>) do
    {unzigzag(u), rest}
  end

  defp read_integer(<<1::1, c0::7, 0::1, c1::7, rest::bitstring>>) do
    {unzigzag(bor(c0, bsl(c1, 7))), rest}
  end

  defp read_integer(bits) do
    {u, rest} = read_big_word(bits, 0, 0)
    {unzigzag(u), rest}
  end

  defp unzigzag(u) when band(u, 1) == 0, do: bsr(u, 1)
  defp unzigzag(u), do: -bsr(u, 1) - 1

  defp read_filler(<<>>), do: throw({:flat_error, :unexpected_eof})

  defp read_filler(bits) do
    z = band(bit_size(bits) - 1, 7)

    case bits do
      <<0::size(z), 1::1, rest::binary>> -> rest
      _ -> read_filler_slow(bits)
    end
  end

  defp read_filler_slow(<<0::1, rest::bitstring>>), do: read_filler_slow(rest)
  defp read_filler_slow(<<1::1, rest::binary>>), do: rest

  defp read_filler_slow(<<1::1, _rest::bitstring>>),
    do: throw({:flat_error, :buffer_not_byte_aligned})

  defp read_filler_slow(_), do: throw({:flat_error, :unexpected_eof})

  defp read_bytes(bits) do
    case read_filler(bits) do
      <<0::8, rest::binary>> ->
        {<<>>, rest}

      <<len::8, chunk::binary-size(len), 0::8, rest::binary>> ->
        {chunk, rest}

      <<len::8, chunk::binary-size(len), rest::binary>> ->
        read_byte_chunks(rest, [chunk])

      _ ->
        throw({:flat_error, :unexpected_eof})
    end
  end

  defp read_byte_chunks(<<0::8, rest::binary>>, acc) do
    {IO.iodata_to_binary(:lists.reverse(acc)), rest}
  end

  defp read_byte_chunks(<<len::8, chunk::binary-size(len), rest::binary>>, acc) do
    read_byte_chunks(rest, [chunk | acc])
  end

  defp read_byte_chunks(_, _acc), do: throw({:flat_error, :unexpected_eof})

  defp encode_term(bits, {:var, idx}) do
    bits
    |> append_bits(<<0::4>>)
    |> write_word(idx)
  end

  defp encode_term(bits, {:delay, body}) do
    bits
    |> append_bits(<<1::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, {:lam, body}) do
    bits
    |> append_bits(<<2::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, {:apply, fun, arg}) do
    bits
    |> append_bits(<<3::4>>)
    |> encode_term(fun)
    |> encode_term(arg)
  end

  defp encode_term(bits, {:con, type, val}) do
    tags = type_to_tags(type)

    bits
    |> append_bits(<<4::4>>)
    |> write_list(tags, fn b, t -> <<b::bitstring, t::4>> end)
    |> encode_constant_value(type, val)
  end

  defp encode_term(bits, {:force, body}) do
    bits
    |> append_bits(<<5::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, :error) do
    append_bits(bits, <<6::4>>)
  end

  defp encode_term(bits, {:builtin, name}) do
    id = BuiltinInfo.to_id(name)
    <<bits::bitstring, 7::4, id::7>>
  end

  defp encode_term(bits, {:constr, tag, fields}) do
    bits
    |> append_bits(<<8::4>>)
    |> write_word(tag)
    |> write_list(fields, &encode_term/2)
  end

  defp encode_term(bits, {:case, scrut, branches}) do
    bits
    |> append_bits(<<9::4>>)
    |> encode_term(scrut)
    |> write_list(Tuple.to_list(branches), &encode_term/2)
  end

  defp type_to_tags(:integer), do: [0]
  defp type_to_tags(:bytestring), do: [1]
  defp type_to_tags(:string), do: [2]
  defp type_to_tags(:unit), do: [3]
  defp type_to_tags(:bool), do: [4]
  defp type_to_tags(:data), do: [8]
  defp type_to_tags(:bls12_381_g1_element), do: [9]
  defp type_to_tags(:bls12_381_g2_element), do: [10]
  defp type_to_tags(:bls12_381_ml_result), do: [11]
  defp type_to_tags(:value), do: [13]
  defp type_to_tags({:list, inner}), do: [7, 5 | type_to_tags(inner)]
  defp type_to_tags({:array, inner}), do: [7, 12 | type_to_tags(inner)]
  defp type_to_tags({:pair, t1, t2}), do: [7, 7, 6 | type_to_tags(t1) ++ type_to_tags(t2)]

  defp encode_constant_value(bits, :integer, n), do: write_integer(bits, n)
  defp encode_constant_value(bits, :bytestring, bin), do: write_bytes(bits, bin)
  defp encode_constant_value(bits, :string, str), do: write_bytes(bits, str)
  defp encode_constant_value(bits, :unit, :unit), do: bits
  defp encode_constant_value(bits, :bool, false), do: <<bits::bitstring, 0::1>>
  defp encode_constant_value(bits, :bool, true), do: <<bits::bitstring, 1::1>>

  defp encode_constant_value(bits, {:list, inner}, items) do
    write_list(bits, items, fn b, item -> encode_constant_value(b, inner, item) end)
  end

  defp encode_constant_value(bits, {:array, inner}, arr) do
    write_list(bits, Tuple.to_list(arr), fn b, item -> encode_constant_value(b, inner, item) end)
  end

  defp encode_constant_value(bits, {:pair, t1, t2}, {v1, v2}) do
    bits
    |> encode_constant_value(t1, v1)
    |> encode_constant_value(t2, v2)
  end

  defp encode_constant_value(bits, :data, data) do
    write_bytes(bits, Data.to_cbor(data))
  end

  defp encode_constant_value(_bits, type, _val)
       when type in [:bls12_381_g1_element, :bls12_381_g2_element, :bls12_381_ml_result] do
    throw({:encode_error, :bls_value_not_supported})
  end

  defp encode_constant_value(bits, :value, {:value, entries, _sz, _neg}) do
    write_list(bits, entries, fn b, {ccy, tokens} ->
      b
      |> write_bytes(ccy)
      |> write_list(tokens, fn b2, {tok, qty} ->
        b2
        |> write_bytes(tok)
        |> write_integer(qty)
      end)
    end)
  end

  defp write_list(bits, [], _fun), do: <<bits::bitstring, 0::1>>

  defp write_list(bits, [h | t], fun) do
    bits = <<bits::bitstring, 1::1>>
    bits = fun.(bits, h)
    write_list(bits, t, fun)
  end

  defp write_word(bits, n) when n >= 0 and n < 128 do
    <<bits::bitstring, 0::1, n::7>>
  end

  defp write_word(bits, n) when n >= 128 do
    chunk = band(n, 0x7F)
    write_word(<<bits::bitstring, 1::1, chunk::7>>, bsr(n, 7))
  end

  defp write_integer(bits, n) when n >= 0, do: write_word(bits, n * 2)
  defp write_integer(bits, n) when n < 0, do: write_word(bits, -n * 2 - 1)

  defp write_filler(bits) do
    rem_bits = rem(bit_size(bits), 8)
    zeros = 7 - rem_bits
    <<bits::bitstring, 0::size(zeros), 1::1>>
  end

  defp write_bytes(bits, bin) when is_binary(bin) do
    bits
    |> write_filler()
    |> write_byte_chunks(bin)
  end

  defp write_byte_chunks(bits, <<>>), do: <<bits::bitstring, 0::8>>

  defp write_byte_chunks(bits, <<chunk::binary-size(255), rest::binary>>) do
    write_byte_chunks(<<bits::bitstring, 255::8, chunk::binary>>, rest)
  end

  defp write_byte_chunks(bits, rest) do
    <<bits::bitstring, byte_size(rest)::8, rest::binary, 0::8>>
  end

  defp append_bits(bits, more), do: <<bits::bitstring, more::bitstring>>
end
