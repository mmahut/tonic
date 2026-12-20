defmodule Network.Mux.CborScanner do
  import Bitwise

  @default_max_depth 256
  @default_max_nodes 65_536

  defstruct pos: 0,
            stack: [1],
            max_depth: @default_max_depth,
            depth: 0,
            max_nodes: :infinity,
            nodes: 0

  def new(opts \\ []) do
    %__MODULE__{
      pos: 0,
      stack: [1],
      max_depth: Keyword.get(opts, :max_depth, @default_max_depth),
      depth: 0,
      max_nodes: Keyword.get(opts, :max_nodes, @default_max_nodes),
      nodes: 0
    }
  end

  def scan(%__MODULE__{} = st, bin) when is_binary(bin) do
    do_scan(st, bin, byte_size(bin))
  end

  def scan_array_elements(bin, opts \\ []) when is_binary(bin) do
    size = byte_size(bin)
    max_depth = Keyword.get(opts, :max_depth, @default_max_depth)
    max_nodes = Keyword.get(opts, :max_nodes, @default_max_nodes)

    if size == 0 do
      {:error, :unexpected_eof}
    else
      byte = :binary.at(bin, 0)
      major = byte >>> 5
      ai = byte &&& 0x1F

      cond do
        major != 4 ->
          {:error, :expected_array}

        ai == 31 ->
          scan_indef_elements(bin, 1, size, max_depth, max_nodes, [])

        true ->
          case read_arg(ai, bin, 1, size) do
            {:ok, count, pos} ->
              scan_fixed_elements(bin, count, pos, size, max_depth, max_nodes, [])

            _ ->
              {:error, :unexpected_eof}
          end
      end
    end
  end

  defp scan_fixed_elements(_bin, 0, pos, size, _max_depth, _max_nodes, acc) do
    if pos == size, do: {:ok, Enum.reverse(acc)}, else: {:error, :trailing_bytes}
  end

  defp scan_fixed_elements(bin, remaining, pos, size, max_depth, max_nodes, acc) do
    st = %__MODULE__{
      pos: pos,
      stack: [1],
      max_depth: max_depth,
      depth: 0,
      max_nodes: max_nodes,
      nodes: 0
    }

    case do_scan(st, bin, size) do
      {:complete, next_pos, done_st} ->
        elem_bin = binary_part(bin, pos, next_pos - pos)

        next_budget =
          if max_nodes == :infinity, do: :infinity, else: max(max_nodes - done_st.nodes, 0)

        scan_fixed_elements(bin, remaining - 1, next_pos, size, max_depth, next_budget, [
          elem_bin | acc
        ])

      {:need_more, _} ->
        {:error, :unexpected_eof}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_indef_elements(bin, pos, size, max_depth, max_nodes, acc) do
    cond do
      pos >= size ->
        {:error, :unexpected_eof}

      :binary.at(bin, pos) == 0xFF ->
        if pos + 1 == size, do: {:ok, Enum.reverse(acc)}, else: {:error, :trailing_bytes}

      true ->
        st = %__MODULE__{
          pos: pos,
          stack: [1],
          max_depth: max_depth,
          depth: 0,
          max_nodes: max_nodes,
          nodes: 0
        }

        case do_scan(st, bin, size) do
          {:complete, next_pos, done_st} ->
            elem_bin = binary_part(bin, pos, next_pos - pos)

            next_budget =
              if max_nodes == :infinity, do: :infinity, else: max(max_nodes - done_st.nodes, 0)

            scan_indef_elements(bin, next_pos, size, max_depth, next_budget, [elem_bin | acc])

          {:need_more, _} ->
            {:error, :unexpected_eof}

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  defp do_scan(%__MODULE__{stack: [], pos: pos} = st, _bin, _size) do
    {:complete, pos, st}
  end

  defp do_scan(%__MODULE__{stack: [{:skip_bytes, n} | rest], pos: pos} = st, bin, size) do
    if pos + n <= size do
      do_scan(%{st | pos: pos + n, stack: rest}, bin, size)
    else
      {:need_more, st}
    end
  end

  defp do_scan(%__MODULE__{stack: [:indef_bytes | rest], pos: pos} = st, bin, size) do
    scan_indef_string(2, rest, pos, st, bin, size)
  end

  defp do_scan(%__MODULE__{stack: [:indef_text | rest], pos: pos} = st, bin, size) do
    scan_indef_string(3, rest, pos, st, bin, size)
  end

  defp do_scan(%__MODULE__{stack: [:indef_array | rest], pos: pos} = st, bin, size) do
    if pos >= size do
      {:need_more, st}
    else
      case :binary.at(bin, pos) do
        0xFF ->
          do_scan(%{st | pos: pos + 1, stack: rest, depth: st.depth - 1}, bin, size)

        _ ->
          scan_item(%{st | stack: [1, :indef_array | rest]}, bin, size)
      end
    end
  end

  defp do_scan(%__MODULE__{stack: [:indef_map | rest], pos: pos} = st, bin, size) do
    if pos >= size do
      {:need_more, st}
    else
      case :binary.at(bin, pos) do
        0xFF ->
          do_scan(%{st | pos: pos + 1, stack: rest, depth: st.depth - 1}, bin, size)

        _ ->
          scan_item(%{st | stack: [2, :indef_map | rest]}, bin, size)
      end
    end
  end

  defp do_scan(%__MODULE__{stack: [:pop_depth | rest]} = st, bin, size) do
    do_scan(%{st | stack: rest, depth: st.depth - 1}, bin, size)
  end

  defp do_scan(%__MODULE__{stack: [0 | rest]} = st, bin, size) do
    do_scan(%{st | stack: rest}, bin, size)
  end

  defp do_scan(%__MODULE__{stack: [n | _]} = st, bin, size) when is_integer(n) and n > 0 do
    scan_item(st, bin, size)
  end

  defp scan_indef_string(expected_major, rest, pos, st, bin, size) do
    if pos >= size do
      {:need_more, st}
    else
      byte = :binary.at(bin, pos)

      if byte == 0xFF do
        do_scan(%{st | pos: pos + 1, stack: rest}, bin, size)
      else
        major = byte >>> 5
        ai = byte &&& 0x1F

        cond do
          major != expected_major ->
            {:error, :invalid_string_chunk}

          ai == 31 ->
            {:error, :nested_indefinite_string}

          true ->
            if st.max_nodes != :infinity and st.nodes + 1 > st.max_nodes do
              {:error, :max_nodes_exceeded}
            else
              case read_arg(ai, bin, pos + 1, size) do
                {:ok, len, data_pos} ->
                  tag = if expected_major == 2, do: :indef_bytes, else: :indef_text
                  next_stack = [{:skip_bytes, len}, tag | rest]

                  do_scan(
                    %{st | pos: data_pos, stack: next_stack, nodes: st.nodes + 1},
                    bin,
                    size
                  )

                :need_more ->
                  {:need_more, st}

                {:error, reason} ->
                  {:error, reason}
              end
            end
        end
      end
    end
  end

  defp scan_item(%__MODULE__{pos: pos, stack: [count | rest]} = st, bin, size) do
    cond do
      pos >= size ->
        {:need_more, st}

      st.max_nodes != :infinity and st.nodes + 1 > st.max_nodes ->
        {:error, :max_nodes_exceeded}

      true ->
        byte = :binary.at(bin, pos)
        major = byte >>> 5
        ai = byte &&& 0x1F
        after_count = if count == 1, do: rest, else: [count - 1 | rest]
        scan_major(major, ai, pos + 1, after_count, %{st | nodes: st.nodes + 1}, bin, size)
    end
  end

  defp scan_major(major, ai, pos, after_count, st, bin, size) when major in [0, 1] do
    case read_arg(ai, bin, pos, size) do
      {:ok, _val, next_pos} ->
        do_scan(%{st | pos: next_pos, stack: after_count}, bin, size)

      :need_more ->
        {:need_more, st}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_major(major, 31, pos, after_count, st, bin, size) when major in [2, 3] do
    tag = if major == 2, do: :indef_bytes, else: :indef_text
    do_scan(%{st | pos: pos, stack: [tag | after_count]}, bin, size)
  end

  defp scan_major(major, ai, pos, after_count, st, bin, size) when major in [2, 3] do
    case read_arg(ai, bin, pos, size) do
      {:ok, len, data_pos} ->
        do_scan(%{st | pos: data_pos, stack: [{:skip_bytes, len} | after_count]}, bin, size)

      :need_more ->
        {:need_more, st}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_major(4, 31, pos, after_count, st, bin, size) do
    if st.depth + 1 > st.max_depth do
      {:error, :max_depth_exceeded}
    else
      do_scan(
        %{st | pos: pos, stack: [:indef_array | after_count], depth: st.depth + 1},
        bin,
        size
      )
    end
  end

  defp scan_major(4, ai, pos, after_count, st, bin, size) do
    case read_arg(ai, bin, pos, size) do
      {:ok, 0, next_pos} ->
        do_scan(%{st | pos: next_pos, stack: after_count}, bin, size)

      {:ok, len, next_pos} ->
        if st.depth + 1 > st.max_depth do
          {:error, :max_depth_exceeded}
        else
          do_scan(
            %{st | pos: next_pos, stack: [len, :pop_depth | after_count], depth: st.depth + 1},
            bin,
            size
          )
        end

      :need_more ->
        {:need_more, st}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_major(5, 31, pos, after_count, st, bin, size) do
    if st.depth + 1 > st.max_depth do
      {:error, :max_depth_exceeded}
    else
      do_scan(%{st | pos: pos, stack: [:indef_map | after_count], depth: st.depth + 1}, bin, size)
    end
  end

  defp scan_major(5, ai, pos, after_count, st, bin, size) do
    case read_arg(ai, bin, pos, size) do
      {:ok, 0, next_pos} ->
        do_scan(%{st | pos: next_pos, stack: after_count}, bin, size)

      {:ok, len, next_pos} ->
        if st.depth + 1 > st.max_depth do
          {:error, :max_depth_exceeded}
        else
          do_scan(
            %{
              st
              | pos: next_pos,
                stack: [len * 2, :pop_depth | after_count],
                depth: st.depth + 1
            },
            bin,
            size
          )
        end

      :need_more ->
        {:need_more, st}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_major(6, ai, pos, after_count, st, bin, size) do
    case read_arg(ai, bin, pos, size) do
      {:ok, _tag, next_pos} ->
        if st.depth + 1 > st.max_depth do
          {:error, :max_depth_exceeded}
        else
          do_scan(
            %{st | pos: next_pos, stack: [1, :pop_depth | after_count], depth: st.depth + 1},
            bin,
            size
          )
        end

      :need_more ->
        {:need_more, st}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_major(7, ai, pos, after_count, st, bin, size) when ai <= 23 do
    do_scan(%{st | pos: pos, stack: after_count}, bin, size)
  end

  defp scan_major(7, 24, pos, after_count, st, bin, size) do
    if pos < size do
      if :binary.at(bin, pos) < 32 do
        {:error, :invalid_simple_value}
      else
        do_scan(%{st | pos: pos + 1, stack: after_count}, bin, size)
      end
    else
      {:need_more, st}
    end
  end

  defp scan_major(7, 25, pos, after_count, st, bin, size) do
    if pos + 2 <= size do
      do_scan(%{st | pos: pos + 2, stack: after_count}, bin, size)
    else
      {:need_more, st}
    end
  end

  defp scan_major(7, 26, pos, after_count, st, bin, size) do
    if pos + 4 <= size do
      do_scan(%{st | pos: pos + 4, stack: after_count}, bin, size)
    else
      {:need_more, st}
    end
  end

  defp scan_major(7, 27, pos, after_count, st, bin, size) do
    if pos + 8 <= size do
      do_scan(%{st | pos: pos + 8, stack: after_count}, bin, size)
    else
      {:need_more, st}
    end
  end

  defp scan_major(7, 31, _pos, _after_count, _st, _bin, _size), do: {:error, :unexpected_break}

  defp scan_major(7, _ai, _pos, _after_count, _st, _bin, _size),
    do: {:error, :invalid_additional_info}

  defp read_arg(ai, _bin, pos, _size) when ai <= 23, do: {:ok, ai, pos}

  defp read_arg(24, bin, pos, size) when pos + 1 <= size do
    {:ok, :binary.at(bin, pos), pos + 1}
  end

  defp read_arg(25, bin, pos, size) when pos + 2 <= size do
    <<v::16-big>> = binary_part(bin, pos, 2)
    {:ok, v, pos + 2}
  end

  defp read_arg(26, bin, pos, size) when pos + 4 <= size do
    <<v::32-big>> = binary_part(bin, pos, 4)
    {:ok, v, pos + 4}
  end

  defp read_arg(27, bin, pos, size) when pos + 8 <= size do
    <<v::64-big>> = binary_part(bin, pos, 8)
    {:ok, v, pos + 8}
  end

  defp read_arg(ai, _bin, _pos, _size) when ai in 24..27, do: :need_more
  defp read_arg(_ai, _bin, _pos, _size), do: {:error, :invalid_additional_info}
end
