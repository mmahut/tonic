defmodule Network.Protocol.HandshakeN2C do
  import Bitwise

  alias Cbor.Annotated
  alias Network.Mux.{Framer, SDU}

  @version_bit 0x8000
  @max_msg_size 5_760
  @default_timeout_ms 10_000
  @supported_versions Enum.map(16..23, &(&1 ||| 0x8000))
  @dijkstra_versions Enum.map(16..24, &(&1 ||| 0x8000))

  def version_bit, do: @version_bit
  def max_msg_size, do: @max_msg_size
  def default_timeout_ms, do: @default_timeout_ms
  def supported_versions, do: @supported_versions
  def dijkstra_versions, do: @dijkstra_versions

  def encode_version(v) when is_integer(v) and v >= 0 do
    if v >= @version_bit, do: v, else: v ||| @version_bit
  end

  def decode_version(wire_v) when is_integer(wire_v) do
    if wire_v >= @version_bit, do: wire_v - @version_bit, else: wire_v
  end

  def version_data(opts \\ []) do
    %{
      network_magic: Keyword.get(opts, :network_magic, 1),
      query: Keyword.get(opts, :query, false)
    }
  end

  def encode_propose_versions(version_table) when is_map(version_table) do
    entries =
      version_table
      |> Enum.map(fn {v, vd} -> {encode_version(v), vd} end)
      |> Enum.sort_by(fn {v, _vd} -> v end)
      |> Enum.map(fn {v, vd} -> {{:uint, v}, encode_version_data(v, vd)} end)

    Cbor.encode({:array, [{:uint, 0}, {:map, entries}]})
  end

  def encode_accept_version(version, vd) when is_integer(version) do
    wire_v = encode_version(version)
    Cbor.encode({:array, [{:uint, 1}, {:uint, wire_v}, encode_version_data(wire_v, vd)]})
  end

  def encode_refuse({:version_mismatch, versions}) when is_list(versions) do
    wire_vs = Enum.map(versions, &{:uint, encode_version(&1)})
    Cbor.encode({:array, [{:uint, 2}, {:array, [{:uint, 0}, {:array, wire_vs}]}]})
  end

  def encode_refuse({:decode_error, version, text})
      when is_integer(version) and is_binary(text) do
    wire_v = encode_version(version)
    Cbor.encode({:array, [{:uint, 2}, {:array, [{:uint, 1}, {:uint, wire_v}, {:text, text}]}]})
  end

  def encode_refuse({:refused, version, text}) when is_integer(version) and is_binary(text) do
    wire_v = encode_version(version)
    Cbor.encode({:array, [{:uint, 2}, {:array, [{:uint, 2}, {:uint, wire_v}, {:text, text}]}]})
  end

  def encode_query_reply(version_table) when is_map(version_table) do
    entries =
      version_table
      |> Enum.map(fn {v, vd} -> {encode_version(v), vd} end)
      |> Enum.sort_by(fn {v, _vd} -> v end)
      |> Enum.map(fn {v, vd} -> {{:uint, v}, encode_version_data(v, vd)} end)

    Cbor.encode({:array, [{:uint, 3}, {:map, entries}]})
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}, table_ann]}}) do
    with {:ok, raw_table} <- decode_raw_version_table(table_ann) do
      table =
        Enum.reduce(raw_table, %{}, fn {v, vd_ann}, acc ->
          case decode_version_data(v, vd_ann) do
            {:ok, vd} -> Map.put(acc, v, vd)
            {:error, _} -> acc
          end
        end)

      {:ok, {:propose_versions, table}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 1}}, %Annotated{term: {:uint, v}}, vd_ann]}
      }) do
    with {:ok, vd} <- decode_version_data(v, vd_ann) do
      {:ok, {:accept_version, v, vd}}
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}, reason_ann]}}) do
    with {:ok, reason} <- decode_refuse_reason(reason_ann) do
      {:ok, {:refuse, reason}}
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}, table_ann]}}) do
    with {:ok, raw_table} <- decode_raw_version_table(table_ann) do
      table =
        Enum.reduce(raw_table, %{}, fn {v, vd_ann}, acc ->
          case decode_version_data(v, vd_ann) do
            {:ok, vd} -> Map.put(acc, v, vd)
            {:error, _} -> acc
          end
        end)

      {:ok, {:query_reply, table}}
    end
  end

  def decode_message(_), do: {:error, :invalid_n2c_handshake_message}

  def execute(socket, opts \\ []) do
    timeout_ms = Keyword.get(opts, :timeout_ms, @default_timeout_ms)

    versions =
      opts
      |> Keyword.get(:versions, @supported_versions)
      |> Enum.map(&encode_version/1)

    vd = version_data(opts)
    table = Map.new(versions, fn v -> {v, vd} end)
    payload = encode_propose_versions(table)

    with {:ok, frames} <- SDU.encode_chunks(SDU.proto_handshake(), :initiator, payload),
         :ok <- :gen_tcp.send(socket, frames) do
      deadline = compute_deadline(timeout_ms)

      framer =
        Framer.new(SDU.proto_handshake(),
          ingress_limit: @max_msg_size,
          max_msg_size: @max_msg_size
        )

      with {:ok, msg_ann, rest_sdus, rest_tcp} <-
             recv_msg(socket, :responder, <<>>, framer, deadline) do
        case decode_message(msg_ann) do
          {:ok, {:accept_version, v, peer_vd}} ->
            cond do
              v not in versions ->
                {:error, {:unproposed_version, v}}

              peer_vd.network_magic != vd.network_magic ->
                {:error, {:network_magic_mismatch, peer_vd.network_magic, vd.network_magic}}

              true ->
                {:ok,
                 %{
                   version: v,
                   version_number: decode_version(v),
                   version_data: peer_vd,
                   trailing_sdus: rest_sdus,
                   trailing_tcp: rest_tcp
                 }}
            end

          {:ok, {:query_reply, reply_table}} ->
            {:query_reply, reply_table}

          {:ok, {:refuse, reason}} ->
            {:error, {:handshake_refused, reason}}

          other ->
            {:error, {:unexpected_handshake_reply, other}}
        end
      end
    end
  end

  def accept(socket, opts \\ []) do
    timeout_ms = Keyword.get(opts, :timeout_ms, @default_timeout_ms)

    versions =
      opts
      |> Keyword.get(:versions, @supported_versions)
      |> Enum.map(&encode_version/1)

    local_vd =
      version_data(
        network_magic: Keyword.get(opts, :network_magic, 1),
        query: Keyword.get(opts, :query, false)
      )

    deadline = compute_deadline(timeout_ms)

    framer =
      Framer.new(SDU.proto_handshake(),
        ingress_limit: @max_msg_size,
        max_msg_size: @max_msg_size
      )

    with {:ok, msg_ann, rest_sdus, rest_tcp} <-
           recv_msg(socket, :initiator, <<>>, framer, deadline),
         {:ok, raw_table} <- decode_propose_raw(msg_ann) do
      handle_propose_table(socket, raw_table, versions, local_vd, rest_sdus, rest_tcp)
    else
      {:error, reason} ->
        {:error, reason}
    end
  end

  defp handle_propose_table(socket, raw_table, server_versions, local_vd, rest_sdus, rest_tcp) do
    common =
      raw_table
      |> Map.keys()
      |> Enum.filter(&(&1 in server_versions))
      |> Enum.max(fn -> nil end)

    case common do
      nil ->
        sorted_server = Enum.sort(server_versions)
        send_refuse_safely(socket, {:version_mismatch, sorted_server})
        {:error, {:version_mismatch, Map.keys(raw_table), sorted_server}}

      chosen_v ->
        vd_ann = Map.fetch!(raw_table, chosen_v)

        case decode_version_data(chosen_v, vd_ann) do
          {:error, _} ->
            send_refuse_safely(socket, {:decode_error, chosen_v, "invalid version data"})
            {:error, {:handshake_decode_error, chosen_v}}

          {:ok, remote_vd} ->
            if remote_vd.network_magic != local_vd.network_magic do
              send_refuse_safely(
                socket,
                {:refused, chosen_v,
                 "network magic mismatch: got #{remote_vd.network_magic}, expected #{local_vd.network_magic}"}
              )

              {:error, {:network_magic_mismatch, remote_vd.network_magic, local_vd.network_magic}}
            else
              agreed_vd = %{
                network_magic: local_vd.network_magic,
                query: local_vd.query or remote_vd.query
              }

              if agreed_vd.query do
                server_table = Map.new(server_versions, fn v -> {v, local_vd} end)
                payload = encode_query_reply(server_table)

                with {:ok, frames} <-
                       SDU.encode_chunks(SDU.proto_handshake(), :responder, payload),
                     :ok <- :gen_tcp.send(socket, frames) do
                  {:query_reply,
                   %{
                     version: chosen_v,
                     version_number: decode_version(chosen_v),
                     version_data: agreed_vd
                   }}
                end
              else
                payload = encode_accept_version(chosen_v, agreed_vd)

                with {:ok, frames} <-
                       SDU.encode_chunks(SDU.proto_handshake(), :responder, payload),
                     :ok <- :gen_tcp.send(socket, frames) do
                  {:ok,
                   %{
                     version: chosen_v,
                     version_number: decode_version(chosen_v),
                     version_data: agreed_vd,
                     trailing_sdus: rest_sdus,
                     trailing_tcp: rest_tcp
                   }}
                end
              end
            end
        end
    end
  end

  defp recv_msg(socket, expected_mode, tcp_buf, framer, deadline) do
    remaining =
      case deadline do
        :infinity -> :infinity
        ts -> ts - System.monotonic_time(:millisecond)
      end

    if remaining != :infinity and remaining <= 0 do
      {:error, :handshake_timeout}
    else
      case :gen_tcp.recv(socket, 0, remaining) do
        {:ok, data} ->
          combined = tcp_buf <> data

          case SDU.decode_stream(combined) do
            {:ok, sdus, rest_tcp} ->
              process_recv_sdus(sdus, rest_tcp, socket, expected_mode, framer, deadline)

            {:error, reason} ->
              {:error, reason}
          end

        {:error, :timeout} ->
          {:error, :handshake_timeout}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp process_recv_sdus([], rest_tcp, socket, expected_mode, framer, deadline) do
    recv_msg(socket, expected_mode, rest_tcp, framer, deadline)
  end

  defp process_recv_sdus(
         [%SDU{protocol_id: 0, mode: mode, payload: payload} | rest_sdus],
         rest_tcp,
         socket,
         expected_mode,
         framer,
         deadline
       )
       when mode == expected_mode do
    case Framer.push(framer, payload) do
      {:ok, [], next_framer} ->
        process_recv_sdus(rest_sdus, rest_tcp, socket, expected_mode, next_framer, deadline)

      {:ok, [msg_ann], _next_framer} ->
        {:ok, msg_ann, rest_sdus, rest_tcp}

      {:ok, [_ | _], _next_framer} ->
        {:error, :unexpected_extra_handshake_messages}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp process_recv_sdus([%SDU{protocol_id: pid, mode: mode} | _], _, _, _, _, _) do
    {:error, {:unexpected_handshake_sdu, pid, mode}}
  end

  defp decode_propose_raw(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}, table_ann]}}) do
    decode_raw_version_table(table_ann)
  end

  defp decode_propose_raw(_), do: {:error, :invalid_propose_versions}

  defp decode_raw_version_table(%Annotated{term: {:map, entries}}) do
    decode_raw_version_entries(entries, -1, %{})
  end

  defp decode_raw_version_table(_), do: {:error, :invalid_version_table}

  defp decode_raw_version_entries([], _prev, acc), do: {:ok, acc}

  defp decode_raw_version_entries([{%Annotated{term: {:uint, v}}, vd_ann} | rest], prev, acc)
       when v > prev do
    decode_raw_version_entries(rest, v, Map.put(acc, v, vd_ann))
  end

  defp decode_raw_version_entries(_, _prev, _acc),
    do: {:error, :unsorted_or_invalid_version_table}

  defp encode_version_data(wire_v, vd) when wire_v >= 32_783 do
    {:array, [{:uint, vd.network_magic}, encode_bool(vd.query)]}
  end

  defp encode_version_data(_wire_v, vd) do
    {:uint, vd.network_magic}
  end

  defp decode_version_data(wire_v, %Annotated{
         term: {:array, [%Annotated{term: {:uint, magic}}, query_ann]}
       })
       when wire_v >= 32_783 and magic <= 0xFFFFFFFF do
    with {:ok, query} <- decode_bool(query_ann) do
      {:ok, %{network_magic: magic, query: query}}
    end
  end

  defp decode_version_data(wire_v, %Annotated{term: {:uint, magic}})
       when wire_v in 32_777..32_782 and magic <= 0xFFFFFFFF do
    {:ok, %{network_magic: magic, query: false}}
  end

  defp decode_version_data(_wire_v, _), do: {:error, :invalid_n2c_version_data}

  defp decode_refuse_reason(%Annotated{
         term: {:array, [%Annotated{term: {:uint, 0}}, %Annotated{term: {k, items}}]}
       })
       when k in [:array, :array_indef] do
    versions =
      Enum.reduce_while(items, {:ok, []}, fn
        %Annotated{term: {:uint, v}}, {:ok, acc} -> {:cont, {:ok, [v | acc]}}
        _, _ -> {:halt, {:error, :invalid_refuse_reason}}
      end)

    case versions do
      {:ok, vs} -> {:ok, {:version_mismatch, Enum.reverse(vs)}}
      err -> err
    end
  end

  defp decode_refuse_reason(%Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:uint, 1}},
              %Annotated{term: {:uint, v}},
              %Annotated{term: {:text, t}}
            ]}
       }) do
    {:ok, {:decode_error, v, t}}
  end

  defp decode_refuse_reason(%Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:uint, 2}},
              %Annotated{term: {:uint, v}},
              %Annotated{term: {:text, t}}
            ]}
       }) do
    {:ok, {:refused, v, t}}
  end

  defp decode_refuse_reason(_), do: {:error, :invalid_refuse_reason}

  defp encode_bool(false), do: {:simple, 20}
  defp encode_bool(true), do: {:simple, 21}

  defp decode_bool(%Annotated{term: {:simple, 20}}), do: {:ok, false}
  defp decode_bool(%Annotated{term: {:simple, 21}}), do: {:ok, true}
  defp decode_bool(_), do: {:error, :invalid_bool}

  defp compute_deadline(:infinity), do: :infinity
  defp compute_deadline(ms) when is_integer(ms), do: System.monotonic_time(:millisecond) + ms

  defp send_refuse_safely(socket, reason) do
    payload = encode_refuse(reason)

    with {:ok, frames} <- SDU.encode_chunks(SDU.proto_handshake(), :responder, payload) do
      :gen_tcp.send(socket, frames)
    end
  catch
    _, _ -> :ok
  end
end
