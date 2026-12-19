defmodule Network.Protocol.Handshake do
  alias Cbor.Annotated
  alias Network.Mux.{Framer, SDU}

  @max_msg_size 5_760
  @default_timeout_ms 10_000
  @supported_versions [14, 15]
  @supported_responder_versions [14, 15, 16]
  @leios_versions [14, 15, 16, 17]

  def max_msg_size, do: @max_msg_size
  def default_timeout_ms, do: @default_timeout_ms
  def supported_versions, do: @supported_versions
  def supported_responder_versions, do: @supported_responder_versions
  def leios_versions, do: @leios_versions

  def version_data(opts \\ []) do
    base = %{
      network_magic: Keyword.get(opts, :network_magic, 1),
      initiator_only: Keyword.get(opts, :initiator_only, true),
      peer_sharing: Keyword.get(opts, :peer_sharing, 0),
      query: Keyword.get(opts, :query, false)
    }

    case Keyword.fetch(opts, :peras_support) do
      {:ok, peras} -> Map.put(base, :peras_support, peras == true)
      :error -> base
    end
  end

  def encode_propose_versions(version_table) when is_map(version_table) do
    entries =
      version_table
      |> Enum.sort_by(fn {v, _vd} -> v end)
      |> Enum.map(fn {v, vd} -> {{:uint, v}, encode_version_data(v, vd)} end)

    Cbor.encode({:array, [{:uint, 0}, {:map, entries}]})
  end

  def encode_accept_version(version, vd) when is_integer(version) do
    Cbor.encode({:array, [{:uint, 1}, {:uint, version}, encode_version_data(version, vd)]})
  end

  def encode_refuse({:version_mismatch, versions}) when is_list(versions) do
    Cbor.encode(
      {:array, [{:uint, 2}, {:array, [{:uint, 0}, {:array, Enum.map(versions, &{:uint, &1})}]}]}
    )
  end

  def encode_refuse({:decode_error, version, text})
      when is_integer(version) and is_binary(text) do
    Cbor.encode({:array, [{:uint, 2}, {:array, [{:uint, 1}, {:uint, version}, {:text, text}]}]})
  end

  def encode_refuse({:refused, version, text}) when is_integer(version) and is_binary(text) do
    Cbor.encode({:array, [{:uint, 2}, {:array, [{:uint, 2}, {:uint, version}, {:text, text}]}]})
  end

  def encode_query_reply(version_table) when is_map(version_table) do
    entries =
      version_table
      |> Enum.sort_by(fn {v, _vd} -> v end)
      |> Enum.map(fn {v, vd} -> {{:uint, v}, encode_version_data(v, vd)} end)

    Cbor.encode({:array, [{:uint, 3}, {:map, entries}]})
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}, table_ann]}}) do
    with {:ok, table} <- decode_version_table(table_ann) do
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
    with {:ok, table} <- decode_version_table(table_ann) do
      {:ok, {:query_reply, table}}
    end
  end

  def decode_message(_), do: {:error, :invalid_handshake_message}

  def execute(socket, opts \\ []) do
    timeout_ms = Keyword.get(opts, :timeout_ms, @default_timeout_ms)
    versions = Keyword.get(opts, :versions, @supported_versions)
    vd = version_data(opts)
    table = Map.new(versions, fn v -> {v, vd} end)
    payload = encode_propose_versions(table)

    cond do
      byte_size(payload) > @max_msg_size ->
        {:error, :handshake_message_too_large}

      true ->
        with {:ok, frames} <- SDU.encode_chunks(SDU.proto_handshake(), :initiator, payload),
             :ok <- :gen_tcp.send(socket, frames) do
          deadline = System.monotonic_time(:millisecond) + timeout_ms

          framer =
            Framer.new(SDU.proto_handshake(),
              ingress_limit: @max_msg_size,
              max_msg_size: @max_msg_size
            )

          recv_reply(socket, <<>>, framer, deadline, versions, vd)
        end
    end
  end

  def accept(socket, opts \\ []) do
    timeout_ms = Keyword.get(opts, :timeout_ms, @default_timeout_ms)
    versions = Keyword.get(opts, :versions, @supported_responder_versions)

    local_vd =
      version_data(
        network_magic: Keyword.get(opts, :network_magic, 1),
        initiator_only: Keyword.get(opts, :initiator_only, false),
        peer_sharing: Keyword.get(opts, :peer_sharing, 0),
        query: Keyword.get(opts, :query, false)
      )

    deadline = System.monotonic_time(:millisecond) + timeout_ms

    framer =
      Framer.new(SDU.proto_handshake(),
        ingress_limit: @max_msg_size,
        max_msg_size: @max_msg_size
      )

    case recv_handshake_msg(socket, :initiator, <<>>, framer, deadline) do
      {:ok, msg_ann, rest_sdus, rest_tcp} ->
        case decode_propose_raw(msg_ann) do
          {:ok, raw_table} ->
            handle_propose_table(
              socket,
              raw_table,
              versions,
              local_vd,
              rest_sdus,
              rest_tcp
            )

          {:error, reason} ->
            {:error, reason}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp recv_handshake_msg(socket, expected_mode, tcp_buf, framer, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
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
    recv_handshake_msg(socket, expected_mode, rest_tcp, framer, deadline)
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

  defp decode_propose_raw(%Annotated{
         term: {:array, [%Annotated{term: {:uint, 0}}, %Annotated{term: {:map, entries}}]}
       }) do
    decode_raw_version_entries(entries, -1, %{})
  end

  defp decode_propose_raw(_), do: {:error, :invalid_propose_versions}

  defp decode_raw_version_entries([], _prev, acc), do: {:ok, acc}

  defp decode_raw_version_entries([{%Annotated{term: {:uint, v}}, vd_ann} | rest], prev, acc)
       when v > prev do
    decode_raw_version_entries(rest, v, Map.put(acc, v, vd_ann))
  end

  defp decode_raw_version_entries(_, _prev, _acc),
    do: {:error, :unsorted_or_invalid_version_table}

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
              base_agreed = %{
                network_magic: local_vd.network_magic,
                initiator_only: local_vd.initiator_only or remote_vd.initiator_only,
                peer_sharing:
                  if(local_vd.peer_sharing == 1 and remote_vd.peer_sharing == 1, do: 1, else: 0),
                query: local_vd.query or remote_vd.query
              }

              agreed_vd =
                cond do
                  chosen_v >= 17 ->
                    Map.put(
                      base_agreed,
                      :peras_support,
                      Map.get(local_vd, :peras_support, false) and
                        Map.get(remote_vd, :peras_support, false)
                    )

                  chosen_v == 16 and Map.has_key?(remote_vd, :peras_support) ->
                    Map.put(
                      base_agreed,
                      :peras_support,
                      Map.get(local_vd, :peras_support, false) and
                        Map.get(remote_vd, :peras_support, false)
                    )

                  true ->
                    base_agreed
                end

              if agreed_vd.query do
                server_table = Map.new(server_versions, fn v -> {v, local_vd} end)
                payload = encode_query_reply(server_table)

                with {:ok, frames} <-
                       SDU.encode_chunks(SDU.proto_handshake(), :responder, payload),
                     :ok <- :gen_tcp.send(socket, frames) do
                  {:query_reply, %{version: chosen_v, version_data: agreed_vd}}
                end
              else
                payload = encode_accept_version(chosen_v, agreed_vd)

                with {:ok, frames} <-
                       SDU.encode_chunks(SDU.proto_handshake(), :responder, payload),
                     :ok <- :gen_tcp.send(socket, frames) do
                  {:ok,
                   %{
                     version: chosen_v,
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

  defp send_refuse_safely(socket, reason) do
    payload = encode_refuse(reason)

    with {:ok, frames} <- SDU.encode_chunks(SDU.proto_handshake(), :responder, payload) do
      :gen_tcp.send(socket, frames)
    end
  catch
    _, _ -> :ok
  end

  defp recv_reply(socket, tcp_buf, framer, deadline, proposed_versions, proposed_vd) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error, :handshake_timeout}
    else
      case :gen_tcp.recv(socket, 0, remaining) do
        {:ok, data} ->
          combined = tcp_buf <> data

          case SDU.decode_stream(combined) do
            {:ok, sdus, rest_tcp} ->
              process_sdus(
                sdus,
                rest_tcp,
                socket,
                framer,
                deadline,
                proposed_versions,
                proposed_vd
              )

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

  defp process_sdus([], rest_tcp, socket, framer, deadline, proposed_versions, proposed_vd) do
    recv_reply(socket, rest_tcp, framer, deadline, proposed_versions, proposed_vd)
  end

  defp process_sdus(
         [%SDU{protocol_id: 0, mode: mode, payload: payload} | rest_sdus],
         rest_tcp,
         socket,
         framer,
         deadline,
         proposed_versions,
         proposed_vd
       )
       when mode in [:responder, :initiator] do
    case Framer.push(framer, payload) do
      {:ok, [], next_framer} ->
        process_sdus(
          rest_sdus,
          rest_tcp,
          socket,
          next_framer,
          deadline,
          proposed_versions,
          proposed_vd
        )

      {:ok, [msg_ann], _next_framer} ->
        case validate_reply(msg_ann, mode, proposed_versions, proposed_vd) do
          {:ok, negotiated} ->
            {:ok, Map.merge(negotiated, %{trailing_sdus: rest_sdus, trailing_tcp: rest_tcp})}

          {:query_reply, table} ->
            {:query_reply, table}

          {:error, _} = err ->
            err
        end

      {:ok, [_ | _], _next_framer} ->
        {:error, :unexpected_extra_handshake_messages}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp process_sdus([%SDU{protocol_id: pid, mode: mode} | _], _, _, _, _, _, _) do
    {:error, {:unexpected_handshake_sdu, pid, mode}}
  end

  defp validate_reply(msg_ann, :initiator, proposed_versions, proposed_vd) do
    case decode_propose_raw(msg_ann) do
      {:ok, raw_table} ->
        negotiate_simultaneous(raw_table, proposed_versions, proposed_vd)

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp validate_reply(msg_ann, :responder, proposed_versions, proposed_vd) do
    case decode_message(msg_ann) do
      {:ok, {:accept_version, version, peer_vd}} ->
        cond do
          version not in proposed_versions ->
            {:error, {:unproposed_version, version}}

          peer_vd.network_magic != proposed_vd.network_magic ->
            {:error, {:network_magic_mismatch, peer_vd.network_magic, proposed_vd.network_magic}}

          true ->
            {:ok, %{version: version, version_data: peer_vd}}
        end

      {:ok, {:refuse, reason}} ->
        {:error, {:handshake_refused, reason}}

      {:ok, {:query_reply, table}} ->
        if proposed_vd.query do
          {:query_reply, table}
        else
          {:error, {:handshake_query_reply, table}}
        end

      {:ok, {:propose_versions, table}} ->
        {:error, {:handshake_simultaneous_open, table}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp negotiate_simultaneous(raw_table, proposed_versions, proposed_vd) do
    common =
      raw_table
      |> Map.keys()
      |> Enum.filter(&(&1 in proposed_versions))
      |> Enum.max(fn -> nil end)

    case common do
      nil ->
        {:error, {:version_mismatch, proposed_versions, Map.keys(raw_table)}}

      chosen_v ->
        vd_ann = Map.fetch!(raw_table, chosen_v)

        case decode_version_data(chosen_v, vd_ann) do
          {:error, _} ->
            {:error, {:handshake_decode_error, chosen_v}}

          {:ok, remote_vd} ->
            if remote_vd.network_magic != proposed_vd.network_magic do
              {:error,
               {:network_magic_mismatch, remote_vd.network_magic, proposed_vd.network_magic}}
            else
              agreed_vd = merge_agreed_version_data(chosen_v, proposed_vd, remote_vd)

              if agreed_vd.query do
                decoded_table =
                  Enum.reduce(raw_table, %{}, fn {v, ann}, acc ->
                    case decode_version_data(v, ann) do
                      {:ok, vd} -> Map.put(acc, v, vd)
                      {:error, _} -> acc
                    end
                  end)

                {:query_reply, decoded_table}
              else
                {:ok, %{version: chosen_v, version_data: agreed_vd, simultaneous_open: true}}
              end
            end
        end
    end
  end

  defp merge_agreed_version_data(chosen_v, local_vd, remote_vd) do
    base_agreed = %{
      network_magic: local_vd.network_magic,
      initiator_only: local_vd.initiator_only or remote_vd.initiator_only,
      peer_sharing:
        if(local_vd.peer_sharing == 1 and remote_vd.peer_sharing == 1, do: 1, else: 0),
      query: local_vd.query or remote_vd.query
    }

    cond do
      chosen_v >= 17 ->
        Map.put(
          base_agreed,
          :peras_support,
          Map.get(local_vd, :peras_support, false) and Map.get(remote_vd, :peras_support, false)
        )

      chosen_v == 16 and Map.has_key?(remote_vd, :peras_support) ->
        Map.put(
          base_agreed,
          :peras_support,
          Map.get(local_vd, :peras_support, false) and Map.get(remote_vd, :peras_support, false)
        )

      true ->
        base_agreed
    end
  end

  defp encode_version_data(version, vd) when version in [14, 15] do
    {:array,
     [
       {:uint, vd.network_magic},
       encode_bool(vd.initiator_only),
       {:uint, vd.peer_sharing},
       encode_bool(vd.query)
     ]}
  end

  defp encode_version_data(16, vd) do
    if Map.has_key?(vd, :peras_support) do
      encode_v16_plus_vd(vd)
    else
      encode_version_data(15, vd)
    end
  end

  defp encode_version_data(version, vd) when version >= 17 do
    encode_v16_plus_vd(vd)
  end

  defp encode_v16_plus_vd(vd) do
    {:array,
     [
       {:uint, vd.network_magic},
       encode_bool(vd.initiator_only),
       {:uint, vd.peer_sharing},
       encode_bool(vd.query),
       encode_bool(Map.get(vd, :peras_support, false))
     ]}
  end

  defp decode_version_table(%Annotated{term: {:map, entries}}) do
    decode_version_entries(entries, -1, %{})
  end

  defp decode_version_table(_), do: {:error, :invalid_version_table}

  defp decode_version_entries([], _prev, acc), do: {:ok, acc}

  defp decode_version_entries([{%Annotated{term: {:uint, v}}, vd_ann} | rest], prev, acc)
       when v > prev do
    with {:ok, vd} <- decode_version_data(v, vd_ann) do
      decode_version_entries(rest, v, Map.put(acc, v, vd))
    end
  end

  defp decode_version_entries(_, _prev, _acc), do: {:error, :unsorted_or_invalid_version_table}

  defp decode_version_data(version, %Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:uint, magic}},
              init_ann,
              %Annotated{term: {:uint, ps}},
              query_ann
            ]}
       })
       when version in [14, 15, 16] and magic <= 0xFFFFFFFF and ps in [0, 1] do
    with {:ok, init_only} <- decode_bool(init_ann),
         {:ok, query} <- decode_bool(query_ann) do
      {:ok,
       %{
         network_magic: magic,
         initiator_only: init_only,
         peer_sharing: ps,
         query: query
       }}
    end
  end

  defp decode_version_data(version, %Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:uint, magic}},
              init_ann,
              %Annotated{term: {:uint, ps}},
              query_ann,
              peras_ann
            ]}
       })
       when version >= 16 and magic <= 0xFFFFFFFF and ps in [0, 1] do
    with {:ok, init_only} <- decode_bool(init_ann),
         {:ok, query} <- decode_bool(query_ann),
         {:ok, peras} <- decode_bool(peras_ann) do
      {:ok,
       %{
         network_magic: magic,
         initiator_only: init_only,
         peer_sharing: ps,
         query: query,
         peras_support: peras
       }}
    end
  end

  defp decode_version_data(_version, _), do: {:error, :invalid_version_data}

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
end
