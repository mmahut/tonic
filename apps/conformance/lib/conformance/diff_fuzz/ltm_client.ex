defmodule Conformance.DiffFuzz.LtmClient do
  @moduledoc """
  Node-to-Client LocalTxMonitor (mini-protocol 9) Unix-socket client.
  """

  alias Cbor.Annotated
  alias Network.Mux.{Framer, SDU}
  alias Network.Protocol.HandshakeN2C

  @protocol_id 9
  @mainnet_magic 764_824_073
  @default_era_idx 6

  defstruct [
    :name,
    :socket_path,
    :sock,
    :framer,
    :version,
    tcp_buf: <<>>,
    sdu_buf: [],
    state: :idle,
    magic: @mainnet_magic
  ]

  @doc "Creates a new disconnected LocalTxMonitor client."
  def new(name, socket_path, opts \\ []) do
    magic = Keyword.get(opts, :network_magic, @mainnet_magic)
    %__MODULE__{name: name, socket_path: socket_path, magic: magic}
  end

  @doc "Connects to the node Unix socket and runs the N2C handshake."
  def connect(%__MODULE__{sock: sock} = client) when sock != nil, do: {:ok, client}

  def connect(%__MODULE__{} = client) do
    path_charlist = String.to_charlist(client.socket_path)

    with {:ok, sock} <-
           :gen_tcp.connect(
             {:local, path_charlist},
             0,
             [:binary, active: false, packet: :raw],
             10_000
           ),
         {:ok, hs} <- HandshakeN2C.execute(sock, network_magic: client.magic, timeout_ms: 10_000) do
      framer =
        Framer.new(@protocol_id,
          ingress_limit: SDU.ingress_limit(@protocol_id),
          max_msg_size: 4_194_304,
          max_depth: Cbor.block_max_depth()
        )

      {:ok,
       %{
         client
         | sock: sock,
           framer: framer,
           version: hs.version,
           tcp_buf: Map.get(hs, :trailing_tcp, <<>>),
           sdu_buf: Map.get(hs, :trailing_sdus, []),
           state: :idle
       }}
    else
      {:error, reason} -> {:error, reason, close(client)}
    end
  end

  @doc "Closes the underlying Unix socket and resets connection state."
  def close(%__MODULE__{sock: nil} = client) do
    %{client | framer: nil, version: nil, tcp_buf: <<>>, sdu_buf: [], state: :idle}
  end

  def close(%__MODULE__{sock: sock} = client) do
    :gen_tcp.close(sock)
    %{client | sock: nil, framer: nil, version: nil, tcp_buf: <<>>, sdu_buf: [], state: :idle}
  end

  @doc "Acquires the current mempool snapshot from :idle state."
  def acquire(client, timeout_ms \\ 15_000)

  def acquire(%__MODULE__{state: :idle} = client, timeout_ms) do
    send_acquire(client, timeout_ms)
  end

  def acquire(%__MODULE__{state: :acquired} = client, timeout_ms) do
    with {:ok, released} <- release(client, timeout_ms) do
      send_acquire(released, timeout_ms)
    end
  end

  @doc "Blocks from :acquired state until the mempool snapshot changes."
  def await_acquire(client, timeout_ms \\ 60_000)

  def await_acquire(%__MODULE__{state: :acquired} = client, timeout_ms) do
    send_acquire(client, timeout_ms)
  end

  def await_acquire(%__MODULE__{state: :acquiring} = client, timeout_ms) do
    await_pending_acquire(client, timeout_ms)
  end

  def await_acquire(%__MODULE__{state: :idle} = client, timeout_ms) do
    with {:ok, _slot, acquired} <- acquire(client, timeout_ms) do
      send_acquire(acquired, timeout_ms)
    end
  end

  @doc "Fetches the next transaction in the acquired mempool snapshot."
  def next_tx(%__MODULE__{state: :acquired} = client, timeout_ms \\ 15_000) do
    payload = Cbor.encode({:array, [{:uint, 5}]})

    with {:ok, conn_client} <- ensure_connected(client),
         :ok <- send_payload(conn_client, payload),
         {:ok, ann, next_client} <- recv_msg(conn_client, timeout_ms) do
      decode_next_tx(ann, next_client)
    end
  end

  @doc "Drains all transactions from the currently acquired snapshot."
  def drain_snapshot(%__MODULE__{state: :acquired} = client, timeout_ms \\ 15_000) do
    do_drain(client, timeout_ms, [])
  end

  @doc "Checks whether a transaction exists in the acquired mempool snapshot."
  def has_tx?(%__MODULE__{state: :acquired} = client, era_idx, tx_id, timeout_ms \\ 15_000)
      when is_integer(era_idx) and byte_size(tx_id) == 32 do
    payload = Cbor.encode({:array, [{:uint, 7}, {:array, [{:uint, era_idx}, {:bytes, tx_id}]}]})

    with {:ok, conn_client} <- ensure_connected(client),
         :ok <- send_payload(conn_client, payload),
         {:ok, ann, next_client} <- recv_msg(conn_client, timeout_ms) do
      decode_has_tx(ann, next_client)
    end
  end

  @doc "Releases the acquired snapshot and returns to :idle state."
  def release(client, timeout_ms \\ 15_000)

  def release(%__MODULE__{state: :idle} = client, _timeout_ms), do: {:ok, client}

  def release(%__MODULE__{state: :acquired} = client, _timeout_ms) do
    payload = Cbor.encode({:array, [{:uint, 3}]})

    case send_payload(client, payload) do
      :ok -> {:ok, %{client | state: :idle}}
      err -> err
    end
  end

  defp do_drain(client, timeout_ms, acc) do
    case next_tx(client, timeout_ms) do
      {:ok, nil, next_client} ->
        {:ok, Enum.reverse(acc), next_client}

      {:ok, tx_entry, next_client} ->
        do_drain(next_client, timeout_ms, [tx_entry | acc])

      {:error, _reason, _closed} = err ->
        err
    end
  end

  defp send_acquire(client, timeout_ms) do
    payload = Cbor.encode({:array, [{:uint, 1}]})

    with {:ok, conn_client} <- ensure_connected(client),
         :ok <- send_payload(conn_client, payload) do
      await_pending_acquire(%{conn_client | state: :acquiring}, timeout_ms)
    end
  end

  defp await_pending_acquire(client, timeout_ms) do
    case recv_msg(client, timeout_ms) do
      {:ok, ann, next_client} -> decode_acquired(ann, next_client)
      {:error, :timeout, timeout_client} -> {:error, :timeout, timeout_client}
      {:error, _reason, _closed} = err -> err
    end
  end

  defp ensure_connected(%__MODULE__{sock: sock} = client) when sock != nil, do: {:ok, client}

  defp ensure_connected(%__MODULE__{} = client) do
    case connect(client) do
      {:ok, conn} -> {:ok, conn}
      {:error, reason, closed} -> {:error, {:connect_error, reason}, closed}
    end
  end

  defp send_payload(%__MODULE__{sock: sock} = client, payload) do
    with {:ok, frames} <- SDU.encode_chunks(@protocol_id, :initiator, payload),
         :ok <- :gen_tcp.send(sock, frames) do
      :ok
    else
      {:error, reason} -> {:error, {:send_error, reason}, close(client)}
    end
  end

  defp recv_msg(%__MODULE__{} = client, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_recv_msg(client, deadline)
  end

  defp do_recv_msg(
         %__MODULE__{
           sdu_buf: [%SDU{protocol_id: @protocol_id, mode: :responder, payload: payload} | rest]
         } = client,
         deadline
       ) do
    case Framer.push(client.framer, payload, :one) do
      {:ok, [ann], next_framer} ->
        {:ok, ann, %{client | framer: next_framer, sdu_buf: rest}}

      {:ok, [], next_framer} ->
        do_recv_msg(%{client | framer: next_framer, sdu_buf: rest}, deadline)

      {:error, reason} ->
        {:error, {:framer_error, reason}, close(client)}
    end
  end

  defp do_recv_msg(%__MODULE__{sdu_buf: [_other | rest]} = client, deadline) do
    do_recv_msg(%{client | sdu_buf: rest}, deadline)
  end

  defp do_recv_msg(%__MODULE__{sdu_buf: []} = client, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      timeout_or_close(client)
    else
      chunk_ms = min(remaining, 5_000)

      case :gen_tcp.recv(client.sock, 0, chunk_ms) do
        {:ok, data} ->
          combined = client.tcp_buf <> data

          case SDU.decode_stream(combined) do
            {:ok, sdus, rest_tcp} ->
              do_recv_msg(%{client | tcp_buf: rest_tcp, sdu_buf: sdus}, deadline)

            {:error, reason} ->
              {:error, {:sdu_decode_error, reason}, close(client)}
          end

        {:error, :timeout} ->
          remaining_after = deadline - System.monotonic_time(:millisecond)

          if remaining_after <= 0 do
            timeout_or_close(client)
          else
            do_recv_msg(client, deadline)
          end

        {:error, reason} ->
          {:error, {:recv_error, reason}, close(client)}
      end
    end
  end

  defp timeout_or_close(%__MODULE__{state: :acquiring} = client), do: {:error, :timeout, client}
  defp timeout_or_close(client), do: {:error, :timeout, close(client)}

  defp decode_acquired(
         %Annotated{
           term: {:array, [%Annotated{term: {:uint, 2}}, %Annotated{term: {:uint, slot}}]}
         },
         client
       ) do
    {:ok, slot, %{client | state: :acquired}}
  end

  defp decode_acquired(%Annotated{} = ann, client) do
    {:error, {:unexpected_acquired, inspect(ann.term, limit: 8)}, close(client)}
  end

  defp decode_next_tx(%Annotated{term: {:array, [%Annotated{term: {:uint, 6}}]}}, client) do
    {:ok, nil, client}
  end

  defp decode_next_tx(
         %Annotated{term: {:array, [%Annotated{term: {:uint, 6}}, tx_ann]}},
         client
       ) do
    case decode_gen_tx(tx_ann) do
      {:ok, entry} ->
        {:ok, entry, client}

      {:error, reason} ->
        {:error, reason, close(client)}
    end
  end

  defp decode_next_tx(%Annotated{} = ann, client) do
    {:error, {:unexpected_next_tx, inspect(ann.term, limit: 8)}, close(client)}
  end

  defp decode_gen_tx(%Annotated{
         term:
           {:array,
            [
              %Annotated{term: {:uint, era_idx}},
              %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_tx}}}}
            ]}
       }) do
    {:ok, %{era_idx: era_idx, raw_tx: raw_tx}}
  end

  defp decode_gen_tx(%Annotated{
         term: {:array, [%Annotated{term: {:uint, era_idx}}, %Annotated{raw: raw_tx}]}
       }) do
    {:ok, %{era_idx: era_idx, raw_tx: raw_tx}}
  end

  defp decode_gen_tx(%Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_tx}}}}) do
    {:ok, %{era_idx: @default_era_idx, raw_tx: raw_tx}}
  end

  defp decode_gen_tx(%Annotated{term: {:bytes, raw_tx}}) do
    {:ok, %{era_idx: @default_era_idx, raw_tx: raw_tx}}
  end

  defp decode_gen_tx(%Annotated{} = ann) do
    {:error, {:unexpected_gen_tx, inspect(ann.term, limit: 8)}}
  end

  defp decode_has_tx(
         %Annotated{term: {:array, [%Annotated{term: {:uint, 8}}, bool_ann]}},
         client
       ) do
    case decode_bool(bool_ann.term) do
      {:ok, bool} -> {:ok, bool, client}
      :error -> {:error, {:unexpected_has_tx_bool, inspect(bool_ann.term)}, close(client)}
    end
  end

  defp decode_has_tx(%Annotated{} = ann, client) do
    {:error, {:unexpected_has_tx, inspect(ann.term, limit: 8)}, close(client)}
  end

  defp decode_bool(true), do: {:ok, true}
  defp decode_bool(false), do: {:ok, false}
  defp decode_bool({:simple, 21}), do: {:ok, true}
  defp decode_bool({:simple, 20}), do: {:ok, false}
  defp decode_bool(_), do: :error
end
