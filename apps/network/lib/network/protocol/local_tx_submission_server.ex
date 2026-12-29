defmodule Network.Protocol.LocalTxSubmissionServer do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.Mux

  @protocol_id 6
  @max_msg_size 1_048_576
  @conway_era_idx 6

  @era_names %{
    0 => "Byron",
    1 => "Shelley",
    2 => "Allegra",
    3 => "Mary",
    4 => "Alonzo",
    5 => "Babbage",
    6 => "Conway",
    7 => "Dijkstra"
  }

  def protocol_id, do: @protocol_id

  def transition(:st_idle, {:recv, {:submit_tx, _, _}}), do: {:ok, :st_busy}
  def transition(:st_idle, {:recv, :done}), do: {:ok, :st_done}
  def transition(:st_busy, {:send, :accept_tx}), do: {:ok, :st_idle}
  def transition(:st_busy, {:send, :reject_tx}), do: {:ok, :st_idle}
  def transition(state, event), do: {:error, {:illegal_transition, state, event}}

  def encode_submit_tx(era_idx, raw_tx) when is_integer(era_idx) and is_binary(raw_tx) do
    Cbor.encode(
      {:array, [{:uint, 0}, {:array, [{:uint, era_idx}, {:tag, 24, {:bytes, raw_tx}}]}]}
    )
  end

  def encode_accept_tx, do: Cbor.encode({:array, [{:uint, 1}]})

  def encode_reject_conway(reason_text) when is_binary(reason_text) do
    encode_reject_era(@conway_era_idx, reason_text)
  end

  def encode_reject_era(7, reason_text) when is_binary(reason_text) do
    Cbor.encode(
      {:array,
       [
         {:uint, 2},
         {:array,
          [
            {:array,
             [
               {:uint, 7},
               {:array, [encode_dijkstra_predicate_failure(reason_text)]}
             ]}
          ]}
       ]}
    )
  end

  def encode_reject_era(era_idx, reason_text)
      when is_integer(era_idx) and era_idx in 0..6 and is_binary(reason_text) do
    Cbor.encode(
      {:array,
       [
         {:uint, 2},
         {:array,
          [
            {:array,
             [
               {:uint, era_idx},
               {:array, [encode_conway_predicate_failure(reason_text)]}
             ]}
          ]}
       ]}
    )
  end

  def encode_dijkstra_predicate_failure(reason_text) when is_binary(reason_text) do
    {:array, [{:uint, 2}, {:text, reason_text}]}
  end

  def encode_conway_predicate_failure(reason_text) when is_binary(reason_text) do
    {:array, [{:uint, 7}, {:text, reason_text}]}
  end

  def encode_reject_era_mismatch(tx_era_idx, ledger_era_idx \\ @conway_era_idx) do
    tx_name = Map.get(@era_names, tx_era_idx, "Unknown")
    ledger_name = Map.get(@era_names, ledger_era_idx, "Conway")

    Cbor.encode(
      {:array,
       [
         {:uint, 2},
         {:array,
          [
            {:array, [{:uint, tx_era_idx}, {:text, tx_name}]},
            {:array, [{:uint, ledger_era_idx}, {:text, ledger_name}]}
          ]}
       ]}
    )
  end

  def encode_done, do: Cbor.encode({:array, [{:uint, 3}]})

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{
               term:
                 {:array,
                  [
                    %Annotated{term: {:uint, era_idx}},
                    %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_tx}}}}
                  ]}
             }
           ]}
      })
      when era_idx in 0..7 do
    {:ok, {:submit_tx, era_idx, raw_tx}}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :done}
  end

  def decode_message(_), do: {:error, :invalid_local_tx_submission_message}

  def child_spec(opts) do
    %{
      id: Keyword.get(opts, :id, __MODULE__),
      start: {__MODULE__, :start_link, [opts]},
      restart: :permanent,
      type: :worker
    }
  end

  def start_link(opts) do
    case Keyword.get(opts, :name) do
      nil -> :gen_statem.start_link(__MODULE__, opts, [])
      name -> :gen_statem.start_link(name, __MODULE__, opts, [])
    end
  end

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    {provider_mod, provider_arg} = Keyword.fetch!(opts, :provider)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: @max_msg_size,
           max_depth: 16,
           max_nodes: 64,
           one_by_one: true
         ) do
      :ok ->
        {:ok, :st_idle,
         %{mux: mux, provider_mod: provider_mod, provider_arg: provider_arg, pending_worker: nil}}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def st_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)
    Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)

    with {:ok, msg} <- decode_message(ann),
         {:ok, next_state} <- transition(:st_idle, {:recv, msg}) do
      case {msg, next_state} do
        {{:submit_tx, era_idx, raw_tx}, :st_busy} ->
          active_era_idx = provider_era_idx(data)

          if era_idx != active_era_idx do
            with {:ok, :st_idle} <- transition(:st_busy, {:send, :reject_tx}),
                 :ok <- safe_send(data.mux, encode_reject_era_mismatch(era_idx, active_era_idx)) do
              {:keep_state, data}
            else
              {:error, reason} -> {:stop, {:shutdown, reason}, data}
            end
          else
            parent = self()
            req_ref = make_ref()
            provider_mod = data.provider_mod
            provider_arg = data.provider_arg

            {worker_pid, mref} =
              spawn_monitor(fn ->
                res =
                  provider_mod.add_tx(provider_arg, raw_tx,
                    era_idx: era_idx,
                    source: :local,
                    call_timeout: :infinity
                  )

                send(parent, {:local_submit_result, req_ref, res})
              end)

            {:next_state, :st_busy,
             %{data | pending_worker: {worker_pid, mref, req_ref, era_idx}}}
          end

        {:done, :st_done} ->
          {:next_state, :st_done, data}
      end
    else
      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_busy(
        :info,
        {:local_submit_result, req_ref, res},
        %{pending_worker: {_pid, mref, req_ref, era_idx}} = data
      ) do
    Process.demonitor(mref, [:flush])

    case send_submit_reply(res, era_idx, data) do
      :ok ->
        {:next_state, :st_idle, %{data | pending_worker: nil}}

      {:error, reason} ->
        {:stop, {:shutdown, reason}, %{data | pending_worker: nil}}
    end
  end

  def st_busy(
        :info,
        {:DOWN, mref, :process, pid, reason},
        %{pending_worker: {pid, mref, _, era_idx}} = data
      ) do
    case send_submit_reply({:error, {:worker_crashed, reason}}, era_idx, data) do
      :ok ->
        {:next_state, :st_idle, %{data | pending_worker: nil}}

      {:error, send_reason} ->
        {:stop, {:shutdown, send_reason}, %{data | pending_worker: nil}}
    end
  end

  def st_busy(:info, {:mux_closed, @protocol_id, reason}, data) do
    kill_worker(data.pending_worker)
    {:stop, {:shutdown, {:mux_closed, reason}}, %{data | pending_worker: nil}}
  end

  def st_busy(:info, {:mux_msg, @protocol_id, ann}, data) do
    kill_worker(data.pending_worker)
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_busy, ann.raw}}, %{data | pending_worker: nil}}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
  end

  defp send_submit_reply({:ok, _entry}, _era_idx, data) do
    with {:ok, :st_idle} <- transition(:st_busy, {:send, :accept_tx}) do
      safe_send(data.mux, encode_accept_tx())
    end
  end

  defp send_submit_reply(:ok, _era_idx, data) do
    with {:ok, :st_idle} <- transition(:st_busy, {:send, :accept_tx}) do
      safe_send(data.mux, encode_accept_tx())
    end
  end

  defp send_submit_reply({:error, {:unsupported_era, bad_era}}, _era_idx, data) do
    with {:ok, :st_idle} <- transition(:st_busy, {:send, :reject_tx}) do
      safe_send(data.mux, encode_reject_era_mismatch(bad_era, provider_era_idx(data)))
    end
  end

  defp send_submit_reply({:error, reason}, era_idx, data) do
    msg = format_reason(reason)

    with {:ok, :st_idle} <- transition(:st_busy, {:send, :reject_tx}) do
      safe_send(data.mux, encode_reject_era(era_idx, msg))
    end
  end

  defp provider_era_idx(%{provider_mod: mod, provider_arg: arg}) do
    if Code.ensure_loaded?(mod) and function_exported?(mod, :current_era_idx, 1) do
      mod.current_era_idx(arg)
    else
      @conway_era_idx
    end
  rescue
    _ -> @conway_era_idx
  catch
    :exit, _ -> @conway_era_idx
  end

  defp kill_worker(nil), do: :ok

  defp kill_worker({pid, mref, _req_ref, _era_idx}) do
    Process.demonitor(mref, [:flush])
    if Process.alive?(pid), do: Process.exit(pid, :kill)
    :ok
  end

  defp kill_worker({pid, mref, _req_ref}) do
    Process.demonitor(mref, [:flush])
    if Process.alive?(pid), do: Process.exit(pid, :kill)
    :ok
  end

  defp format_reason(reason) when is_binary(reason), do: reason
  defp format_reason(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp format_reason(reason), do: inspect(reason)

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
