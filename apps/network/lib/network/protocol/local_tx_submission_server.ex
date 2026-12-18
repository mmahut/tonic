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
    Cbor.encode(
      {:array,
       [
         {:uint, 2},
         {:array,
          [
            {:array,
             [
               {:uint, @conway_era_idx},
               {:array, [encode_conway_predicate_failure(reason_text)]}
             ]}
          ]}
       ]}
    )
  end

  def encode_conway_predicate_failure(reason_text) when is_binary(reason_text) do
    cond do
      String.contains?(reason_text, "BadInputsUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 0}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "OutsideValidityIntervalUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 1}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "MaxTxSizeUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 2}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "ValueNotConservedUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 4}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "FeeTooSmallUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 7}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "InsufficientCollateral") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 13}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "ExUnitsTooBigUTxO") ->
        {:array,
         [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 17}, {:text, reason_text}]}]}]}

      String.contains?(reason_text, "ValidationTagMismatch") ->
        {:array, [{:uint, 0}, {:array, [{:uint, 1}, {:text, reason_text}]}]}

      true ->
        {:array, [{:uint, 7}, {:text, reason_text}]}
    end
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
      }) do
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
           max_depth: Cbor.block_max_depth(),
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
        {{:submit_tx, era_idx, _raw_tx}, :st_busy} when era_idx != @conway_era_idx ->
          with {:ok, :st_idle} <- transition(:st_busy, {:send, :reject_tx}),
               :ok <- safe_send(data.mux, encode_reject_era_mismatch(era_idx, @conway_era_idx)) do
            {:keep_state, data}
          else
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        {{:submit_tx, @conway_era_idx, raw_tx}, :st_busy} ->
          parent = self()
          req_ref = make_ref()
          provider_mod = data.provider_mod
          provider_arg = data.provider_arg

          {worker_pid, mref} =
            spawn_monitor(fn ->
              res =
                provider_mod.add_tx(provider_arg, raw_tx,
                  era_idx: @conway_era_idx,
                  source: :local,
                  call_timeout: :infinity
                )

              send(parent, {:local_submit_result, req_ref, res})
            end)

          {:next_state, :st_busy, %{data | pending_worker: {worker_pid, mref, req_ref}}}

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
        %{pending_worker: {_pid, mref, req_ref}} = data
      ) do
    Process.demonitor(mref, [:flush])

    case send_submit_reply(res, data) do
      :ok ->
        {:next_state, :st_idle, %{data | pending_worker: nil}}

      {:error, reason} ->
        {:stop, {:shutdown, reason}, %{data | pending_worker: nil}}
    end
  end

  def st_busy(
        :info,
        {:DOWN, mref, :process, pid, reason},
        %{pending_worker: {pid, mref, _}} = data
      ) do
    case send_submit_reply({:error, {:worker_crashed, reason}}, data) do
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

  defp send_submit_reply({:ok, _entry}, data) do
    with {:ok, :st_idle} <- transition(:st_busy, {:send, :accept_tx}) do
      safe_send(data.mux, encode_accept_tx())
    end
  end

  defp send_submit_reply(:ok, data) do
    with {:ok, :st_idle} <- transition(:st_busy, {:send, :accept_tx}) do
      safe_send(data.mux, encode_accept_tx())
    end
  end

  defp send_submit_reply({:error, reason}, data) do
    msg = format_reason(reason)

    with {:ok, :st_idle} <- transition(:st_busy, {:send, :reject_tx}) do
      safe_send(data.mux, encode_reject_conway(msg))
    end
  end

  defp kill_worker(nil), do: :ok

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
