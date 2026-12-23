defmodule Conformance.DiffFuzz.N2CClient do
  alias Cbor.Annotated
  alias Network.Mux.{Framer, SDU}
  alias Network.Protocol.{HandshakeN2C, LocalTxSubmissionServer}

  @protocol_id 6
  @default_magic 42

  defstruct [
    :name,
    :socket_path,
    :sock,
    :framer,
    tcp_buf: <<>>,
    sdu_buf: [],
    txs_on_conn: 0,
    magic: @default_magic
  ]

  def new(name, socket_path, opts \\ []) do
    magic = Keyword.get(opts, :network_magic, @default_magic)
    %__MODULE__{name: name, socket_path: socket_path, magic: magic}
  end

  def close(%__MODULE__{sock: nil} = client) do
    %{client | framer: nil, tcp_buf: <<>>, sdu_buf: [], txs_on_conn: 0}
  end

  def close(%__MODULE__{sock: sock} = client) do
    :gen_tcp.close(sock)
    %{client | sock: nil, framer: nil, tcp_buf: <<>>, sdu_buf: [], txs_on_conn: 0}
  end

  def submit_tx(%__MODULE__{} = client, era_idx, raw_tx, timeout_ms \\ 15_000)
      when is_integer(era_idx) and is_binary(raw_tx) do
    reused? = client.sock != nil and client.txs_on_conn > 0

    case do_submit(client, era_idx, raw_tx, timeout_ms) do
      {:disconnect, reason, closed_client} when reused? ->
        if timeout_reason?(reason) do
          {:disconnect, reason, closed_client}
        else
          do_submit(closed_client, era_idx, raw_tx, timeout_ms)
        end

      other ->
        other
    end
  end

  def submit_both(oracle_client, tonic_client, era_idx, raw_tx, timeout_ms \\ 15_000) do
    t_o = Task.async(fn -> submit_tx(oracle_client, era_idx, raw_tx, timeout_ms) end)
    t_t = Task.async(fn -> submit_tx(tonic_client, era_idx, raw_tx, timeout_ms) end)

    {o_res, o_raw, next_o} = await_submit_task(t_o, oracle_client, timeout_ms + 10_000)
    {t_res, t_raw, next_t} = await_submit_task(t_t, tonic_client, timeout_ms + 10_000)

    {o_reason, o_detail} = summarize_side(o_res, o_raw, &classify_oracle/1)
    {t_reason, t_detail} = summarize_side(t_res, t_raw, &classify_tonic/1)

    status = classify_pair_status(o_res, o_raw, t_res, t_reason)

    result = %{
      status: status,
      divergence?:
        status in [
          :accept_vs_reject,
          :oracle_reject_vs_tonic_decode_fail,
          :oracle_disconnect_vs_tonic_ledger_reject
        ],
      critical?: status == :accept_vs_reject,
      oracle_outcome: o_res,
      oracle_reason: o_reason,
      oracle_detail: o_detail,
      tonic_outcome: t_res,
      tonic_reason: t_reason,
      tonic_detail: t_detail
    }

    {result, next_o, next_t}
  end

  defp await_submit_task(task, fallback_client, wait_ms) do
    case Task.yield(task, wait_ms) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      {:exit, reason} -> {:disconnect, {:task_exit, reason}, close(fallback_client)}
      nil -> {:disconnect, :timeout, close(fallback_client)}
    end
  end

  @doc false
  def classify_pair_status(:accept, _o_raw, :accept, _t_reason), do: :both_accept
  def classify_pair_status(:disconnect, _o_raw, :disconnect, _t_reason), do: :both_disconnect

  def classify_pair_status(:accept, _o_raw, _, _t_reason), do: :accept_vs_reject
  def classify_pair_status(_, _o_raw, :accept, _t_reason), do: :accept_vs_reject

  def classify_pair_status(:reject, _o_raw, :reject, "DecodingFailure"),
    do: :oracle_reject_vs_tonic_decode_fail

  def classify_pair_status(:reject, _o_raw, :reject, _t_reason), do: :both_reject

  def classify_pair_status(:disconnect, o_raw, :reject, _t_reason)
      when o_raw in [:timeout, {:recv_error, :timeout}],
      do: :oracle_timeout_tonic_reject

  def classify_pair_status(:disconnect, _o_raw, :reject, "DecodingFailure"),
    do: :oracle_disconnect_tonic_decode_fail

  def classify_pair_status(:disconnect, _o_raw, :reject, _t_reason),
    do: :oracle_disconnect_vs_tonic_ledger_reject

  def classify_pair_status(:reject, _o_raw, :disconnect, _t_reason), do: :accept_vs_reject

  defp timeout_reason?(:timeout), do: true
  defp timeout_reason?({:recv_error, :timeout}), do: true
  defp timeout_reason?(_), do: false

  defp do_submit(client, era_idx, raw_tx, timeout_ms) do
    case ensure_connected(client) do
      {:ok, conn_client} ->
        payload = LocalTxSubmissionServer.encode_submit_tx(era_idx, raw_tx)

        with {:ok, frames} <- SDU.encode_chunks(@protocol_id, :initiator, payload),
             :ok <- :gen_tcp.send(conn_client.sock, frames) do
          deadline = System.monotonic_time(:millisecond) + timeout_ms
          recv_reply(%{conn_client | txs_on_conn: conn_client.txs_on_conn + 1}, deadline)
        else
          {:error, reason} ->
            {:disconnect, {:send_error, reason}, close(conn_client)}
        end

      {:error, reason, closed_client} ->
        {:disconnect, {:connect_error, reason}, closed_client}
    end
  end

  defp ensure_connected(%__MODULE__{sock: sock} = client) when sock != nil do
    {:ok, client}
  end

  defp ensure_connected(%__MODULE__{} = client) do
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
          max_depth: Cbor.block_max_depth(),
          max_nodes: :infinity
        )

      {:ok,
       %{
         client
         | sock: sock,
           framer: framer,
           tcp_buf: Map.get(hs, :trailing_tcp, <<>>),
           sdu_buf: Map.get(hs, :trailing_sdus, []),
           txs_on_conn: 0
       }}
    else
      {:error, reason} ->
        {:error, reason, close(client)}
    end
  end

  defp recv_reply(
         %__MODULE__{
           sdu_buf: [%SDU{protocol_id: @protocol_id, mode: :responder, payload: payload} | rest]
         } = client,
         deadline
       ) do
    case Framer.push(client.framer, payload, :one) do
      {:ok, [ann], next_framer} ->
        client = %{client | framer: next_framer, sdu_buf: rest}
        decode_reply(ann, client)

      {:ok, [], next_framer} ->
        recv_reply(%{client | framer: next_framer, sdu_buf: rest}, deadline)

      {:error, reason} ->
        {:disconnect, {:framer_error, reason}, close(client)}
    end
  end

  defp recv_reply(%__MODULE__{sdu_buf: [_other | rest]} = client, deadline) do
    recv_reply(%{client | sdu_buf: rest}, deadline)
  end

  defp recv_reply(%__MODULE__{sdu_buf: []} = client, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:disconnect, :timeout, close(client)}
    else
      case :gen_tcp.recv(client.sock, 0, remaining) do
        {:ok, data} ->
          combined = client.tcp_buf <> data

          case SDU.decode_stream(combined) do
            {:ok, sdus, rest_tcp} ->
              recv_reply(%{client | tcp_buf: rest_tcp, sdu_buf: sdus}, deadline)

            {:error, reason} ->
              {:disconnect, {:sdu_decode_error, reason}, close(client)}
          end

        {:error, reason} ->
          {:disconnect, {:recv_error, reason}, close(client)}
      end
    end
  end

  defp decode_reply(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}, client) do
    {:accept, nil, client}
  end

  defp decode_reply(
         %Annotated{term: {:array, [%Annotated{term: {:uint, 2}}, reason_ann]}},
         client
       ) do
    {:reject, reason_ann, client}
  end

  defp decode_reply(other, client) do
    {:disconnect, {:unexpected_reply, inspect(other.term, limit: 8)}, close(client)}
  end

  defp summarize_side(:accept, _raw, _classifier), do: {"accept", []}

  defp summarize_side(:disconnect, reason, _classifier) do
    {"disconnect:#{inspect(reason)}", [inspect(reason)]}
  end

  defp summarize_side(:reject, ann, classifier) do
    {label, list} = classifier.(ann)
    {label, list ++ ["raw:" <> cbor_shape(ann, 4)]}
  end

  def classify_tonic(nil), do: {"accept", []}

  def classify_tonic(reason_ann) do
    texts = collect_texts(reason_ann)

    case texts do
      [_ | _] ->
        joined = Enum.join(texts, " | ")
        {normalize_tonic_reason(joined), texts}

      [] ->
        shape = cbor_shape(reason_ann, 4)
        {shape, [shape]}
    end
  end

  def classify_oracle(nil), do: {"accept", []}

  def classify_oracle(reason_ann) do
    case unwrap_apply_tx_err(reason_ann) do
      {:era_mismatch, tx_era, ledger_era} ->
        tag = "EraMismatch(#{tx_era}->#{ledger_era})"
        {tag, [tag]}

      {:conway_failures, failures} ->
        labels = Enum.map(failures, &decode_conway_ledger_failure/1) |> Enum.uniq()
        {Enum.join(labels, "+"), labels}

      {:other, shape} ->
        {shape, [shape]}
    end
  end

  defp unwrap_apply_tx_err(%Annotated{
         term:
           {:array,
            [
              %Annotated{
                term:
                  {:array,
                   [%Annotated{term: {:uint, tx_era}}, %Annotated{term: {:text, tx_name}}]}
              },
              %Annotated{
                term:
                  {:array, [%Annotated{term: {:uint, l_era}}, %Annotated{term: {:text, l_name}}]}
              }
            ]}
       }) do
    {:era_mismatch, "#{tx_era}:#{tx_name}", "#{l_era}:#{l_name}"}
  end

  defp unwrap_apply_tx_err(%Annotated{
         term: {:array, [%Annotated{term: {:array, [%Annotated{term: {:uint, 6}}, list_ann]}}]}
       }) do
    {:conway_failures, unwrap_list(list_ann)}
  end

  defp unwrap_apply_tx_err(%Annotated{
         term: {:array, [%Annotated{term: {:uint, 6}}, list_ann]}
       }) do
    {:conway_failures, unwrap_list(list_ann)}
  end

  defp unwrap_apply_tx_err(%Annotated{term: {k, items}} = ann) when k in [:array, :array_indef] do
    case items do
      [%Annotated{term: {:uint, era}}, inner] when era in 0..7 ->
        case inner do
          %Annotated{term: {lk, _}} when lk in [:array, :array_indef] ->
            if era == 6,
              do: {:conway_failures, unwrap_list(inner)},
              else: {:other, "Era#{era}:" <> cbor_shape(inner, 3)}

          _ ->
            {:other, cbor_shape(ann, 4)}
        end

      _ ->
        {:other, cbor_shape(ann, 4)}
    end
  end

  defp unwrap_apply_tx_err(ann) do
    {:other, cbor_shape(ann, 4)}
  end

  defp decode_conway_ledger_failure(%Annotated{
         term: {k, [%Annotated{term: {:uint, tag}} | rest]}
       })
       when k in [:array, :array_indef] do
    case {tag, rest} do
      {1, [utxow]} ->
        decode_conway_utxow_failure(utxow)

      {2, [certs]} ->
        "ConwayCertsFailure(" <> decode_certs_failure(certs) <> ")"

      {3, _} ->
        "ConwayGovFailure"

      {4, [wdrl]} ->
        "ConwayWdrlNotDelegatedToDRep(" <> cbor_shape(wdrl, 2) <> ")"

      {5, [_]} ->
        "ConwayTreasuryValueMismatch"

      {6, [_]} ->
        "ConwayTxRefScriptsSizeTooBig"

      {7, [text_ann | _]} ->
        "ConwayMempoolFailure:" <> normalize_tonic_reason(extract_text(text_ann))

      {other, _} ->
        "ConwayLedgerFailure(#{other})"
    end
  end

  defp decode_conway_ledger_failure(ann), do: "Ledger:" <> cbor_shape(ann, 3)

  defp decode_conway_utxow_failure(%Annotated{term: {k, [%Annotated{term: {:uint, tag}} | rest]}})
       when k in [:array, :array_indef] do
    case {tag, rest} do
      {0, [utxo]} -> decode_conway_utxo_failure(utxo)
      {1, _} -> "InvalidWitnessesUTXOW"
      {2, _} -> "MissingVKeyWitnessesUTXOW"
      {3, _} -> "MissingScriptWitnessesUTXOW"
      {4, _} -> "ScriptWitnessNotValidatingUTXOW"
      {5, _} -> "MissingTxBodyMetadataHash"
      {6, _} -> "MissingTxMetadata"
      {7, _} -> "ConflictingMetadataHash"
      {8, _} -> "InvalidMetadata"
      {9, _} -> "ExtraneousScriptWitnessesUTXOW"
      {10, _} -> "MissingRedeemers"
      {11, _} -> "MissingRequiredDatums"
      {12, _} -> "NotAllowedSupplementalDatums"
      {13, _} -> "PPViewHashesDontMatch"
      {14, _} -> "UnspendableUTxONoDatumHash"
      {15, _} -> "ExtraRedeemers"
      {16, _} -> "MalformedScriptWitnesses"
      {17, _} -> "MalformedReferenceScripts"
      {18, _} -> "PPViewHashesDontMatch"
      {other, _} -> "ConwayUtxowFailure(#{other})"
    end
  end

  defp decode_conway_utxow_failure(ann), do: "Utxow:" <> cbor_shape(ann, 3)

  defp decode_conway_utxo_failure(%Annotated{term: {k, [%Annotated{term: {:uint, tag}} | rest]}})
       when k in [:array, :array_indef] do
    case {tag, rest} do
      {0, [utos]} -> "UtxosFailure(" <> decode_utxos_failure(utos) <> ")"
      {1, _} -> "BadInputsUTxO"
      {2, _} -> "OutsideValidityIntervalUTxO"
      {3, _} -> "MaxTxSizeUTxO"
      {4, _} -> "InputSetEmptyUTxO"
      {5, _} -> "FeeTooSmallUTxO"
      {6, _} -> "ValueNotConservedUTxO"
      {7, _} -> "OutputTooSmallUTxO"
      {8, _} -> "OutputBootAddrAttrsTooBig"
      {9, _} -> "WrongNetwork"
      {10, _} -> "WrongNetworkWithdrawal"
      {11, _} -> "OutputTooBigUTxO"
      {12, _} -> "InsufficientCollateral"
      {13, _} -> "WrongNetworkInTxBody"
      {14, _} -> "ExUnitsTooBigUTxO"
      {15, _} -> "OutsideForecast"
      {16, _} -> "TooManyCollateralInputs"
      {17, _} -> "CollateralContainsNonADA"
      {19, _} -> "NoCollateralInputs"
      {20, _} -> "IncorrectTotalCollateralField"
      {21, _} -> "BabbageOutputTooSmallUTxO"
      {other, _} -> "ConwayUtxoFailure(#{other})"
    end
  end

  defp decode_conway_utxo_failure(ann), do: "Utxo:" <> cbor_shape(ann, 3)

  defp decode_utxos_failure(%Annotated{term: {k, [%Annotated{term: {:uint, tag}} | _]}})
       when k in [:array, :array_indef] do
    case tag do
      0 -> "ValidationTagMismatch"
      1 -> "CollectErrors"
      other -> "UtxosFailure(#{other})"
    end
  end

  defp decode_utxos_failure(ann), do: cbor_shape(ann, 2)

  defp decode_certs_failure(%Annotated{term: {k, [%Annotated{term: {:uint, tag}} | rest]}})
       when k in [:array, :array_indef] do
    case {tag, rest} do
      {0, [sub]} -> "WithdrawalsNotInRewardsCERTS/" <> cbor_shape(sub, 2)
      {1, [sub]} -> "CertFailure(" <> cbor_shape(sub, 2) <> ")"
      {other, _} -> "Certs(#{other})"
    end
  end

  defp decode_certs_failure(ann), do: cbor_shape(ann, 2)

  defp unwrap_list(%Annotated{term: {k, items}}) when k in [:array, :array_indef], do: items
  defp unwrap_list(other), do: [other]

  defp collect_texts(%Annotated{term: {:text, text}}), do: [text]

  defp collect_texts(%Annotated{term: {k, items}}) when k in [:array, :array_indef] do
    Enum.flat_map(items, &collect_texts/1)
  end

  defp collect_texts(%Annotated{term: {k, pairs}}) when k in [:map, :map_indef] do
    Enum.flat_map(pairs, fn {ka, va} -> collect_texts(ka) ++ collect_texts(va) end)
  end

  defp collect_texts(%Annotated{term: {:tag, _t, inner}}), do: collect_texts(inner)
  defp collect_texts(_), do: []

  defp extract_text(%Annotated{term: {:text, t}}), do: t
  defp extract_text(other), do: cbor_shape(other, 2)

  defp normalize_tonic_reason(text) do
    cond do
      String.contains?(text, "BadInputsUTxO") -> "BadInputsUTxO"
      String.contains?(text, "OutsideValidityIntervalUTxO") -> "OutsideValidityIntervalUTxO"
      String.contains?(text, "MaxTxSizeUTxO") -> "MaxTxSizeUTxO"
      String.contains?(text, "InputSetEmptyUTxO") -> "InputSetEmptyUTxO"
      String.contains?(text, "FeeTooSmallUTxO") -> "FeeTooSmallUTxO"
      String.contains?(text, "ValueNotConservedUTxO") -> "ValueNotConservedUTxO"
      String.contains?(text, "InsufficientCollateral") -> "InsufficientCollateral"
      String.contains?(text, "ExUnitsTooBigUTxO") -> "ExUnitsTooBigUTxO"
      String.contains?(text, "ValidationTagMismatch") -> "ValidationTagMismatch"
      String.contains?(text, "ConwayTxRefScriptsSizeTooBig") -> "ConwayTxRefScriptsSizeTooBig"
      String.contains?(text, "PPViewHashesDontMatch") -> "PPViewHashesDontMatch"
      String.contains?(text, "DecodingFailure") -> "DecodingFailure"
      true -> String.slice(text, 0, 120)
    end
  end

  defp cbor_shape(%Annotated{term: term}, depth) when depth <= 0 do
    case term do
      {:uint, n} -> Integer.to_string(n)
      {:nint, n} -> Integer.to_string(n)
      {:text, t} -> inspect(String.slice(t, 0, 40))
      {:bytes, b} -> "bytes(#{byte_size(b)})"
      {k, items} when k in [:array, :array_indef] -> "arr(#{length(items)})"
      {k, pairs} when k in [:map, :map_indef] -> "map(#{length(pairs)})"
      {:tag, t, _} -> "tag(#{t})"
      {:simple, s} -> "simple(#{s})"
      other -> inspect(other)
    end
  end

  defp cbor_shape(%Annotated{term: term}, depth) do
    case term do
      {:uint, n} ->
        Integer.to_string(n)

      {:nint, n} ->
        Integer.to_string(n)

      {:text, t} ->
        inspect(String.slice(t, 0, 80))

      {:bytes, b} ->
        "bytes(#{byte_size(b)})"

      {k, items} when k in [:array, :array_indef] ->
        inner = items |> Enum.take(6) |> Enum.map(&cbor_shape(&1, depth - 1)) |> Enum.join(",")
        suffix = if length(items) > 6, do: ",...", else: ""
        "[" <> inner <> suffix <> "]"

      {k, pairs} when k in [:map, :map_indef] ->
        "map(#{length(pairs)})"

      {:tag, t, inner} ->
        "tag(#{t}," <> cbor_shape(inner, depth - 1) <> ")"

      {:simple, s} ->
        "simple(#{s})"

      other ->
        inspect(other)
    end
  end
end
