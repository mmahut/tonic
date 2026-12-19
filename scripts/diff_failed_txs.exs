defmodule DiffFailedTxs.N2CClient do
  alias Network.Mux.{Framer, SDU}
  alias Network.Protocol.{HandshakeN2C, LocalTxSubmissionServer}

  @protocol_id 6
  @mainnet_magic 764_824_073

  defstruct [
    :name,
    :socket_path,
    :sock,
    :framer,
    tcp_buf: <<>>,
    sdu_buf: [],
    txs_on_conn: 0,
    magic: @mainnet_magic
  ]

  def new(name, socket_path, magic \\ @mainnet_magic) do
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
      {:disconnect, _reason, closed_client} when reused? ->
        do_submit(closed_client, era_idx, raw_tx, timeout_ms)

      other ->
        other
    end
  end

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
          max_depth: Cbor.block_max_depth()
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

  defp decode_reply(%Cbor.Annotated{term: {:array, [%Cbor.Annotated{term: {:uint, 1}}]}}, client) do
    {:accept, nil, client}
  end

  defp decode_reply(
         %Cbor.Annotated{term: {:array, [%Cbor.Annotated{term: {:uint, 2}}, reason_ann]}},
         client
       ) do
    {:reject, reason_ann, client}
  end

  defp decode_reply(other, client) do
    {:disconnect, {:unexpected_reply, inspect(other.term, limit: 8)}, close(client)}
  end
end

defmodule DiffFailedTxs.ReasonParser do
  alias Cbor.Annotated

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

  def cbor_summary(ann, depth \\ 4) do
    cbor_shape(ann, depth)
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

defmodule DiffFailedTxs.Runner do
  alias DiffFailedTxs.{N2CClient, ReasonParser}

  def main(argv) do
    {opts, _rest, invalid} =
      OptionParser.parse(argv,
        strict: [
          oracle_socket: :string,
          tonic_socket: :string,
          input: :string,
          report: :string,
          limit: :integer,
          era: :integer,
          timeout_ms: :integer
        ]
      )

    if invalid != [] do
      IO.puts(:stderr, "Invalid options: #{inspect(invalid)}")
      System.halt(2)
    end

    oracle_sock =
      Keyword.get(opts, :oracle_socket, "data/mainnet-diff-test/cardano-node/node.socket")

    tonic_sock = Keyword.get(opts, :tonic_socket, "data/mainnet-diff-test/tonic/node.socket")
    input_path = Keyword.get(opts, :input, "failed_transactions.gz")
    report_path = Keyword.get(opts, :report, "data/mainnet-diff-test/report.json")
    limit = Keyword.get(opts, :limit)
    era = Keyword.get(opts, :era, 6)
    timeout_ms = Keyword.get(opts, :timeout_ms, 15_000)

    oracle_tip = query_tip!(oracle_sock, "oracle")
    tonic_tip = query_tip!(tonic_sock, "tonic")
    verify_tips_match!(oracle_tip, tonic_tip)

    IO.puts(
      "Tips match: block=#{oracle_tip["block"]} slot=#{oracle_tip["slot"]} epoch=#{oracle_tip["epoch"]} hash=#{oracle_tip["hash"]}"
    )

    {txs, total_non_empty, unique_count} = load_transactions(input_path, limit)

    IO.puts(
      "Loaded #{length(txs)} transactions to replay (non_empty=#{total_non_empty}, unique=#{unique_count})"
    )

    oracle_client = N2CClient.new("oracle", oracle_sock)
    tonic_client = N2CClient.new("tonic", tonic_sock)

    t0 = System.monotonic_time(:millisecond)

    {final_oracle, final_tonic, acc} =
      replay_all(txs, oracle_client, tonic_client, era, timeout_ms)

    elapsed_ms = max(System.monotonic_time(:millisecond) - t0, 1)

    N2CClient.close(final_oracle)
    N2CClient.close(final_tonic)

    report = build_report(oracle_tip, total_non_empty, unique_count, length(txs), elapsed_ms, acc)
    File.mkdir_p!(Path.dirname(report_path))
    File.write!(report_path, JSON.encode!(report))
    print_summary(report, report_path)
  end

  defp query_tip!(socket_path, label) do
    case System.cmd("cardano-cli", ["query", "tip", "--mainnet", "--socket-path", socket_path],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        JSON.decode!(out)

      {out, code} ->
        IO.puts(:stderr, "Failed querying #{label} tip (exit #{code}): #{out}")
        System.halt(1)
    end
  end

  defp verify_tips_match!(oracle_tip, tonic_tip) do
    keys = ["block", "slot", "hash", "epoch"]

    mismatches =
      Enum.filter(keys, fn k -> Map.get(oracle_tip, k) != Map.get(tonic_tip, k) end)

    if mismatches != [] do
      IO.puts(:stderr, "Tip mismatch on #{inspect(mismatches)}:")
      IO.puts(:stderr, "  oracle: #{inspect(oracle_tip)}")
      IO.puts(:stderr, "  tonic:  #{inspect(tonic_tip)}")
      System.halt(1)
    end
  end

  defp load_transactions(path, limit) do
    stream =
      if String.ends_with?(path, ".gz"),
        do: File.stream!(path, [:compressed]),
        else: File.stream!(path)

    {non_empty, unique_rev, _seen} =
      stream
      |> Stream.with_index(1)
      |> Enum.reduce({0, [], MapSet.new()}, fn {line, line_no}, {ne, acc, seen} ->
        trimmed = String.trim(line)

        if trimmed == "" do
          {ne, acc, seen}
        else
          if MapSet.member?(seen, trimmed) do
            {ne + 1, acc, seen}
          else
            {ne + 1, [{line_no, trimmed} | acc], MapSet.put(seen, trimmed)}
          end
        end
      end)

    unique = Enum.reverse(unique_rev)
    selected = if is_integer(limit) and limit > 0, do: Enum.take(unique, limit), else: unique
    {selected, non_empty, length(unique)}
  end

  defp replay_all(txs, oracle_client, tonic_client, era, timeout_ms) do
    init_acc = %{
      outcome_matrix: %{},
      accept_reject_divergences: [],
      disconnect_divergence_count: 0,
      disconnect_divergence_samples: [],
      oracle_reject_vs_tonic_decode_fail_count: 0,
      oracle_reject_vs_tonic_decode_fail_samples: [],
      oracle_disconnect_vs_tonic_ledger_reject_count: 0,
      oracle_disconnect_vs_tonic_ledger_reject_samples: [],
      reason_pairs: %{},
      oracle_disconnects: 0,
      tonic_disconnects: 0,
      bad_hex_count: 0
    }

    total = length(txs)

    txs
    |> Enum.with_index(1)
    |> Enum.reduce({oracle_client, tonic_client, init_acc}, fn {{line_no, hex}, idx},
                                                               {o_client, t_client, acc} ->
      if rem(idx, 2_000) == 0 or idx == total do
        IO.puts("Progress: #{idx}/#{total}")
      end

      case Base.decode16(hex, case: :mixed) do
        {:ok, raw_tx} ->
          t_o = Task.async(fn -> N2CClient.submit_tx(o_client, era, raw_tx, timeout_ms) end)
          t_t = Task.async(fn -> N2CClient.submit_tx(t_client, era, raw_tx, timeout_ms) end)

          {o_res, o_reason, next_o} = Task.await(t_o, timeout_ms + 5_000)
          {t_res, t_reason, next_t} = Task.await(t_t, timeout_ms + 5_000)

          next_acc = record_pair(acc, line_no, hex, raw_tx, o_res, o_reason, t_res, t_reason)
          {next_o, next_t, next_acc}

        :error ->
          next_acc = %{acc | bad_hex_count: acc.bad_hex_count + 1}
          {o_client, t_client, next_acc}
      end
    end)
  end

  defp record_pair(acc, line_no, hex, raw_tx, o_res, o_raw, t_res, t_raw) do
    pair_key = "#{o_res}_vs_#{t_res}"
    matrix = Map.update(acc.outcome_matrix, pair_key, 1, &(&1 + 1))

    {o_label, o_detail} = summarize_side(o_res, o_raw, &ReasonParser.classify_oracle/1)
    {t_label, t_detail} = summarize_side(t_res, t_raw, &ReasonParser.classify_tonic/1)

    sample = %{
      line_no: line_no,
      byte_size: byte_size(raw_tx),
      hex_prefix: String.slice(hex, 0, 160),
      oracle_outcome: Atom.to_string(o_res),
      oracle_reason: o_label,
      oracle_detail: o_detail,
      tonic_outcome: Atom.to_string(t_res),
      tonic_reason: t_label,
      tonic_detail: t_detail
    }

    acc = %{
      acc
      | outcome_matrix: matrix,
        oracle_disconnects: acc.oracle_disconnects + if(o_res == :disconnect, do: 1, else: 0),
        tonic_disconnects: acc.tonic_disconnects + if(t_res == :disconnect, do: 1, else: 0)
    }

    acc =
      if (o_res == :accept and t_res != :accept) or (t_res == :accept and o_res != :accept) do
        %{
          acc
          | accept_reject_divergences: [
              Map.put(sample, :hex, hex) | acc.accept_reject_divergences
            ]
        }
      else
        acc
      end

    acc =
      if (o_res == :disconnect and t_res == :reject) or
           (t_res == :disconnect and o_res == :reject) do
        samples =
          if length(acc.disconnect_divergence_samples) < 20 do
            [Map.put(sample, :hex, hex) | acc.disconnect_divergence_samples]
          else
            acc.disconnect_divergence_samples
          end

        %{
          acc
          | disconnect_divergence_count: acc.disconnect_divergence_count + 1,
            disconnect_divergence_samples: samples
        }
      else
        acc
      end

    acc =
      if o_res == :reject and t_res == :reject and t_label == "DecodingFailure" do
        samples =
          if length(acc.oracle_reject_vs_tonic_decode_fail_samples) < 25 do
            [Map.put(sample, :hex, hex) | acc.oracle_reject_vs_tonic_decode_fail_samples]
          else
            acc.oracle_reject_vs_tonic_decode_fail_samples
          end

        %{
          acc
          | oracle_reject_vs_tonic_decode_fail_count:
              acc.oracle_reject_vs_tonic_decode_fail_count + 1,
            oracle_reject_vs_tonic_decode_fail_samples: samples
        }
      else
        acc
      end

    acc =
      if o_res == :disconnect and t_res == :reject and t_label != "DecodingFailure" do
        samples =
          if length(acc.oracle_disconnect_vs_tonic_ledger_reject_samples) < 25 do
            [Map.put(sample, :hex, hex) | acc.oracle_disconnect_vs_tonic_ledger_reject_samples]
          else
            acc.oracle_disconnect_vs_tonic_ledger_reject_samples
          end

        %{
          acc
          | oracle_disconnect_vs_tonic_ledger_reject_count:
              acc.oracle_disconnect_vs_tonic_ledger_reject_count + 1,
            oracle_disconnect_vs_tonic_ledger_reject_samples: samples
        }
      else
        acc
      end

    pair_reason_key = "#{o_label} ||| #{t_label}"

    reason_pairs =
      Map.update(
        acc.reason_pairs,
        pair_reason_key,
        %{oracle_reason: o_label, tonic_reason: t_label, count: 1, samples: [sample]},
        fn existing ->
          samples =
            if length(existing.samples) < 5 do
              existing.samples ++ [sample]
            else
              existing.samples
            end

          %{existing | count: existing.count + 1, samples: samples}
        end
      )

    %{acc | reason_pairs: reason_pairs}
  end

  defp summarize_side(:accept, _raw, _classifier), do: {"accept", []}

  defp summarize_side(:disconnect, reason, _classifier) do
    {"disconnect:#{inspect(reason)}", [inspect(reason)]}
  end

  defp summarize_side(:reject, ann, classifier) do
    {label, list} = classifier.(ann)
    {label, list ++ ["raw:" <> ReasonParser.cbor_summary(ann, 4)]}
  end

  defp build_report(tip, non_empty, unique_count, replayed, elapsed_ms, acc) do
    top_pairs =
      acc.reason_pairs
      |> Map.values()
      |> Enum.sort_by(& &1.count, :desc)
      |> Enum.take(50)

    %{
      tip: tip,
      total_non_empty_lines: non_empty,
      unique_transactions: unique_count,
      replayed_count: replayed,
      elapsed_ms: elapsed_ms,
      txs_per_sec: Float.round(replayed * 1000.0 / elapsed_ms, 2),
      bad_hex_count: acc.bad_hex_count,
      oracle_disconnects: acc.oracle_disconnects,
      tonic_disconnects: acc.tonic_disconnects,
      outcome_matrix: acc.outcome_matrix,
      accept_reject_divergence_count: length(acc.accept_reject_divergences),
      accept_reject_divergences: Enum.reverse(acc.accept_reject_divergences),
      disconnect_divergence_count: acc.disconnect_divergence_count,
      disconnect_divergence_samples: Enum.reverse(acc.disconnect_divergence_samples),
      oracle_reject_vs_tonic_decode_fail_count: acc.oracle_reject_vs_tonic_decode_fail_count,
      oracle_reject_vs_tonic_decode_fail_samples:
        Enum.reverse(acc.oracle_reject_vs_tonic_decode_fail_samples),
      oracle_disconnect_vs_tonic_ledger_reject_count:
        acc.oracle_disconnect_vs_tonic_ledger_reject_count,
      oracle_disconnect_vs_tonic_ledger_reject_samples:
        Enum.reverse(acc.oracle_disconnect_vs_tonic_ledger_reject_samples),
      top_reason_pairs: top_pairs
    }
  end

  defp print_summary(report, report_path) do
    IO.puts("\n=== DIFFERENTIAL REPLAY SUMMARY ===")

    IO.puts(
      "Replayed: #{report.replayed_count} in #{report.elapsed_ms}ms (#{report.txs_per_sec} tx/s)"
    )

    IO.puts("Outcome matrix: #{inspect(report.outcome_matrix)}")
    IO.puts("Accept/Reject divergences: #{report.accept_reject_divergence_count}")
    IO.puts("Disconnect/Reject divergences: #{report.disconnect_divergence_count}")

    IO.puts(
      "Oracle Reject vs Tonic DecodingFailure: #{report.oracle_reject_vs_tonic_decode_fail_count}"
    )

    IO.puts(
      "Oracle Disconnect vs Tonic LedgerReject: #{report.oracle_disconnect_vs_tonic_ledger_reject_count}"
    )

    IO.puts("\nTop reason pairs:")

    Enum.each(Enum.take(report.top_reason_pairs, 25), fn pair ->
      IO.puts("  [#{pair.count}] oracle=#{pair.oracle_reason} | tonic=#{pair.tonic_reason}")
    end)

    IO.puts("\nReport saved to: #{report_path}")
  end
end

DiffFailedTxs.Runner.main(System.argv())
