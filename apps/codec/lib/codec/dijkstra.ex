defmodule Codec.Dijkstra do
  alias Cbor.Annotated

  alias Codec.Conway.{
    Address,
    Block,
    Certificates,
    Governance,
    Helpers,
    Metadata,
    Plutus,
    Transaction
  }

  alias Codec.Dijkstra.Block, as: DijkstraBlock

  @all_rules [
    "account-balance-interval",
    "account-balance-intervals",
    "address",
    "addr-keyhash",
    "alonzo-transaction-output",
    "anchor",
    "asset-name",
    "auxiliary-data",
    "auxiliary-data-array",
    "auxiliary-data-hash",
    "auxiliary-data-map",
    "auxiliary-scripts",
    "babbage-transaction-output",
    "big-int",
    "block",
    "block-body",
    "block-number",
    "bootstrap-witness",
    "bounded-bytes",
    "certificate",
    "coin",
    "committee-cold-credential",
    "committee-hot-credential",
    "constitution",
    "constr-plutus-data",
    "cost-models",
    "credential",
    "data",
    "datum-option",
    "dns-name",
    "drep",
    "drep-credential",
    "drep-voting-thresholds",
    "eb-announcement",
    "epoch",
    "ex-unit-prices",
    "ex-units",
    "gov-action",
    "gov-action-id",
    "guardrails-script-hash",
    "hash28",
    "hash32",
    "header",
    "header-body",
    "ipv4",
    "ipv6",
    "kes-period",
    "kes-vkey",
    "language",
    "major-protocol-version",
    "metadata",
    "metadatum",
    "mint",
    "multiasset-positive-coin",
    "native-script",
    "network-id",
    "nonnegative-interval",
    "nonzero-int64",
    "operational-cert",
    "plutus-data",
    "plutus-v1-script",
    "plutus-v2-script",
    "plutus-v3-script",
    "policy-id",
    "pool-keyhash",
    "pool-metadata",
    "pool-voting-thresholds",
    "positive-coin",
    "proposal-procedure",
    "protocol-param-update",
    "protocol-version",
    "redeemers",
    "relay",
    "reward-account",
    "script",
    "script-data-hash",
    "script-hash",
    "signature",
    "slot",
    "stake-credential",
    "sub-transaction-body",
    "transaction",
    "transaction-body",
    "transaction-id",
    "transaction-input",
    "transaction-output",
    "transaction-witness-set",
    "unit-interval",
    "url",
    "value",
    "vkey",
    "vkeywitness",
    "vote",
    "voter",
    "voting-procedure",
    "voting-procedures",
    "vrf-keyhash",
    "vrf-vkey",
    "withdrawals"
  ]

  @byte_exact_rules MapSet.new([
                      "auxiliary-data",
                      "header",
                      "native-script",
                      "plutus-data",
                      "redeemers",
                      "transaction-body",
                      "transaction-witness-set"
                    ])

  def rules, do: @all_rules

  def byte_exact?(rule), do: MapSet.member?(@byte_exact_rules, rule)

  def decode(rule, binary, opts \\ [])

  def decode(rule, binary, opts) when is_binary(rule) and is_binary(binary) do
    cbor_opts =
      if Keyword.get(opts, :allow_trailing, false),
        do: [allow_trailing: true],
        else: []

    prev = Process.get(:tonic_codec_allow_indefinite)
    Process.put(:tonic_codec_allow_indefinite, true)

    try do
      with {:ok, ann} <- Cbor.decode(binary, cbor_opts) do
        decode_rule(rule, ann)
      end
    after
      case prev do
        nil -> Process.delete(:tonic_codec_allow_indefinite)
        val -> Process.put(:tonic_codec_allow_indefinite, val)
      end
    end
  end

  def encode(rule, value) when is_binary(rule) do
    Cbor.encode(encode_rule(rule, value))
  end

  def decode_rule("account-balance-interval", ann) do
    Transaction.decode_account_balance_interval(ann)
  end

  def decode_rule("account-balance-intervals", ann) do
    Transaction.decode_account_balance_intervals(ann)
  end

  def decode_rule("eb-announcement", ann), do: decode_eb_announcement(ann)

  def decode_rule("header-body", ann), do: decode_header_body(ann)

  def decode_rule("header", %Annotated{raw: raw} = ann) do
    with {:ok, [hb_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, hb} <- decode_header_body(hb_a),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 448) do
      {:ok, %{header_body: hb, body_signature: sig, raw: raw}}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_header}
    end
  end

  def decode_rule("block-body", ann), do: decode_block_body(ann)

  def decode_rule("block", ann) do
    with {:ok, [header_a, body_a]} <- Helpers.decode_array(ann),
         {:ok, header} <- decode_rule("header", header_a),
         {:ok, body} <- decode_block_body(body_a) do
      {:ok, %{header: header, body: body}}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_block}
    end
  end

  def decode_rule("transaction", ann), do: decode_transaction(ann)

  def decode_rule("transaction-body", ann),
    do: Transaction.decode_transaction_body(ann, :dijkstra)

  def decode_rule("sub-transaction-body", ann) do
    Transaction.decode_transaction_body(ann, :dijkstra_sub)
  end

  def decode_rule("transaction-witness-set", ann) do
    Transaction.decode_transaction_witness_set(ann, :dijkstra)
  end

  def decode_rule("redeemers", ann), do: Plutus.decode_redeemers(ann, era: :dijkstra)

  def decode_rule("native-script", ann), do: Plutus.decode_native_script(ann, :dijkstra)

  def decode_rule("auxiliary-scripts", ann), do: Plutus.decode_auxiliary_scripts(ann, :conway)

  def decode_rule("auxiliary-data", ann), do: Metadata.decode_auxiliary_data(ann, :dijkstra)

  def decode_rule("auxiliary-data-array", ann) do
    Metadata.decode_auxiliary_data_array(ann, :dijkstra)
  end

  def decode_rule("auxiliary-data-map", ann) do
    Metadata.decode_auxiliary_data_map(ann, :dijkstra)
  end

  def decode_rule("script", ann), do: Plutus.decode_script(ann, :dijkstra)

  def decode_rule("babbage-transaction-output", ann) do
    Transaction.decode_babbage_transaction_output(ann, era: :dijkstra)
  end

  def decode_rule("transaction-output", ann) do
    Transaction.decode_transaction_output(ann, era: :dijkstra)
  end

  def decode_rule("certificate", ann), do: Certificates.decode_certificate(ann, era: :dijkstra)

  def decode_rule("protocol-param-update", ann) do
    Governance.decode_protocol_param_update(ann, :dijkstra)
  end

  def decode_rule("gov-action", ann), do: Governance.decode_gov_action(ann, :dijkstra)

  def decode_rule("proposal-procedure", ann) do
    Governance.decode_proposal_procedure(ann, :dijkstra)
  end

  def decode_rule("protocol-version", ann), do: Governance.decode_protocol_version(ann, :dijkstra)

  def decode_rule("language", ann), do: Helpers.decode_uint_range(ann, 0, 3)

  def decode_rule("major-protocol-version", ann), do: Helpers.decode_uint_range(ann, 0, 13)

  def decode_rule(rule, %Annotated{raw: raw}) do
    Codec.Conway.decode(rule, raw)
  end

  defp encode_rule("account-balance-interval", {:exact, c}), do: {:uint, c}

  defp encode_rule("account-balance-interval", {:lower_bound, l}),
    do: {:array, [{:uint, l}, {:simple, 22}]}

  defp encode_rule("account-balance-interval", {:upper_bound, h}),
    do: {:array, [{:simple, 22}, {:uint, h}]}

  defp encode_rule("account-balance-interval", {:both_bounds, l, h}),
    do: {:array, [{:uint, l}, {:uint, h}]}

  defp encode_rule("account-balance-intervals", entries) do
    {:map,
     Enum.map(entries, fn {cred, interval} ->
       {Certificates.encode_credential(cred), encode_rule("account-balance-interval", interval)}
     end)}
  end

  defp encode_rule("eb-announcement", %{hash: hash, size: size}) do
    {:array, [{:bytes, hash}, {:uint, size}]}
  end

  defp encode_rule("header-body", hb) do
    {:array,
     [
       {:uint, hb.block_number},
       {:uint, hb.slot},
       Helpers.encode_nullable(hb.prev_hash, &{:bytes, &1}),
       {:bytes, hb.issuer_vkey},
       {:bytes, hb.vrf_vkey},
       {:array, [{:bytes, elem(hb.vrf_result, 0)}, {:bytes, elem(hb.vrf_result, 1)}]},
       {:uint, hb.block_body_size},
       {:bytes, hb.block_body_hash},
       Block.encode_operational_cert(hb.operational_cert),
       Governance.encode_protocol_version(hb.protocol_version),
       if(hb.has_eb, do: {:simple, 21}, else: {:simple, 20}),
       Helpers.encode_nullable(hb.eb_announcement, &encode_rule("eb-announcement", &1))
     ]}
  end

  defp encode_rule("header", %{raw: raw}) when is_binary(raw), do: {:raw, raw}

  defp encode_rule("block-body", body) do
    {:array,
     [
       Helpers.encode_nullable(body.invalid_transactions, fn {_tagged, list} ->
         {:tag, 258, {:array, Enum.map(list, &{:uint, &1})}}
       end),
       {:array, Enum.map(body.transactions, &encode_rule("transaction", &1))},
       Helpers.encode_nullable(body.leios_certificate, &DijkstraBlock.encode_leios_cert/1),
       Helpers.encode_nullable(body.peras_certificate, &{:bytes, &1})
     ]}
  end

  defp encode_rule("block", %{header: header, body: body}) do
    {:array, [encode_rule("header", header), encode_rule("block-body", body)]}
  end

  defp encode_rule("transaction", %{
         body: body,
         witness_set: wits,
         auxiliary_data: aux
       }) do
    {:array,
     [
       Transaction.encode_transaction_body(body),
       Transaction.encode_transaction_witness_set(wits),
       Helpers.encode_nullable(aux, &Metadata.encode_auxiliary_data/1)
     ]}
  end

  defp encode_rule("sub-transaction-body", body), do: Transaction.encode_transaction_body(body)

  defp encode_rule("babbage-transaction-output", out) do
    entries =
      [
        {{:uint, 0}, Address.encode_compact_address(out.address)},
        {{:uint, 1}, Transaction.encode_value(out.value)}
      ]
      |> then(fn acc ->
        if out.datum,
          do: acc ++ [{{:uint, 2}, Transaction.encode_datum_option(out.datum)}],
          else: acc
      end)
      |> then(fn acc ->
        if out.script_ref,
          do: acc ++ [{{:uint, 3}, Transaction.encode_script_ref(out.script_ref)}],
          else: acc
      end)

    {:map, entries}
  end

  defp encode_rule("major-protocol-version", v), do: {:uint, v}

  defp encode_rule(rule, value) do
    case Codec.Conway.encode(rule, value) do
      bin when is_binary(bin) -> {:raw, bin}
    end
  end

  defp decode_eb_announcement(ann) do
    with {:ok, [hash_a, size_a]} <- Helpers.decode_array(ann),
         {:ok, hash} <- decode_flex_fixed_bytes(hash_a, 32),
         {:ok, size} <- Helpers.decode_uint_range(size_a, 0, Helpers.max_uint32()) do
      {:ok, %{hash: hash, size: size}}
    else
      _ -> {:error, :invalid_eb_announcement}
    end
  end

  defp decode_header_body(ann) do
    with {:ok,
          [
            bn_a,
            slot_a,
            prev_a,
            vk_a,
            vrf_vk_a,
            vrf_res_a,
            sz_a,
            bh_a,
            ocert_a,
            pv_a,
            has_eb_a,
            eb_a
          ]} <- Helpers.decode_array(ann),
         {:ok, bn} <- Helpers.decode_uint(bn_a),
         {:ok, slot} <- Helpers.decode_uint(slot_a),
         {:ok, prev} <- Helpers.decode_nullable(prev_a, &decode_flex_fixed_bytes(&1, 32)),
         {:ok, vk} <- decode_flex_fixed_bytes(vk_a, 32),
         {:ok, vrf_vk} <- decode_flex_fixed_bytes(vrf_vk_a, 32),
         {:ok, vrf_res} <- decode_vrf_cert(vrf_res_a),
         {:ok, sz} <- Helpers.decode_uint_range(sz_a, 0, Helpers.max_uint32()),
         {:ok, bh} <- decode_flex_fixed_bytes(bh_a, 32),
         {:ok, ocert} <- Block.decode_operational_cert(ocert_a),
         {:ok, pv} <- Governance.decode_protocol_version(pv_a, :dijkstra),
         {:ok, has_eb} <- Helpers.decode_bool(has_eb_a),
         {:ok, eb} <- Helpers.decode_nullable(eb_a, &decode_eb_announcement/1) do
      {:ok,
       %{
         block_number: bn,
         slot: slot,
         prev_hash: prev,
         issuer_vkey: vk,
         vrf_vkey: vrf_vk,
         vrf_result: vrf_res,
         block_body_size: sz,
         block_body_hash: bh,
         operational_cert: ocert,
         protocol_version: pv,
         has_eb: has_eb,
         eb_announcement: eb
       }}
    else
      _ -> {:error, :invalid_header_body}
    end
  end

  defp decode_block_body(ann) do
    with {:ok, [inv_a, txs_a, leios_a, peras_a]} <- Helpers.decode_array(ann),
         {:ok, inv} <-
           Helpers.decode_nullable(
             inv_a,
             &Helpers.decode_set(
               &1,
               fn a -> Helpers.decode_uint_range(a, 0, Helpers.max_uint16()) end,
               nonempty: true,
               unique: true
             )
           ),
         {:ok, txs} <- Helpers.decode_list(txs_a, &decode_transaction/1),
         {:ok, leios} <- Helpers.decode_nullable(leios_a, &decode_leios_certificate/1),
         {:ok, peras} <- Helpers.decode_nullable(peras_a, &decode_flex_bytes/1) do
      {:ok,
       %{
         invalid_transactions: inv,
         transactions: txs,
         leios_certificate: leios,
         peras_certificate: peras
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_block_body}
    end
  end

  defp decode_leios_certificate(ann) do
    with {:ok, [signers_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, signers} <- decode_flex_bytes(signers_a),
         true <- byte_size(signers) <= 8192,
         {:ok, sig} <- decode_flex_fixed_bytes(sig_a, 48) do
      {:ok, %{bitmap: signers, agg_sig: sig}}
    else
      _ -> {:error, :invalid_leios_certificate}
    end
  end

  defp decode_transaction(ann) do
    with {:ok, [body_a, wits_a, aux_a]} <- Helpers.decode_array(ann),
         {:ok, body} <- Transaction.decode_transaction_body(body_a, :dijkstra),
         {:ok, wits} <- Transaction.decode_transaction_witness_set(wits_a, :dijkstra),
         {:ok, aux} <-
           Helpers.decode_nullable(aux_a, &Metadata.decode_auxiliary_data(&1, :dijkstra)) do
      {:ok, %{body: body, witness_set: wits, auxiliary_data: aux}}
    else
      _ -> {:error, :invalid_transaction}
    end
  end

  defp decode_vrf_cert(ann) do
    with {:ok, [out_a, proof_a]} <- Helpers.decode_array(ann),
         {:ok, out} <- decode_flex_bytes(out_a),
         true <- byte_size(out) == 64,
         {:ok, proof} <- decode_flex_fixed_bytes(proof_a, 80) do
      {:ok, {out, proof}}
    else
      _ -> {:error, :invalid_vrf_cert}
    end
  end

  defp decode_flex_bytes(%Annotated{term: {:bytes, b}}), do: {:ok, b}

  defp decode_flex_bytes(%Annotated{term: {:bytes_indef, chunks}}),
    do: {:ok, IO.iodata_to_binary(chunks)}

  defp decode_flex_bytes(_), do: {:error, :expected_bytes}

  defp decode_flex_fixed_bytes(ann, len) do
    with {:ok, b} <- decode_flex_bytes(ann) do
      if byte_size(b) == len,
        do: {:ok, b},
        else: {:error, {:invalid_byte_length, len, byte_size(b)}}
    end
  end
end
