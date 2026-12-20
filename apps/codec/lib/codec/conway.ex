defmodule Codec.Conway do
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

  @byte_exact_rules MapSet.new([
                      "auxiliary-data",
                      "header",
                      "native-script",
                      "plutus-data",
                      "redeemers",
                      "transaction-body",
                      "transaction-witness-set"
                    ])

  @all_rules [
    "addr-keyhash",
    "address",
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
    "block-number",
    "bootstrap-witness",
    "bounded-bytes",
    "certificate",
    "certificates",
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
    "proposal-procedures",
    "protocol-param-update",
    "protocol-version",
    "redeemer",
    "redeemers",
    "relay",
    "reward-account",
    "script",
    "script-data-hash",
    "script-hash",
    "signature",
    "slot",
    "stake-credential",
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

  def rules, do: @all_rules

  def byte_exact?(rule), do: MapSet.member?(@byte_exact_rules, rule)

  def decode(rule, binary, opts \\ [])
      when is_binary(rule) and is_binary(binary) and is_list(opts) do
    cbor_opts = Keyword.put_new(opts, :max_depth, Cbor.block_max_depth())

    with {:ok, ann} <- Cbor.decode(binary, cbor_opts) do
      decode_rule(rule, ann)
    end
  end

  def encode(rule, value) when is_binary(rule) do
    rule
    |> encode_rule(value)
    |> Cbor.encode()
  end

  defp decode_rule("addr-keyhash", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("address", ann), do: Address.decode_address(ann)

  defp decode_rule("alonzo-transaction-output", ann),
    do: Transaction.decode_alonzo_transaction_output(ann)

  defp decode_rule("anchor", ann), do: Governance.decode_anchor(ann)
  defp decode_rule("asset-name", ann), do: Helpers.decode_bounded_bytes_len(ann, 32)
  defp decode_rule("auxiliary-data", ann), do: Metadata.decode_auxiliary_data(ann)
  defp decode_rule("auxiliary-data-array", ann), do: Metadata.decode_auxiliary_data_array(ann)
  defp decode_rule("auxiliary-data-hash", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("auxiliary-data-map", ann), do: Metadata.decode_auxiliary_data_map(ann)
  defp decode_rule("auxiliary-scripts", ann), do: Plutus.decode_auxiliary_scripts(ann)

  defp decode_rule("babbage-transaction-output", ann),
    do: Transaction.decode_babbage_transaction_output(ann)

  defp decode_rule("big-int", ann), do: Plutus.decode_big_int(ann)
  defp decode_rule("block", ann), do: Block.decode_block(ann, strict_aux?: false)
  defp decode_rule("block-number", ann), do: Helpers.decode_uint(ann)
  defp decode_rule("bootstrap-witness", ann), do: Transaction.decode_bootstrap_witness(ann)
  defp decode_rule("bounded-bytes", ann), do: Plutus.decode_bounded_bytes(ann)
  defp decode_rule("certificate", ann), do: Certificates.decode_certificate(ann)
  defp decode_rule("certificates", ann), do: Certificates.decode_certificates(ann)
  defp decode_rule("coin", ann), do: Helpers.decode_uint(ann)
  defp decode_rule("committee-cold-credential", ann), do: Certificates.decode_credential(ann)
  defp decode_rule("committee-hot-credential", ann), do: Certificates.decode_credential(ann)
  defp decode_rule("constitution", ann), do: Governance.decode_constitution(ann)
  defp decode_rule("constr-plutus-data", ann), do: Plutus.decode_constr_plutus_data(ann)
  defp decode_rule("cost-models", ann), do: Governance.decode_cost_models(ann)
  defp decode_rule("credential", ann), do: Certificates.decode_credential(ann)
  defp decode_rule("data", ann), do: Plutus.decode_data(ann)
  defp decode_rule("datum-option", ann), do: Transaction.decode_datum_option(ann)
  defp decode_rule("dns-name", ann), do: Helpers.decode_bounded_text(ann, 128)
  defp decode_rule("drep", ann), do: Governance.decode_drep(ann)
  defp decode_rule("drep-credential", ann), do: Certificates.decode_credential(ann)

  defp decode_rule("drep-voting-thresholds", ann),
    do: Governance.decode_drep_voting_thresholds(ann)

  defp decode_rule("epoch", ann), do: Helpers.decode_uint(ann)
  defp decode_rule("ex-unit-prices", ann), do: Governance.decode_ex_unit_prices(ann)
  defp decode_rule("ex-units", ann), do: Plutus.decode_ex_units(ann)
  defp decode_rule("gov-action", ann), do: Governance.decode_gov_action(ann)
  defp decode_rule("gov-action-id", ann), do: Governance.decode_gov_action_id(ann)
  defp decode_rule("guardrails-script-hash", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("hash28", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("hash32", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("header", ann), do: Block.decode_header(ann)
  defp decode_rule("header-body", ann), do: Block.decode_header_body(ann)
  defp decode_rule("ipv4", ann), do: Helpers.decode_fixed_bytes(ann, 4)
  defp decode_rule("ipv6", ann), do: Helpers.decode_fixed_bytes(ann, 16)
  defp decode_rule("kes-period", ann), do: Helpers.decode_uint(ann)
  defp decode_rule("kes-vkey", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("language", ann), do: Helpers.decode_uint_range(ann, 0, 2)
  defp decode_rule("major-protocol-version", ann), do: Helpers.decode_uint_range(ann, 0, 12)
  defp decode_rule("metadata", ann), do: Metadata.decode_metadata(ann)
  defp decode_rule("metadatum", ann), do: Metadata.decode_metadatum(ann)
  defp decode_rule("mint", ann), do: Transaction.decode_mint(ann)

  defp decode_rule("multiasset-positive-coin", ann),
    do: Transaction.decode_multiasset_positive_coin(ann)

  defp decode_rule("native-script", ann), do: Plutus.decode_native_script(ann)
  defp decode_rule("network-id", ann), do: Helpers.decode_uint_range(ann, 0, 1)
  defp decode_rule("nonnegative-interval", ann), do: Helpers.decode_nonnegative_interval(ann)
  defp decode_rule("nonzero-int64", ann), do: Helpers.decode_nonzero_int64(ann)
  defp decode_rule("operational-cert", ann), do: Block.decode_operational_cert(ann)
  defp decode_rule("plutus-data", ann), do: Plutus.decode_plutus_data(ann)
  defp decode_rule("plutus-v1-script", ann), do: Plutus.decode_plutus_script(ann)
  defp decode_rule("plutus-v2-script", ann), do: Plutus.decode_plutus_script(ann)
  defp decode_rule("plutus-v3-script", ann), do: Plutus.decode_plutus_script(ann)
  defp decode_rule("policy-id", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("pool-keyhash", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("pool-metadata", ann), do: Certificates.decode_pool_metadata(ann)

  defp decode_rule("pool-voting-thresholds", ann),
    do: Governance.decode_pool_voting_thresholds(ann)

  defp decode_rule("positive-coin", ann),
    do: Helpers.decode_uint_range(ann, 1, Helpers.max_uint64())

  defp decode_rule("proposal-procedure", ann), do: Governance.decode_proposal_procedure(ann)
  defp decode_rule("proposal-procedures", ann), do: Governance.decode_proposal_procedures(ann)
  defp decode_rule("protocol-param-update", ann), do: Governance.decode_protocol_param_update(ann)
  defp decode_rule("protocol-version", ann), do: Governance.decode_protocol_version(ann)
  defp decode_rule("redeemer", ann), do: Plutus.decode_redeemer(ann)
  defp decode_rule("redeemers", ann), do: Plutus.decode_redeemers(ann)
  defp decode_rule("relay", ann), do: Certificates.decode_relay(ann)
  defp decode_rule("reward-account", ann), do: Address.decode_reward_account(ann)
  defp decode_rule("script", ann), do: Plutus.decode_script(ann)
  defp decode_rule("script-data-hash", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("script-hash", ann), do: Helpers.decode_fixed_bytes(ann, 28)
  defp decode_rule("signature", ann), do: Helpers.decode_fixed_bytes(ann, 64)
  defp decode_rule("slot", ann), do: Helpers.decode_uint(ann)
  defp decode_rule("stake-credential", ann), do: Certificates.decode_credential(ann)

  defp decode_rule("transaction", ann),
    do: Transaction.decode_transaction(ann, strict_aux?: false)

  defp decode_rule("transaction-body", ann), do: Transaction.decode_transaction_body(ann)
  defp decode_rule("transaction-id", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("transaction-input", ann), do: Transaction.decode_transaction_input(ann)
  defp decode_rule("transaction-output", ann), do: Transaction.decode_transaction_output(ann)

  defp decode_rule("transaction-witness-set", ann),
    do: Transaction.decode_transaction_witness_set(ann)

  defp decode_rule("unit-interval", ann), do: Helpers.decode_unit_interval(ann)
  defp decode_rule("url", ann), do: Helpers.decode_bounded_text(ann, 128)
  defp decode_rule("value", ann), do: Transaction.decode_value(ann)
  defp decode_rule("vkey", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("vkeywitness", ann), do: Transaction.decode_vkeywitness(ann)
  defp decode_rule("vote", ann), do: Governance.decode_vote(ann)
  defp decode_rule("voter", ann), do: Governance.decode_voter(ann)
  defp decode_rule("voting-procedure", ann), do: Governance.decode_voting_procedure(ann)
  defp decode_rule("voting-procedures", ann), do: Governance.decode_voting_procedures(ann)
  defp decode_rule("vrf-keyhash", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("vrf-vkey", ann), do: Helpers.decode_fixed_bytes(ann, 32)
  defp decode_rule("withdrawals", ann), do: Certificates.decode_withdrawals(ann)
  defp decode_rule(rule, _ann), do: {:error, {:unknown_rule, rule}}

  defp encode_rule("addr-keyhash", b), do: {:bytes, b}
  defp encode_rule("address", b), do: Address.encode_address(b)

  defp encode_rule("alonzo-transaction-output", v),
    do: Transaction.encode_alonzo_transaction_output(v)

  defp encode_rule("anchor", v), do: Governance.encode_anchor(v)
  defp encode_rule("asset-name", b), do: {:bytes, b}
  defp encode_rule("auxiliary-data", v), do: Metadata.encode_auxiliary_data(v)
  defp encode_rule("auxiliary-data-array", v), do: Metadata.encode_auxiliary_data_array(v)
  defp encode_rule("auxiliary-data-hash", b), do: {:bytes, b}
  defp encode_rule("auxiliary-data-map", v), do: Metadata.encode_auxiliary_data_map(v)
  defp encode_rule("auxiliary-scripts", v), do: Plutus.encode_auxiliary_scripts(v)

  defp encode_rule("babbage-transaction-output", v),
    do: Transaction.encode_babbage_transaction_output(v)

  defp encode_rule("big-int", v), do: Plutus.encode_big_int(v)
  defp encode_rule("block", v), do: Block.encode_block(v)
  defp encode_rule("block-number", n), do: {:uint, n}
  defp encode_rule("bootstrap-witness", v), do: Transaction.encode_bootstrap_witness(v)
  defp encode_rule("bounded-bytes", v), do: Plutus.encode_bounded_bytes(v)
  defp encode_rule("certificate", v), do: Certificates.encode_certificate(v)
  defp encode_rule("certificates", v), do: Certificates.encode_certificates(v)
  defp encode_rule("coin", n), do: {:uint, n}
  defp encode_rule("committee-cold-credential", v), do: Certificates.encode_credential(v)
  defp encode_rule("committee-hot-credential", v), do: Certificates.encode_credential(v)
  defp encode_rule("constitution", v), do: Governance.encode_constitution(v)
  defp encode_rule("constr-plutus-data", v), do: Plutus.encode_constr_plutus_data(v)
  defp encode_rule("cost-models", v), do: Governance.encode_cost_models(v)
  defp encode_rule("credential", v), do: Certificates.encode_credential(v)
  defp encode_rule("data", v), do: Plutus.encode_data(v)
  defp encode_rule("datum-option", v), do: Transaction.encode_datum_option(v)
  defp encode_rule("dns-name", t), do: {:text, t}
  defp encode_rule("drep", v), do: Governance.encode_drep(v)
  defp encode_rule("drep-credential", v), do: Certificates.encode_credential(v)
  defp encode_rule("drep-voting-thresholds", v), do: Governance.encode_drep_voting_thresholds(v)
  defp encode_rule("epoch", n), do: {:uint, n}
  defp encode_rule("ex-unit-prices", v), do: Governance.encode_ex_unit_prices(v)
  defp encode_rule("ex-units", v), do: Plutus.encode_ex_units(v)
  defp encode_rule("gov-action", v), do: Governance.encode_gov_action(v)
  defp encode_rule("gov-action-id", v), do: Governance.encode_gov_action_id(v)
  defp encode_rule("guardrails-script-hash", b), do: {:bytes, b}
  defp encode_rule("hash28", b), do: {:bytes, b}
  defp encode_rule("hash32", b), do: {:bytes, b}
  defp encode_rule("header", v), do: Block.encode_header(v)
  defp encode_rule("header-body", v), do: Block.encode_header_body(v)
  defp encode_rule("ipv4", b), do: {:bytes, b}
  defp encode_rule("ipv6", b), do: {:bytes, b}
  defp encode_rule("kes-period", n), do: {:uint, n}
  defp encode_rule("kes-vkey", b), do: {:bytes, b}
  defp encode_rule("language", n), do: {:uint, n}
  defp encode_rule("major-protocol-version", n), do: {:uint, n}
  defp encode_rule("metadata", v), do: Metadata.encode_metadata(v)
  defp encode_rule("metadatum", v), do: Metadata.encode_metadatum(v)
  defp encode_rule("mint", v), do: Transaction.encode_mint(v)

  defp encode_rule("multiasset-positive-coin", v),
    do: Transaction.encode_multiasset_positive_coin(v)

  defp encode_rule("native-script", v), do: Plutus.encode_native_script(v)
  defp encode_rule("network-id", n), do: {:uint, n}
  defp encode_rule("nonnegative-interval", v), do: Helpers.encode_rational(v)
  defp encode_rule("nonzero-int64", n), do: {:int, n}
  defp encode_rule("operational-cert", v), do: Block.encode_operational_cert(v)
  defp encode_rule("plutus-data", v), do: Plutus.encode_plutus_data(v)
  defp encode_rule("plutus-v1-script", b), do: {:bytes, b}
  defp encode_rule("plutus-v2-script", b), do: {:bytes, b}
  defp encode_rule("plutus-v3-script", b), do: {:bytes, b}
  defp encode_rule("policy-id", b), do: {:bytes, b}
  defp encode_rule("pool-keyhash", b), do: {:bytes, b}
  defp encode_rule("pool-metadata", v), do: Certificates.encode_pool_metadata(v)
  defp encode_rule("pool-voting-thresholds", v), do: Governance.encode_pool_voting_thresholds(v)
  defp encode_rule("positive-coin", n), do: {:uint, n}
  defp encode_rule("proposal-procedure", v), do: Governance.encode_proposal_procedure(v)
  defp encode_rule("proposal-procedures", v), do: Governance.encode_proposal_procedures(v)
  defp encode_rule("protocol-param-update", v), do: Governance.encode_protocol_param_update(v)
  defp encode_rule("protocol-version", v), do: Governance.encode_protocol_version(v)
  defp encode_rule("redeemer", v), do: Plutus.encode_redeemer(v)
  defp encode_rule("redeemers", v), do: Plutus.encode_redeemers(v)
  defp encode_rule("relay", v), do: Certificates.encode_relay(v)
  defp encode_rule("reward-account", b), do: Address.encode_reward_account(b)
  defp encode_rule("script", v), do: Plutus.encode_script(v)
  defp encode_rule("script-data-hash", b), do: {:bytes, b}
  defp encode_rule("script-hash", b), do: {:bytes, b}
  defp encode_rule("signature", b), do: {:bytes, b}
  defp encode_rule("slot", n), do: {:uint, n}
  defp encode_rule("stake-credential", v), do: Certificates.encode_credential(v)
  defp encode_rule("transaction", v), do: Transaction.encode_transaction(v)
  defp encode_rule("transaction-body", v), do: Transaction.encode_transaction_body(v)
  defp encode_rule("transaction-id", b), do: {:bytes, b}
  defp encode_rule("transaction-input", v), do: Transaction.encode_transaction_input(v)
  defp encode_rule("transaction-output", v), do: Transaction.encode_transaction_output(v)

  defp encode_rule("transaction-witness-set", v),
    do: Transaction.encode_transaction_witness_set(v)

  defp encode_rule("unit-interval", v), do: Helpers.encode_rational(v)
  defp encode_rule("url", t), do: {:text, t}
  defp encode_rule("value", v), do: Transaction.encode_value(v)
  defp encode_rule("vkey", b), do: {:bytes, b}
  defp encode_rule("vkeywitness", v), do: Transaction.encode_vkeywitness(v)
  defp encode_rule("vote", n), do: {:uint, n}
  defp encode_rule("voter", v), do: Governance.encode_voter(v)
  defp encode_rule("voting-procedure", v), do: Governance.encode_voting_procedure(v)
  defp encode_rule("voting-procedures", v), do: Governance.encode_voting_procedures(v)
  defp encode_rule("vrf-keyhash", b), do: {:bytes, b}
  defp encode_rule("vrf-vkey", b), do: {:bytes, b}
  defp encode_rule("withdrawals", v), do: Certificates.encode_withdrawals(v)
end
