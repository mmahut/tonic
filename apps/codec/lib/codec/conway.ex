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
      decode_rule(rule, ann, opts)
    end
  end

  def encode(rule, value) when is_binary(rule) do
    rule
    |> encode_rule(value)
    |> Cbor.encode()
  end

  def decode_rule(rule, ann, opts \\ [])

  def decode_rule("addr-keyhash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 28, opts)
  def decode_rule("address", ann, opts), do: Address.decode_address(ann, opts)

  def decode_rule("alonzo-transaction-output", ann, opts),
    do: Transaction.decode_alonzo_transaction_output(ann, opts)

  def decode_rule("anchor", ann, opts), do: Governance.decode_anchor(ann, opts)
  def decode_rule("asset-name", ann, opts), do: Helpers.decode_bounded_bytes_len(ann, 32, opts)
  def decode_rule("auxiliary-data", ann, opts), do: Metadata.decode_auxiliary_data(ann, opts)

  def decode_rule("auxiliary-data-array", ann, opts),
    do: Metadata.decode_auxiliary_data_array(ann, opts)

  def decode_rule("auxiliary-data-hash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)

  def decode_rule("auxiliary-data-map", ann, opts),
    do: Metadata.decode_auxiliary_data_map(ann, opts)

  def decode_rule("auxiliary-scripts", ann, opts), do: Plutus.decode_auxiliary_scripts(ann, opts)

  def decode_rule("babbage-transaction-output", ann, opts),
    do: Transaction.decode_babbage_transaction_output(ann, opts)

  def decode_rule("big-int", ann, _opts), do: Plutus.decode_big_int(ann)
  def decode_rule("block", ann, _opts), do: Block.decode_block(ann, strict_aux?: false)
  def decode_rule("block-number", ann, _opts), do: Helpers.decode_uint(ann)

  def decode_rule("bootstrap-witness", ann, opts),
    do: Transaction.decode_bootstrap_witness(ann, opts)

  def decode_rule("bounded-bytes", ann, _opts), do: Plutus.decode_bounded_bytes(ann)
  def decode_rule("certificate", ann, opts), do: Certificates.decode_certificate(ann, opts)
  def decode_rule("certificates", ann, opts), do: Certificates.decode_certificates(ann, opts)
  def decode_rule("coin", ann, _opts), do: Helpers.decode_uint(ann)

  def decode_rule("committee-cold-credential", ann, opts),
    do: Certificates.decode_credential(ann, opts)

  def decode_rule("committee-hot-credential", ann, opts),
    do: Certificates.decode_credential(ann, opts)

  def decode_rule("constitution", ann, opts), do: Governance.decode_constitution(ann, opts)
  def decode_rule("constr-plutus-data", ann, _opts), do: Plutus.decode_constr_plutus_data(ann)
  def decode_rule("cost-models", ann, _opts), do: Governance.decode_cost_models(ann)
  def decode_rule("credential", ann, opts), do: Certificates.decode_credential(ann, opts)
  def decode_rule("data", ann, opts), do: Plutus.decode_data(ann, opts)
  def decode_rule("datum-option", ann, opts), do: Transaction.decode_datum_option(ann, opts)
  def decode_rule("dns-name", ann, opts), do: Helpers.decode_bounded_text(ann, 128, opts)
  def decode_rule("drep", ann, opts), do: Governance.decode_drep(ann, opts)
  def decode_rule("drep-credential", ann, opts), do: Certificates.decode_credential(ann, opts)

  def decode_rule("drep-voting-thresholds", ann, opts),
    do: Governance.decode_drep_voting_thresholds(ann, opts)

  def decode_rule("epoch", ann, _opts), do: Helpers.decode_uint(ann)
  def decode_rule("ex-unit-prices", ann, opts), do: Governance.decode_ex_unit_prices(ann, opts)
  def decode_rule("ex-units", ann, opts), do: Plutus.decode_ex_units(ann, opts)
  def decode_rule("gov-action", ann, opts), do: Governance.decode_gov_action(ann, opts)
  def decode_rule("gov-action-id", ann, opts), do: Governance.decode_gov_action_id(ann, opts)

  def decode_rule("guardrails-script-hash", ann, opts),
    do: Helpers.decode_fixed_bytes(ann, 28, opts)

  def decode_rule("hash28", ann, opts), do: Helpers.decode_fixed_bytes(ann, 28, opts)
  def decode_rule("hash32", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("header", ann, opts), do: Block.decode_header(ann, opts)
  def decode_rule("header-body", ann, opts), do: Block.decode_header_body(ann, opts)
  def decode_rule("ipv4", ann, opts), do: Helpers.decode_fixed_bytes(ann, 4, opts)
  def decode_rule("ipv6", ann, opts), do: Helpers.decode_fixed_bytes(ann, 16, opts)
  def decode_rule("kes-period", ann, _opts), do: Helpers.decode_uint(ann)
  def decode_rule("kes-vkey", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("language", ann, _opts), do: Helpers.decode_uint_range(ann, 0, 2)
  def decode_rule("major-protocol-version", ann, _opts), do: Helpers.decode_uint_range(ann, 0, 12)
  def decode_rule("metadata", ann, _opts), do: Metadata.decode_metadata(ann)
  def decode_rule("metadatum", ann, _opts), do: Metadata.decode_metadatum(ann)
  def decode_rule("mint", ann, opts), do: Transaction.decode_mint(ann, opts)

  def decode_rule("multiasset-positive-coin", ann, opts),
    do: Transaction.decode_multiasset_positive_coin(ann, opts)

  def decode_rule("native-script", ann, opts), do: Plutus.decode_native_script(ann, opts)
  def decode_rule("network-id", ann, _opts), do: Helpers.decode_uint_range(ann, 0, 1)

  def decode_rule("nonnegative-interval", ann, opts),
    do: Helpers.decode_nonnegative_interval(ann, opts)

  def decode_rule("nonzero-int64", ann, _opts), do: Helpers.decode_nonzero_int64(ann)
  def decode_rule("operational-cert", ann, opts), do: Block.decode_operational_cert(ann, opts)
  def decode_rule("plutus-data", ann, _opts), do: Plutus.decode_plutus_data(ann)
  def decode_rule("plutus-v1-script", ann, opts), do: Plutus.decode_plutus_script(ann, opts)
  def decode_rule("plutus-v2-script", ann, opts), do: Plutus.decode_plutus_script(ann, opts)
  def decode_rule("plutus-v3-script", ann, opts), do: Plutus.decode_plutus_script(ann, opts)
  def decode_rule("policy-id", ann, opts), do: Helpers.decode_fixed_bytes(ann, 28, opts)
  def decode_rule("pool-keyhash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 28, opts)
  def decode_rule("pool-metadata", ann, opts), do: Certificates.decode_pool_metadata(ann, opts)

  def decode_rule("pool-voting-thresholds", ann, opts),
    do: Governance.decode_pool_voting_thresholds(ann, opts)

  def decode_rule("positive-coin", ann, _opts),
    do: Helpers.decode_uint_range(ann, 1, Helpers.max_uint64())

  def decode_rule("proposal-procedure", ann, opts),
    do: Governance.decode_proposal_procedure(ann, opts)

  def decode_rule("proposal-procedures", ann, opts),
    do: Governance.decode_proposal_procedures(ann, opts)

  def decode_rule("protocol-param-update", ann, opts),
    do: Governance.decode_protocol_param_update(ann, opts)

  def decode_rule("protocol-version", ann, opts),
    do: Governance.decode_protocol_version(ann, opts)

  def decode_rule("redeemer", ann, opts), do: Plutus.decode_redeemer(ann, opts)
  def decode_rule("redeemers", ann, opts), do: Plutus.decode_redeemers(ann, opts)
  def decode_rule("relay", ann, opts), do: Certificates.decode_relay(ann, opts)
  def decode_rule("reward-account", ann, opts), do: Address.decode_reward_account(ann, opts)
  def decode_rule("script", ann, opts), do: Plutus.decode_script(ann, opts)
  def decode_rule("script-data-hash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("script-hash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 28, opts)
  def decode_rule("signature", ann, opts), do: Helpers.decode_fixed_bytes(ann, 64, opts)
  def decode_rule("slot", ann, _opts), do: Helpers.decode_uint(ann)
  def decode_rule("stake-credential", ann, opts), do: Certificates.decode_credential(ann, opts)

  def decode_rule("transaction", ann, _opts),
    do: Transaction.decode_transaction(ann, strict_aux?: false)

  def decode_rule("transaction-body", ann, opts),
    do: Transaction.decode_transaction_body(ann, opts)

  def decode_rule("transaction-id", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)

  def decode_rule("transaction-input", ann, opts),
    do: Transaction.decode_transaction_input(ann, opts)

  def decode_rule("transaction-output", ann, opts),
    do: Transaction.decode_transaction_output(ann, opts)

  def decode_rule("transaction-witness-set", ann, opts),
    do: Transaction.decode_transaction_witness_set(ann, opts)

  def decode_rule("unit-interval", ann, opts), do: Helpers.decode_unit_interval(ann, opts)
  def decode_rule("url", ann, opts), do: Helpers.decode_bounded_text(ann, 128, opts)
  def decode_rule("value", ann, opts), do: Transaction.decode_value(ann, opts)
  def decode_rule("vkey", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("vkeywitness", ann, opts), do: Transaction.decode_vkeywitness(ann, opts)
  def decode_rule("vote", ann, _opts), do: Governance.decode_vote(ann)
  def decode_rule("voter", ann, opts), do: Governance.decode_voter(ann, opts)

  def decode_rule("voting-procedure", ann, opts),
    do: Governance.decode_voting_procedure(ann, opts)

  def decode_rule("voting-procedures", ann, opts),
    do: Governance.decode_voting_procedures(ann, opts)

  def decode_rule("vrf-keyhash", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("vrf-vkey", ann, opts), do: Helpers.decode_fixed_bytes(ann, 32, opts)
  def decode_rule("withdrawals", ann, opts), do: Certificates.decode_withdrawals(ann, opts)
  def decode_rule(rule, _ann, _opts), do: {:error, {:unknown_rule, rule}}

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
