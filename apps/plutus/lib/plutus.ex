defmodule Plutus do
  alias Plutus.{Cek, CostModel, Flat, ScriptContext, Syntax}

  def evaluate_text(source, plutus_version, protocol_version, opts \\ [])
      when is_binary(source) and is_list(opts) do
    pv = normalize_plutus_version(plutus_version)
    proto = normalize_protocol_version(protocol_version)
    check_scope = Keyword.get(opts, :check_scope, true)

    case Syntax.parse(source,
           plutus_version: pv,
           protocol_version: proto,
           check_scope: check_scope
         ) do
      {:ok, program} ->
        evaluate_program(program, pv, proto, opts)

      {:error, reason} ->
        {:error, {:parse_error, reason}}
    end
  end

  def evaluate_flat(bytes, plutus_version, protocol_version, opts \\ [])
      when is_binary(bytes) and is_list(opts) do
    pv = normalize_plutus_version(plutus_version)
    proto = normalize_protocol_version(protocol_version)

    with {:ok, {:program, version, _} = program} <-
           Flat.decode(bytes, plutus_version: pv, protocol_version: proto),
         :ok <- Syntax.check_supported_version(version, pv, proto) do
      evaluate_program(program, pv, proto, opts)
    else
      {:error, reason} -> {:error, {:decode_error, reason}}
    end
  end

  def evaluate_turbo(bytes, plutus_version, protocol_version, opts \\ [])
      when is_binary(bytes) and is_list(opts) do
    pv = normalize_plutus_version(plutus_version)
    proto = normalize_protocol_version(protocol_version)

    with {:ok, {:program, version, _} = program} <-
           Flat.decode_turbo(bytes, plutus_version: pv, protocol_version: proto),
         :ok <- Syntax.check_supported_version(version, pv, proto) do
      evaluate_program(program, pv, proto, opts)
    else
      {:error, reason} -> {:error, {:decode_error, reason}}
    end
  end

  def evaluate_program(
        {:program, version, _term} = program,
        plutus_version,
        protocol_version,
        opts \\ []
      ) do
    pv = normalize_plutus_version(plutus_version)
    proto = normalize_protocol_version(protocol_version)

    costs =
      case Keyword.get(opts, :cost_model) do
        %CostModel{} = cm -> cm
        list when is_list(list) -> CostModel.new(pv, proto, list)
        nil -> CostModel.default_for(pv, proto)
      end

    costs = %{costs | case_on_data: proto >= 12 and version >= {1, 2, 0}}

    budget = Keyword.get(opts, :budget, CostModel.default_budget(proto))

    res =
      if Keyword.get(opts, :discharge, true) do
        Cek.evaluate(program, costs, budget)
      else
        {:program, _version, term} = program
        Cek.evaluate_value(term, costs, budget)
      end

    case res do
      {:ok, result, spent_budget, logs} ->
        {:ok, result, spent_budget, logs}

      {:error, :out_of_budget} ->
        {:error, :out_of_budget}

      {:error, reason} ->
        {:error, {:evaluation_error, reason}}
    end
  end

  def evaluate_program_value(program, plutus_version, protocol_version, opts \\ []) do
    evaluate_program(
      program,
      plutus_version,
      protocol_version,
      Keyword.put(opts, :discharge, false)
    )
  end

  def build_script_context(version, tx, purpose) do
    ScriptContext.build(version, tx, purpose)
  end

  def build_tx_info(version, tx) do
    ScriptContext.build_tx_info(version, tx)
  end

  def build_top_tx_info_v4(top_tx, sub_txs \\ []) do
    ScriptContext.build_top_tx_info_v4(top_tx, sub_txs)
  end

  def attach_purpose(version, tx_info, purpose, redeemer \\ {:constr, 0, []}, proto \\ 10) do
    ScriptContext.attach_purpose(version, tx_info, purpose, redeemer, proto)
  end

  def normalize_plutus_version(:v1), do: :v1
  def normalize_plutus_version(:v2), do: :v2
  def normalize_plutus_version(:v3), do: :v3
  def normalize_plutus_version(:v4), do: :v4
  def normalize_plutus_version("V1"), do: :v1
  def normalize_plutus_version("V2"), do: :v2
  def normalize_plutus_version("V3"), do: :v3
  def normalize_plutus_version("V4"), do: :v4
  def normalize_plutus_version("v1"), do: :v1
  def normalize_plutus_version("v2"), do: :v2
  def normalize_plutus_version("v3"), do: :v3
  def normalize_plutus_version("v4"), do: :v4
  def normalize_plutus_version(1), do: :v1
  def normalize_plutus_version(2), do: :v2
  def normalize_plutus_version(3), do: :v3
  def normalize_plutus_version(4), do: :v4

  def normalize_protocol_version(n) when is_integer(n), do: n

  def normalize_protocol_version(s) when is_binary(s) do
    s
    |> String.split(".")
    |> List.first()
    |> String.to_integer()
  end
end
