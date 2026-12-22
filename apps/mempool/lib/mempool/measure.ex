defmodule Mempool.Measure do
  alias Ledger.{PParams, TxDecoder}
  alias Ledger.Rules.Utxo

  @fixed_block_body_overhead 1_024
  @per_tx_overhead 4
  @max_wire_tx_size 65_540

  defstruct bytes: 0,
            ex_units_mem: 0,
            ex_units_steps: 0,
            ref_scripts_bytes: 0

  @type t :: %__MODULE__{
          bytes: non_neg_integer(),
          ex_units_mem: non_neg_integer(),
          ex_units_steps: non_neg_integer(),
          ref_scripts_bytes: non_neg_integer()
        }

  def fixed_block_body_overhead, do: @fixed_block_body_overhead
  def per_tx_overhead, do: @per_tx_overhead
  def max_wire_tx_size, do: @max_wire_tx_size

  def zero, do: %__MODULE__{}

  @spec block_capacity(PParams.t()) :: t()
  def block_capacity(%PParams{} = pp) do
    %__MODULE__{
      bytes: max(pp.max_block_body_size - @fixed_block_body_overhead, 0),
      ex_units_mem: pp.max_block_ex_units.mem,
      ex_units_steps: pp.max_block_ex_units.steps,
      ref_scripts_bytes: pp.max_ref_scripts_size_per_block
    }
  end

  @spec mempool_capacity(PParams.t(), pos_integer() | nil) :: t()
  def mempool_capacity(%PParams{} = pp, override_bytes \\ nil) do
    one_block = block_capacity(pp)

    case override_bytes do
      nil ->
        scale(one_block, 2)

      bytes when is_integer(bytes) and bytes > 0 ->
        units =
          if one_block.bytes > 0 do
            max(1, div(bytes + one_block.bytes - 1, one_block.bytes))
          else
            1
          end

        %{scale(one_block, units) | bytes: bytes}
    end
  end

  @spec scale(t(), non_neg_integer()) :: t()
  def scale(%__MODULE__{} = m, factor) when is_integer(factor) and factor >= 0 do
    %__MODULE__{
      bytes: m.bytes * factor,
      ex_units_mem: m.ex_units_mem * factor,
      ex_units_steps: m.ex_units_steps * factor,
      ref_scripts_bytes: m.ref_scripts_bytes * factor
    }
  end

  @spec tx_measure(binary(), map(), non_neg_integer()) :: t()
  def tx_measure(raw_tx, decoded_tx, ref_scripts_bytes \\ 0)
      when is_binary(raw_tx) and is_integer(ref_scripts_bytes) and ref_scripts_bytes >= 0 do
    eu = tx_ex_units(decoded_tx)

    %__MODULE__{
      bytes: byte_size(raw_tx) + @per_tx_overhead,
      ex_units_mem: eu.mem,
      ex_units_steps: eu.steps,
      ref_scripts_bytes: ref_scripts_bytes
    }
  end

  @spec tx_ex_units(map()) :: %{mem: non_neg_integer(), steps: non_neg_integer()}
  def tx_ex_units(%{witness_set: %{redeemers: redeemers}}) do
    redeemers
    |> TxDecoder.normalize_redeemers()
    |> Utxo.total_ex_units()
  end

  def tx_ex_units(_), do: %{mem: 0, steps: 0}

  @spec tx_wire_size(binary(), non_neg_integer()) :: non_neg_integer()
  def tx_wire_size(raw_tx, era_idx \\ 6) when is_binary(raw_tx) and is_integer(era_idx) do
    raw_len = byte_size(raw_tx)
    era_hdr = if era_idx <= 23, do: 1, else: 2
    1 + era_hdr + 2 + cbor_bstr_hdr_len(raw_len) + raw_len
  end

  @spec fits?(t(), t(), t()) :: boolean()
  def fits?(%__MODULE__{} = used, %__MODULE__{} = add, %__MODULE__{} = cap) do
    used.bytes + add.bytes <= cap.bytes and
      used.ex_units_mem + add.ex_units_mem <= cap.ex_units_mem and
      used.ex_units_steps + add.ex_units_steps <= cap.ex_units_steps and
      used.ref_scripts_bytes + add.ref_scripts_bytes <= cap.ref_scripts_bytes
  end

  @spec add(t(), t()) :: t()
  def add(%__MODULE__{} = a, %__MODULE__{} = b) do
    %__MODULE__{
      bytes: a.bytes + b.bytes,
      ex_units_mem: a.ex_units_mem + b.ex_units_mem,
      ex_units_steps: a.ex_units_steps + b.ex_units_steps,
      ref_scripts_bytes: a.ref_scripts_bytes + b.ref_scripts_bytes
    }
  end

  defp cbor_bstr_hdr_len(n) when n <= 23, do: 1
  defp cbor_bstr_hdr_len(n) when n <= 255, do: 2
  defp cbor_bstr_hdr_len(n) when n <= 65_535, do: 3
  defp cbor_bstr_hdr_len(_n), do: 5
end
