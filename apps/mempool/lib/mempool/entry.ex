defmodule Mempool.Entry do
  alias Mempool.Measure

  @enforce_keys [:tx_id, :ticket_no, :raw_tx, :wire_size, :decoded_tx, :measure, :era_idx]
  defstruct [
    :tx_id,
    :ticket_no,
    :raw_tx,
    :wire_size,
    :decoded_tx,
    :measure,
    :era_idx,
    :inserted_at_ms,
    :phase2_key
  ]

  @type t :: %__MODULE__{
          tx_id: <<_::256>>,
          ticket_no: pos_integer(),
          raw_tx: binary(),
          wire_size: non_neg_integer(),
          decoded_tx: map(),
          measure: Measure.t(),
          era_idx: non_neg_integer(),
          inserted_at_ms: integer(),
          phase2_key: binary() | nil
        }
end
