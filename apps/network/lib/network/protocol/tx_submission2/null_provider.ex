defmodule Network.Protocol.TxSubmission2.NullProvider do
  def subscribe(_arg, _pid), do: :ok
  def unsubscribe(_arg, _pid), do: :ok
  def txs_after(_arg, last_ticket, _max_count), do: {:ok, [], last_ticket}
  def lookup_tx_by_id(_arg, _tx_id), do: :not_found
end
