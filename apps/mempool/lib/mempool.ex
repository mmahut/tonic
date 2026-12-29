defmodule Mempool do
  alias Mempool.Server

  defdelegate start_link(opts), to: Server
  defdelegate add_tx(server, raw_tx, opts \\ []), to: Server
  defdelegate sync_with_tip(server, new_tip, new_base_state, new_utxo_lookup \\ nil), to: Server

  defdelegate sync_with_tip_async(server, new_tip, new_base_state, new_utxo_lookup \\ nil),
    to: Server

  defdelegate remove_txs(server, tx_ids), to: Server
  defdelegate snapshot(server), to: Server
  defdelegate snapshot_meta(server), to: Server
  defdelegate entries_for_base(server, base_tip, timeout \\ 5_000), to: Server
  defdelegate txs_after(server, last_ticket_no, limit \\ :infinity), to: Server
  defdelegate lookup_tx(server, ticket_no), to: Server
  defdelegate lookup_tx_by_id(server, tx_id), to: Server
  defdelegate has_tx?(server, tx_id), to: Server
  defdelegate sizes(server), to: Server
  defdelegate measures(server), to: Server
  defdelegate current_era_idx(server), to: Server
  defdelegate subscribe(server, pid \\ self()), to: Server
  defdelegate unsubscribe(server, pid \\ self()), to: Server
end
