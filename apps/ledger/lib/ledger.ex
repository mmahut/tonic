defmodule Ledger do
  alias Ledger.{FixtureRunner, State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRule

  defdelegate decode_tx(raw, opts \\ []), to: TxDecoder
  defdelegate apply_tx(tx, state, ctx), to: LedgerRule
  defdelegate run_fixtures(opts \\ []), to: FixtureRunner, as: :run_all

  @spec apply_tx_bytes(binary(), State.t(), map()) :: {:ok, State.t()} | {:error, String.t()}
  def apply_tx_bytes(raw, %State{} = state, ctx) when is_binary(raw) do
    era = if elem(state.pparams.protocol_version, 0) >= 12, do: :dijkstra, else: :conway

    case TxDecoder.decode_tx(raw, era: era) do
      {:ok, tx} -> LedgerRule.apply_tx(tx, state, ctx)
      {:error, _} -> {:error, "DecodingFailure"}
    end
  end
end
