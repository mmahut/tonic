defmodule TonicNode do
  alias TonicNode.{ChainDB, Config, Metrics, Supervisor}

  def start_link(opts \\ []) do
    Supervisor.start_link(opts)
  end

  def stop(sup, reason \\ :normal) do
    Elixir.Supervisor.stop(sup, reason)
  end

  def pids(sup), do: Supervisor.pids(sup)

  def tip(sup) do
    ChainDB.tip(pids(sup).chain_db)
  end

  def metrics(sup) do
    Metrics.snapshot(pids(sup).metrics)
  end

  def load_config(opts \\ []), do: Config.load(opts)
end
