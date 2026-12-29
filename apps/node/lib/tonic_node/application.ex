defmodule TonicNode.Application do
  use Application

  @impl true
  def start(_type, _args) do
    if :ets.whereis(:tonic_sync_manager_ps) == :undefined do
      :ets.new(:tonic_sync_manager_ps, [:named_table, :set, :public, {:read_concurrency, true}])
    end

    if :ets.whereis(:tonic_log_throttle) == :undefined do
      :ets.new(:tonic_log_throttle, [
        :named_table,
        :set,
        :public,
        {:read_concurrency, true},
        {:write_concurrency, true}
      ])
    end

    children = [
      {Registry, keys: :unique, name: TonicNode.Registry}
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: TonicNode.ApplicationSupervisor)
  end
end
