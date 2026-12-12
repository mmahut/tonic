defmodule Network.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [
      {Registry, keys: :unique, name: Network.PeerRegistry},
      {DynamicSupervisor, strategy: :one_for_one, name: Network.ConnectionDynamicSupervisor},
      {DynamicSupervisor,
       strategy: :one_for_one, name: Network.N2NConnectionDynamicSupervisor, max_children: 512},
      {DynamicSupervisor,
       strategy: :one_for_one, name: Network.N2CConnectionDynamicSupervisor, max_children: 128},
      {DynamicSupervisor, strategy: :one_for_one, name: Network.PeerDynamicSupervisor}
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: Network.Supervisor)
  end
end
