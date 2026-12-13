defmodule TonicNode.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [
      {Registry, keys: :unique, name: TonicNode.Registry}
    ]

    Supervisor.start_link(children, strategy: :one_for_one, name: TonicNode.ApplicationSupervisor)
  end
end
