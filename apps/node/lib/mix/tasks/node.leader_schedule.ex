defmodule Mix.Tasks.Node.LeaderSchedule do
  use Mix.Task

  @impl Mix.Task
  def run(args) do
    TonicNode.CLI.leader_schedule(args, on_error: &Mix.raise/1)
  end
end
