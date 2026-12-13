defmodule Mix.Tasks.Node.Run do
  use Mix.Task

  @impl Mix.Task
  def run(args) do
    TonicNode.CLI.run_node(args, on_error: &Mix.raise/1)
  end
end
