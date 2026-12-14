defmodule TonicNode.CLITest do
  use ExUnit.Case, async: true

  defmodule DummyOldHandler do
    @behaviour :gen_event

    @impl true
    def init(_args), do: {:ok, %{}}

    @impl true
    def handle_event(_event, state), do: {:ok, state}

    @impl true
    def handle_call(_req, state), do: {:ok, :ok, state}

    @impl true
    def handle_info(_info, state), do: {:ok, state}

    @impl true
    def terminate(_reason, _state), do: :ok
  end

  test "SignalHandler unwraps swap_handler init tuple and forwards sigterm and sigint" do
    {:ok, mgr} = :gen_event.start_link()
    :ok = :gen_event.add_handler(mgr, DummyOldHandler, [])

    assert :ok =
             :gen_event.swap_handler(
               mgr,
               {DummyOldHandler, []},
               {TonicNode.CLI.SignalHandler, self()}
             )

    :ok = :gen_event.sync_notify(mgr, :sigterm)
    assert_receive {:os_signal, :sigterm}

    :ok = :gen_event.sync_notify(mgr, :sigint)
    assert_receive {:os_signal, :sigint}

    assert TonicNode.CLI.SignalHandler in :gen_event.which_handlers(mgr)
    :gen_event.stop(mgr)
  end

  test "SignalHandler accepts direct add_handler pid and forwards sigterm" do
    {:ok, mgr} = :gen_event.start_link()
    :ok = :gen_event.add_handler(mgr, TonicNode.CLI.SignalHandler, self())

    :ok = :gen_event.sync_notify(mgr, :sigterm)
    assert_receive {:os_signal, :sigterm}
    assert TonicNode.CLI.SignalHandler in :gen_event.which_handlers(mgr)
    :gen_event.stop(mgr)
  end
end
