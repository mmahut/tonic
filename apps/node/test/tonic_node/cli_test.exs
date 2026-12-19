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

  test "SignalHandler accepts direct add_handler pid and forwards sigterm and sighup" do
    {:ok, mgr} = :gen_event.start_link()
    :ok = :gen_event.add_handler(mgr, TonicNode.CLI.SignalHandler, self())

    :ok = :gen_event.sync_notify(mgr, :sigterm)
    assert_receive {:os_signal, :sigterm}
    :ok = :gen_event.sync_notify(mgr, :sighup)
    assert_receive {:os_signal, :sighup}
    assert TonicNode.CLI.SignalHandler in :gen_event.which_handlers(mgr)
    :gen_event.stop(mgr)
  end

  test "parse_run_opts supports standard cardano-node host, non-producing, and mempool flags" do
    assert {:ok, opts_v4, _} =
             TonicNode.CLI.parse_run_opts([
               "--host-addr",
               "127.0.0.1",
               "--port",
               "3001",
               "--validate-db",
               "--mempool-capacity-override",
               "262144",
               "--allow-preprod-forging",
               "--byron-delegation-certificate",
               "/tmp/byron.cert",
               "--byron-signing-key",
               "/tmp/byron.key"
             ])

    assert opts_v4[:listen_host] == "127.0.0.1"
    assert opts_v4[:listen_port] == 3001
    assert opts_v4[:capacity_override] == 262_144
    assert opts_v4[:allow_preprod_forging] == true

    assert {:ok, opts_v6, _} =
             TonicNode.CLI.parse_run_opts([
               "--host-ipv6-addr",
               "::1",
               "--shelley-kes-key",
               "/tmp/kes.skey",
               "--shelley-vrf-key",
               "/tmp/vrf.skey",
               "--shelley-operational-certificate",
               "/tmp/opcert.cert",
               "--start-as-non-producing-node"
             ])

    assert opts_v6[:listen_host] == "::1"
    refute Keyword.has_key?(opts_v6, :kes_path)
    refute Keyword.has_key?(opts_v6, :vrf_path)
    refute Keyword.has_key?(opts_v6, :ocert_path)

    assert {:ok, opts_np, _} =
             TonicNode.CLI.parse_run_opts([
               "--shelley-kes-key",
               "/tmp/kes.skey",
               "--non-producing-node",
               "--mempool-capacity-override",
               "131072",
               "--no-mempool-capacity-override"
             ])

    refute Keyword.has_key?(opts_np, :kes_path)
    refute Keyword.has_key?(opts_np, :capacity_override)

    err_pid = self()

    assert :error =
             TonicNode.CLI.parse_run_opts(
               ["--mempool-capacity-override", "0"],
               fn msg -> send(err_pid, {:cli_err, msg}) end
             )

    assert_receive {:cli_err, "--mempool-capacity-override must be a positive integer"}
  end
end
