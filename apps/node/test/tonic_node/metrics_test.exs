defmodule TonicNode.MetricsTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias TonicNode.Metrics

  test "tracks gauges and counters and serves Prometheus /metrics over TCP" do
    {:ok, m} = Metrics.start_link(metrics_host: {127, 0, 0, 1}, metrics_port: 0)
    port = Metrics.port(m)
    assert is_integer(port) and port > 0

    Metrics.set_gauge(m, :tonic_chain_tip_slot, 141_214_603)
    Metrics.set_gauge(m, :tonic_chain_tip_block_no, 5_512_294)
    Metrics.set_gauge(m, :tonic_chain_tip_epoch, 330)
    Metrics.inc_counter(m, :tonic_blocks_applied_total, 3)
    Metrics.inc_counter(m, :tonic_blocks_served_total, 2)

    snap = Metrics.snapshot(m)
    assert snap.tonic_chain_tip_slot == 141_214_603
    assert snap.tonic_chain_tip_block_no == 5_512_294
    assert snap.tonic_blocks_applied_total == 3
    assert snap.tonic_blocks_served_total == 2

    {:ok, sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw])
    :ok = :gen_tcp.send(sock, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
    {:ok, resp} = recv_all(sock, <<>>)
    :gen_tcp.close(sock)

    assert String.contains?(resp, "HTTP/1.1 200 OK")
    assert String.contains?(resp, "tonic_chain_tip_slot 141214603")
    assert String.contains?(resp, "tonic_blocks_applied_total 3")
    assert String.contains?(resp, "tonic_blocks_served_total 2")

    GenServer.stop(m)
  end

  test "handles trapped {:EXIT, _, :normal} and {:EXIT, _, :shutdown} without unexpected message error logs" do
    Process.flag(:trap_exit, true)
    {:ok, m} = Metrics.start_link([])
    ref = Process.monitor(m)
    other = spawn(fn -> :ok end)

    log =
      capture_log(fn ->
        send(m, {:EXIT, other, :normal})
        _ = Metrics.snapshot(m)
        assert Process.alive?(m)

        send(m, {:EXIT, other, :shutdown})
        assert_receive {:DOWN, ^ref, :process, ^m, :shutdown}, 1_000
        assert_receive {:EXIT, ^m, :shutdown}, 1_000
      end)

    refute log =~ "unexpected message"
  end

  defp recv_all(sock, acc) do
    case :gen_tcp.recv(sock, 0, 1_000) do
      {:ok, chunk} -> recv_all(sock, acc <> chunk)
      {:error, :closed} -> {:ok, acc}
      other -> other
    end
  end

  test "SEC-08: registry-named Metrics resolves lock-free via persistent_term and throttles remote logs" do
    reg_name = :"sec08_reg_#{System.unique_integer([:positive])}"
    {:ok, _} = Registry.start_link(keys: :unique, name: reg_name)
    via_name = {:via, Registry, {reg_name, :metrics}}
    {:ok, m} = Metrics.start_link(name: via_name)

    assert is_tuple(:persistent_term.get({Metrics, m}, nil))

    :sys.suspend(m)

    task =
      Task.async(fn ->
        Metrics.inc_counter(via_name, :tonic_blocks_applied_total, 2)
        Metrics.set_gauge(via_name, :tonic_peers_inbound, 3)
        Metrics.snapshot(via_name)
      end)

    snap = Task.await(task, 1_000)
    :sys.resume(m)
    assert snap.tonic_blocks_applied_total == 2
    assert snap.tonic_peers_inbound == 3

    key = {:sec08_test, System.unique_integer([:positive])}

    log =
      capture_log(fn ->
        for i <- 1..5 do
          TonicNode.Log.warning_throttled("txsub", "tx_dropped", key, 60_000, %{seq: i})
        end
      end)

    assert length(String.split(log, "tx_dropped")) == 2
    GenServer.stop(m)
  end
end
