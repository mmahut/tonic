defmodule Conformance.LtmClientTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.LtmClient

  defmodule MockMempool do
    use GenServer

    def start_link(init_state) do
      GenServer.start_link(__MODULE__, init_state)
    end

    def push_tx(pid, slot, entry) do
      GenServer.call(pid, {:push_tx, slot, entry})
    end

    def subscribe(pid, sub_pid), do: GenServer.call(pid, {:subscribe, sub_pid})
    def unsubscribe(pid, sub_pid), do: GenServer.call(pid, {:unsubscribe, sub_pid})
    def snapshot(pid), do: GenServer.call(pid, :snapshot)
    def has_tx?(_pid, _tx_id), do: false
    def add_tx(_pid, _raw_tx), do: {:ok, <<0::256>>}

    @impl true
    def init(state) do
      {:ok, Map.put(state, :subs, MapSet.new())}
    end

    @impl true
    def handle_call({:subscribe, sub_pid}, _from, state) do
      {:reply, :ok, %{state | subs: MapSet.put(state.subs, sub_pid)}}
    end

    def handle_call({:unsubscribe, sub_pid}, _from, state) do
      {:reply, :ok, %{state | subs: MapSet.delete(state.subs, sub_pid)}}
    end

    def handle_call(:snapshot, _from, state) do
      tx_ids = MapSet.new(state.entries, & &1.tx_id)

      snap = %{
        slot: state.slot,
        entries: state.entries,
        tx_ids: tx_ids,
        ticket_nos: Enum.map(state.entries, & &1.ticket_no),
        capacity: %{
          bytes: 65_536,
          ex_units_mem: 14_000_000,
          ex_units_steps: 10_000_000_000,
          ref_scripts_bytes: 204_800
        },
        used: %{bytes: 0, ex_units_mem: 0, ex_units_steps: 0, ref_scripts_bytes: 0}
      }

      {:reply, snap, state}
    end

    def handle_call({:push_tx, slot, entry}, _from, state) do
      next_state = %{state | slot: slot, entries: state.entries ++ [entry]}

      Enum.each(next_state.subs, fn sub ->
        send(sub, {:mempool_updated, %{slot: slot}})
      end)

      {:reply, :ok, next_state}
    end
  end

  defmodule DummyChainProvider do
    def tip(_arg), do: {:ok, :origin}
    def find_intersect(_arg, _pts), do: {:not_found, :origin}
    def next_after(_arg, _cursor, _mode), do: :at_tip
    def initial_cursor(_arg), do: :origin
    def subscribe(_arg, _pid), do: :ok
    def unsubscribe(_arg, _pid), do: :ok
  end

  defmodule DummyStateProvider do
    def current_state(_arg), do: {:ok, %{tip: :origin}}
    def query(_arg, _era, _q), do: {:ok, :null}
  end

  test "LtmClient connects, acquires, drains snapshot, queries has_tx?, awaits updates, and releases" do
    sock_path = "/tmp/tonic-ltm-client-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    tx1_id = :binary.copy(<<0x11>>, 32)
    tx1_raw = Cbor.encode({:array, [{:map, []}, {:map, []}, true, {:simple, 22}]})
    tx2_id = :binary.copy(<<0x22>>, 32)
    tx2_raw = Cbor.encode({:array, [{:map, []}, {:map, []}, false, {:simple, 22}]})

    {:ok, mp} =
      MockMempool.start_link(%{
        slot: 100,
        entries: [%{tx_id: tx1_id, era_idx: 6, raw_tx: tx1_raw, ticket_no: 1}]
      })

    {:ok, srv} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 42,
        chain_provider: {DummyChainProvider, nil},
        state_provider: {DummyStateProvider, nil},
        mempool_provider: {MockMempool, mp}
      )

    on_exit(fn ->
      try do
        if Process.alive?(srv), do: GenServer.stop(srv, :normal, 1_000)
      catch
        :exit, _ -> :ok
      end

      try do
        if Process.alive?(mp), do: GenServer.stop(mp, :normal, 1_000)
      catch
        :exit, _ -> :ok
      end
    end)

    client = LtmClient.new(:test, sock_path, network_magic: 42)
    assert {:ok, 100, c1} = LtmClient.acquire(client)
    assert {:ok, true, c2} = LtmClient.has_tx?(c1, 6, tx1_id)
    assert {:ok, false, c3} = LtmClient.has_tx?(c2, 6, tx2_id)
    assert {:ok, [%{era_idx: 6, raw_tx: ^tx1_raw}], c4} = LtmClient.drain_snapshot(c3)

    Task.start(fn ->
      Process.sleep(40)
      MockMempool.push_tx(mp, 101, %{tx_id: tx2_id, era_idx: 6, raw_tx: tx2_raw, ticket_no: 2})
    end)

    assert {:ok, 101, c5} = LtmClient.await_acquire(c4, 5_000)
    assert {:ok, true, c6} = LtmClient.has_tx?(c5, 6, tx2_id)
    assert {:ok, entries2, c7} = LtmClient.drain_snapshot(c6)
    assert length(entries2) == 2

    assert {:ok, c8} = LtmClient.release(c7)
    assert c8.state == :idle
    LtmClient.close(c8)
  end

  test "MempoolMirror.build_mutations mutates fee, vkey witnesses, and trailing bytes" do
    vk = :binary.copy(<<0x01>>, 32)
    sig = :binary.copy(<<0xAA>>, 64)
    body = {:map, [{{:uint, 2}, {:uint, 200_000}}]}

    wits =
      {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, vk}, {:bytes, sig}]}]}}}]}

    raw_tx = Cbor.encode({:array, [body, wits, true, {:simple, 22}]})

    muts = Conformance.DiffFuzz.MempoolMirror.build_mutations(raw_tx) |> Map.new()

    assert Map.has_key?(muts, "trailing_byte")
    assert Map.has_key?(muts, "fee_minus_1")
    assert Map.has_key?(muts, "drop_vkey_wits")
    assert Map.has_key?(muts, "sig_truncated_63b")
    assert Map.has_key?(muts, "sig_corrupt_1bit")
    refute muts["fee_minus_1"] == raw_tx
    refute muts["sig_truncated_63b"] == raw_tx
  end
end
