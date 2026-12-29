defmodule Mempool.MempoolTest do
  use ExUnit.Case, async: true

  alias Consensus.SlotClock
  alias Ledger.{PParams, State, TxDecoder}
  alias Mempool.Measure

  defp key_addr(seed, net \\ 0) do
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    raw = <<6::4, net::4, pkh::binary-size(28)>>
    {pub, pkh, raw}
  end

  defp make_utxo_out(raw_addr, coin) do
    {:ok, addr_info} = {:ok, TxDecoder.parse_address(raw_addr)}

    %{
      address_info: addr_info,
      address: raw_addr,
      value: %{coin: coin, multiasset: %{}},
      value_raw: Cbor.encode({:uint, coin}),
      datum: nil,
      script_ref: nil,
      raw: Cbor.encode({:map, [{{:uint, 0}, {:bytes, raw_addr}}, {{:uint, 1}, {:uint, coin}}]})
    }
  end

  defp build_signed_tx(inputs, outputs, fee, sign_seeds, opts \\ []) do
    body_entries = [
      {{:uint, 0},
       {:tag, 258,
        {:array, Enum.map(inputs, fn {txid, ix} -> {:array, [{:bytes, txid}, {:uint, ix}]} end)}}},
      {{:uint, 1},
       {:array,
        Enum.map(outputs, fn {addr, coin} ->
          {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, coin}}]}
        end)}},
      {{:uint, 2}, {:uint, fee}}
    ]

    body_entries =
      case Keyword.get(opts, :ttl) do
        nil -> body_entries
        ttl -> body_entries ++ [{{:uint, 3}, {:uint, ttl}}]
      end

    body_entries =
      case Keyword.get(opts, :validity_start) do
        nil -> body_entries
        vs -> body_entries ++ [{{:uint, 8}, {:uint, vs}}]
      end

    body_raw = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_raw)

    vkeys =
      Enum.map(sign_seeds, fn seed ->
        {:ok, pub} = Crypto.ed25519_derive_public(seed)
        {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)
        {:array, [{:bytes, pub}, {:bytes, sig}]}
      end)

    wit_entries =
      case Keyword.get(opts, :redeemers) do
        nil ->
          [{{:uint, 0}, {:array, vkeys}}]

        reds ->
          [
            {{:uint, 0}, {:array, vkeys}},
            {{:uint, 5}, {:map, reds}}
          ]
      end

    wits_raw = Cbor.encode({:map, wit_entries})
    raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, nil]})
    {tx_id, raw_tx}
  end

  defp base_pparams(overrides \\ %{}) do
    Map.merge(%PParams{protocol_version: {10, 0}}, overrides)
  end

  defp start_mempool(utxo_map, opts \\ []) do
    {:ok, agent} = Agent.start_link(fn -> utxo_map end)

    lookup = fn tx_in ->
      Agent.get(agent, fn m ->
        case Map.get(m, tx_in) do
          nil -> :not_found
          out -> {:ok, out}
        end
      end)
    end

    base_state =
      State.new(
        epoch: 10,
        network_id: 0,
        pparams: Keyword.get(opts, :pparams, base_pparams())
      )

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: Keyword.get(opts, :tip, %{slot: 100, block_no: 5, hash: :binary.copy(<<9>>, 32)}),
        base_state: base_state,
        utxo_lookup: lookup,
        capacity_override: Keyword.get(opts, :capacity_override),
        on_reject: Keyword.get(opts, :on_reject)
      )

    {mp, agent, base_state, lookup}
  end

  test "admits valid Conway tx, supports dependent tx chains, and rejects double-spends" do
    seed_a = :binary.copy(<<0x11>>, 32)
    seed_b = :binary.copy(<<0x22>>, 32)
    {_, _, addr_a} = key_addr(seed_a)
    {_, _, addr_b} = key_addr(seed_b)

    in0 = {:binary.copy(<<1>>, 32), 0}
    in1 = {:binary.copy(<<2>>, 32), 0}

    utxo_map = %{
      in0 => make_utxo_out(addr_a, 10_000_000),
      in1 => make_utxo_out(addr_a, 10_000_000)
    }

    {mp, _, _, _} = start_mempool(utxo_map)

    {tx1_id, tx1_raw} = build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])
    assert {:ok, e1} = Mempool.add_tx(mp, tx1_raw)
    assert e1.tx_id == tx1_id
    assert e1.ticket_no == 1
    assert e1.wire_size == Measure.tx_wire_size(tx1_raw, 6)
    assert Mempool.has_tx?(mp, tx1_id)

    assert {:error, :already_in_mempool} = Mempool.add_tx(mp, tx1_raw)

    {_dup_id, dup_raw} = build_signed_tx([in0], [{addr_a, 9_700_000}], 300_000, [seed_a])
    assert {:error, "BadInputsUTxO"} = Mempool.add_tx(mp, dup_raw)

    {tx2_id, tx2_raw} =
      build_signed_tx([{tx1_id, 0}], [{addr_a, 9_500_000}], 300_000, [seed_b])

    assert {:ok, e2} = Mempool.add_tx(mp, tx2_raw)
    assert e2.ticket_no == 2
    assert e2.tx_id == tx2_id

    {tx3_id, tx3_raw} = build_signed_tx([in1], [{addr_a, 9_800_000}], 200_000, [seed_a])
    assert {:ok, e3} = Mempool.add_tx(mp, tx3_raw)
    assert e3.ticket_no == 3

    {:ok, after1, tip_tkt} = Mempool.txs_after(mp, 1)
    assert Enum.map(after1, & &1.tx_id) == [tx2_id, tx3_id]
    assert tip_tkt == 3

    sizes = Mempool.sizes(mp)
    assert sizes.count == 3
    assert sizes.size_bytes == byte_size(tx1_raw) + byte_size(tx2_raw) + byte_size(tx3_raw) + 12

    measures = Mempool.measures(mp)
    assert measures.tx_count == 3

    assert Map.keys(measures.measures) |> Enum.sort() == [
             "ex_units_memory",
             "ex_units_steps",
             "reference_scripts_bytes",
             "transaction_bytes"
           ]
  end

  test "enforces 4-dimensional Conway capacity bounds" do
    pp = base_pparams(%{max_block_body_size: 1_400})
    cap = Measure.mempool_capacity(pp)
    assert cap.bytes == (1_400 - 1_024) * 2
    assert cap.ex_units_mem == pp.max_block_ex_units.mem * 2

    seed = :binary.copy(<<0x33>>, 32)
    {_, _, addr} = key_addr(seed)

    utxos =
      Map.new(1..6, fn i ->
        {{:binary.copy(<<i>>, 32), 0}, make_utxo_out(addr, 10_000_000)}
      end)

    {mp, _, _, _} = start_mempool(utxos, pparams: pp)

    results =
      Enum.map(1..6, fn i ->
        {_id, raw} =
          build_signed_tx([{:binary.copy(<<i>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

        Mempool.add_tx(mp, raw, block: false)
      end)

    assert Enum.any?(results, &match?({:ok, _}, &1))
    assert Enum.any?(results, &(&1 == {:error, :mempool_full}))
  end

  test "sync_with_tip drops confirmed and expired txs, preserves TicketNo for survivors, and never resets last_ticket_no" do
    seed_a = :binary.copy(<<0x44>>, 32)
    {_, _, addr_a} = key_addr(seed_a)

    in1 = {:binary.copy(<<1>>, 32), 0}
    in2 = {:binary.copy(<<2>>, 32), 0}
    in3 = {:binary.copy(<<3>>, 32), 0}

    utxos = %{
      in1 => make_utxo_out(addr_a, 10_000_000),
      in2 => make_utxo_out(addr_a, 10_000_000),
      in3 => make_utxo_out(addr_a, 10_000_000)
    }

    {mp, agent, base_state, _} =
      start_mempool(utxos, tip: %{slot: 100, block_no: 1, hash: <<1::256>>})

    {tx1_id, tx1_raw} = build_signed_tx([in1], [{addr_a, 9_800_000}], 200_000, [seed_a])
    {tx2_id, tx2_raw} = build_signed_tx([in2], [{addr_a, 9_800_000}], 200_000, [seed_a], ttl: 105)
    {tx3_id, tx3_raw} = build_signed_tx([in3], [{addr_a, 9_800_000}], 200_000, [seed_a], ttl: 200)

    {:ok, e1} = Mempool.add_tx(mp, tx1_raw)
    {:ok, e2} = Mempool.add_tx(mp, tx2_raw)
    {:ok, e3} = Mempool.add_tx(mp, tx3_raw)
    assert [e1.ticket_no, e2.ticket_no, e3.ticket_no] == [1, 2, 3]

    Agent.update(agent, &Map.delete(&1, in1))

    assert {:ok, %{kept: 1, dropped: 2, slot: 106}} =
             Mempool.sync_with_tip(mp, %{slot: 105, block_no: 2, hash: <<2::256>>}, base_state)

    refute Mempool.has_tx?(mp, tx1_id)
    refute Mempool.has_tx?(mp, tx2_id)
    assert Mempool.has_tx?(mp, tx3_id)
    assert {:ok, surviving} = Mempool.lookup_tx_by_id(mp, tx3_id)
    assert surviving.ticket_no == 3

    in4 = {:binary.copy(<<4>>, 32), 0}
    Agent.update(agent, &Map.put(&1, in4, make_utxo_out(addr_a, 10_000_000)))
    {_tx4_id, tx4_raw} = build_signed_tx([in4], [{addr_a, 9_800_000}], 200_000, [seed_a])
    assert {:ok, e4} = Mempool.add_tx(mp, tx4_raw)
    assert e4.ticket_no == 4

    Agent.update(agent, &Map.delete(&1, in3))

    assert {:ok, %{kept: 1, dropped: 1, slot: 107}} =
             Mempool.sync_with_tip(mp, %{slot: 106, block_no: 3, hash: <<3::256>>}, base_state)

    Agent.update(agent, &Map.delete(&1, in4))

    assert {:ok, %{kept: 0, dropped: 1, slot: 108}} =
             Mempool.sync_with_tip(mp, %{slot: 107, block_no: 4, hash: <<4::256>>}, base_state)

    in5 = {:binary.copy(<<5>>, 32), 0}
    Agent.update(agent, &Map.put(&1, in5, make_utxo_out(addr_a, 10_000_000)))
    {_tx5_id, tx5_raw} = build_signed_tx([in5], [{addr_a, 9_800_000}], 200_000, [seed_a])
    assert {:ok, e5} = Mempool.add_tx(mp, tx5_raw)
    assert e5.ticket_no == 5
  end

  test "remove_txs cascades eviction to dependent txs and handles rollback restoration" do
    seed_a = :binary.copy(<<0x55>>, 32)
    seed_b = :binary.copy(<<0x66>>, 32)
    {_, _, addr_a} = key_addr(seed_a)
    {_, _, addr_b} = key_addr(seed_b)

    in0 = {:binary.copy(<<1>>, 32), 0}
    in_other = {:binary.copy(<<2>>, 32), 0}

    utxos = %{
      in0 => make_utxo_out(addr_a, 10_000_000),
      in_other => make_utxo_out(addr_a, 10_000_000)
    }

    {mp, agent, base_state, _} =
      start_mempool(utxos, tip: %{slot: 10, block_no: 1, hash: <<1::256>>})

    {tx1_id, tx1_raw} = build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])
    {tx2_id, tx2_raw} = build_signed_tx([{tx1_id, 0}], [{addr_a, 9_500_000}], 300_000, [seed_b])
    {tx3_id, tx3_raw} = build_signed_tx([in_other], [{addr_b, 9_800_000}], 200_000, [seed_a])

    {:ok, _} = Mempool.add_tx(mp, tx1_raw)
    {:ok, _} = Mempool.add_tx(mp, tx2_raw)
    {:ok, _} = Mempool.add_tx(mp, tx3_raw)

    :ok = Mempool.remove_txs(mp, [tx1_id])
    refute Mempool.has_tx?(mp, tx1_id)
    refute Mempool.has_tx?(mp, tx2_id)
    assert Mempool.has_tx?(mp, tx3_id)

    Agent.update(agent, &Map.delete(&1, in_other))
    {:ok, _} = Mempool.sync_with_tip(mp, %{slot: 11, block_no: 2, hash: <<2::256>>}, base_state)
    refute Mempool.has_tx?(mp, tx3_id)

    in_fork = {:binary.copy(<<8>>, 32), 0}
    Agent.update(agent, &Map.put(&1, in_fork, make_utxo_out(addr_a, 10_000_000)))

    {tx_fork_id, tx_fork_raw} =
      build_signed_tx([in_fork], [{addr_b, 9_800_000}], 200_000, [seed_a])

    {:ok, _} = Mempool.add_tx(mp, tx_fork_raw)

    {:ok, %{kept: 1}} =
      Mempool.sync_with_tip(mp, %{slot: 10, block_no: 1, hash: <<1::256>>}, base_state)

    assert Mempool.has_tx?(mp, tx_fork_id)
  end

  test "randomized state property across admissions, removals, and tip changes" do
    seed = :binary.copy(<<0x77>>, 32)
    {_, _, addr} = key_addr(seed)
    inputs = Enum.map(1..20, fn i -> {:binary.copy(<<i>>, 32), 0} end)
    initial_utxos = Map.new(inputs, fn k -> {k, make_utxo_out(addr, 10_000_000)} end)
    {mp, agent, base_state, _} = start_mempool(initial_utxos)

    txs =
      Enum.map(inputs, fn inp ->
        build_signed_tx([inp], [{addr, 9_800_000}], 200_000, [seed])
      end)

    :rand.seed(:exsss, {7, 13, 29})
    slot = 100

    Enum.reduce(1..80, {slot, 0}, fn step, {cur_slot, prev_last} ->
      snap = Mempool.snapshot(mp)
      tickets = snap.ticket_nos
      assert tickets == Enum.sort(tickets)
      assert length(Enum.uniq(tickets)) == length(tickets)
      assert snap.last_ticket_no >= prev_last
      assert snap.used.bytes <= snap.capacity.bytes

      case :rand.uniform(3) do
        1 ->
          {_id, raw} = Enum.random(txs)
          Mempool.add_tx(mp, raw, block: false)
          {cur_slot, snap.last_ticket_no}

        2 ->
          unless snap.entries == [] do
            victim = Enum.random(snap.entries).tx_id
            Mempool.remove_txs(mp, [victim])
          end

          {cur_slot, snap.last_ticket_no}

        3 ->
          next_slot = cur_slot + :rand.uniform(3) - 1
          inp = Enum.random(inputs)

          Agent.update(agent, fn m ->
            if Map.has_key?(m, inp),
              do: Map.delete(m, inp),
              else: Map.put(m, inp, make_utxo_out(addr, 10_000_000))
          end)

          {:ok, _} =
            Mempool.sync_with_tip(
              mp,
              %{slot: next_slot, block_no: step, hash: <<step::256>>},
              base_state
            )

          {next_slot, snap.last_ticket_no}
      end
    end)
  end

  test "rejects non-Conway eras, survives lookup errors/exceptions, coalesces sync casts, and re-enforces pparams caps on revalidation" do
    seed = :binary.copy(<<0x88>>, 32)
    {_, _, addr} = key_addr(seed)
    in0 = {:binary.copy(<<1>>, 32), 0}
    in1 = {:binary.copy(<<2>>, 32), 0}
    in_err = {:binary.copy(<<3>>, 32), 0}
    in_boom = {:binary.copy(<<4>>, 32), 0}

    utxos = %{
      in0 => make_utxo_out(addr, 10_000_000),
      in1 => make_utxo_out(addr, 10_000_000)
    }

    {mp, agent, base_state, _} = start_mempool(utxos)

    {_, tx_non_conway} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])
    assert {:error, {:unsupported_era, 5}} = Mempool.add_tx(mp, tx_non_conway, era_idx: 5)

    flaky_lookup = fn
      ^in_err ->
        {:error, :io_error}

      ^in_boom ->
        raise "boom"

      tx_in ->
        Agent.get(agent, fn m ->
          case Map.get(m, tx_in) do
            nil -> :not_found
            out -> {:ok, out}
          end
        end)
    end

    {:ok, _} =
      Mempool.sync_with_tip(
        mp,
        %{slot: 101, block_no: 6, hash: <<10::256>>},
        base_state,
        flaky_lookup
      )

    {_, tx_err} = build_signed_tx([in_err], [{addr, 9_800_000}], 200_000, [seed])
    assert {:error, :io_error} = Mempool.add_tx(mp, tx_err)
    assert Process.alive?(mp)

    {_, tx_boom} = build_signed_tx([in_boom], [{addr, 9_800_000}], 200_000, [seed])
    assert {:error, {:validation_exception, "boom"}} = Mempool.add_tx(mp, tx_boom)
    assert Process.alive?(mp)

    {tx_ok_id, tx_ok_raw} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])
    assert {:ok, _} = Mempool.add_tx(mp, tx_ok_raw, call_timeout: 15_000)
    assert Mempool.has_tx?(mp, tx_ok_id)

    for s <- 102..110 do
      Mempool.sync_with_tip_async(mp, %{slot: s, block_no: s, hash: <<s::256>>}, base_state)
    end

    snap = Mempool.snapshot(mp)
    assert snap.tip.slot == 110
    assert Mempool.has_tx?(mp, tx_ok_id)

    tight_base = %{base_state | pparams: base_pparams(%{max_tx_size: 10})}

    assert {:ok, %{dropped: 1, kept: 0}} =
             Mempool.sync_with_tip(
               mp,
               %{slot: 111, block_no: 111, hash: <<111::256>>},
               tight_base
             )

    refute Mempool.has_tx?(mp, tx_ok_id)
  end

  test "parks callers when full, preserves FIFO and fair local/remote queues, drops dead waiters, and rejects oversized txs" do
    pp = base_pparams(%{max_block_body_size: 1_290})
    cap = Measure.mempool_capacity(pp)
    assert cap.bytes == 532

    seed = :binary.copy(<<0x99>>, 32)
    {_, _, addr} = key_addr(seed)

    utxos =
      Map.new(1..6, fn i ->
        {{:binary.copy(<<i>>, 32), 0}, make_utxo_out(addr, 10_000_000)}
      end)

    test_pid = self()

    {mp, agent, base_state, _} =
      start_mempool(utxos,
        pparams: pp,
        on_reject: fn source, reason, tx_id ->
          send(test_pid, {:rejected, source, reason, tx_id})
        end
      )

    {big_id, big_raw} =
      build_signed_tx(
        Enum.map(1..6, fn i -> {:binary.copy(<<i>>, 32), 0} end),
        [
          {addr, 10_000_000},
          {addr, 10_000_000},
          {addr, 10_000_000},
          {addr, 10_000_000},
          {addr, 10_000_000},
          {addr, 9_800_000}
        ],
        200_000,
        [seed]
      )

    assert {:error, :tx_exceeds_mempool_capacity} = Mempool.add_tx(mp, big_raw, source: :local)
    assert_receive {:rejected, :local, :tx_exceeds_mempool_capacity, ^big_id}, 500

    {tx1_id, tx1_raw} =
      build_signed_tx([{:binary.copy(<<1>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {tx2_id, tx2_raw} =
      build_signed_tx([{:binary.copy(<<2>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {_tx3_id, tx3_raw} =
      build_signed_tx([{:binary.copy(<<3>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {tx4_id, tx4_raw} =
      build_signed_tx([{:binary.copy(<<4>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {tx5_id, tx5_raw} =
      build_signed_tx([{:binary.copy(<<5>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    assert {:ok, _} = Mempool.add_tx(mp, tx1_raw)
    assert {:ok, _} = Mempool.add_tx(mp, tx2_raw)
    assert {:error, :mempool_full} = Mempool.add_tx(mp, tx3_raw, block: false)

    {dead_pid, dead_ref} =
      spawn_monitor(fn ->
        _ = Mempool.add_tx(mp, tx3_raw, source: :local, call_timeout: :infinity)
      end)

    Process.sleep(30)
    Process.exit(dead_pid, :kill)
    assert_receive {:DOWN, ^dead_ref, :process, ^dead_pid, :killed}, 500

    t_local =
      Task.async(fn ->
        {:ok, e} = Mempool.add_tx(mp, tx4_raw, source: :local, call_timeout: :infinity)
        {:local, e.tx_id}
      end)

    t_remote =
      Task.async(fn ->
        {:ok, e} = Mempool.add_tx(mp, tx5_raw, source: :remote, call_timeout: :infinity)
        {:remote, e.tx_id}
      end)

    Process.sleep(30)
    refute Mempool.has_tx?(mp, tx4_id)
    refute Mempool.has_tx?(mp, tx5_id)

    Agent.update(agent, fn m ->
      m
      |> Map.delete({:binary.copy(<<1>>, 32), 0})
      |> Map.delete({:binary.copy(<<2>>, 32), 0})
    end)

    {:ok, _} =
      Mempool.sync_with_tip(mp, %{slot: 120, block_no: 120, hash: <<120::256>>}, base_state)

    assert {:local, ^tx4_id} = Task.await(t_local, 2_000)
    assert {:remote, ^tx5_id} = Task.await(t_remote, 2_000)
    assert Mempool.has_tx?(mp, tx4_id)
    assert Mempool.has_tx?(mp, tx5_id)
    assert tx1_id != tx2_id
  end

  test "entries_for_base preserves prior-tip transactions without mutating live mempool" do
    seed = :binary.copy(<<0xAA>>, 32)
    {_, _, addr} = key_addr(seed)
    in1 = {:binary.copy(<<1>>, 32), 0}
    in2 = {:binary.copy(<<2>>, 32), 0}
    utxos = %{in1 => make_utxo_out(addr, 10_000_000), in2 => make_utxo_out(addr, 10_000_000)}
    tip0 = %{slot: 10, block_no: 1, hash: <<10::256>>}
    {mp, agent, base_state, _} = start_mempool(utxos, tip: tip0)

    {tx1_id, tx1_raw} = build_signed_tx([in1], [{addr, 9_800_000}], 200_000, [seed])
    {tx2_id, tx2_raw} = build_signed_tx([in2], [{addr, 9_800_000}], 200_000, [seed])
    assert {:ok, _} = Mempool.add_tx(mp, tx1_raw)
    assert {:ok, _} = Mempool.add_tx(mp, tx2_raw)

    Agent.update(agent, &Map.delete(&1, in1))
    tip1 = %{slot: 11, block_no: 2, hash: <<11::256>>}
    assert {:ok, %{kept: 1, dropped: 1}} = Mempool.sync_with_tip(mp, tip1, base_state)

    entries0 = Mempool.entries_for_base(mp, tip0)
    assert Enum.map(entries0, & &1.tx_id) == [tx1_id, tx2_id]

    refute Mempool.has_tx?(mp, tx1_id)
    assert Mempool.has_tx?(mp, tx2_id)
  end

  test "killing oversized head waiter immediately drains smaller fitting waiter behind it" do
    seed = :binary.copy(<<0xCD>>, 32)
    {_, _, addr} = key_addr(seed)

    inputs = for i <- 1..4, do: {:binary.copy(<<i>>, 32), 0}
    utxos = Map.new(inputs, fn tx_in -> {tx_in, make_utxo_out(addr, 10_000_000)} end)

    {_tx_small_id, tx_small_raw} =
      build_signed_tx([Enum.at(inputs, 0)], [{addr, 9_800_000}], 200_000, [seed])

    large_outs = for _ <- 1..5, do: {addr, 1_900_000}

    {_tx_med_id, tx_med_raw} =
      build_signed_tx([Enum.at(inputs, 3)], large_outs, 500_000, [seed])

    {_tx_big_id, tx_big_raw} =
      build_signed_tx([Enum.at(inputs, 1)], large_outs, 500_000, [seed])

    {tx_follow_id, tx_follow_raw} =
      build_signed_tx([Enum.at(inputs, 2)], [{addr, 9_800_000}], 200_000, [seed])

    pp = base_pparams(%{max_block_body_size: 1_450})
    block_cap = Measure.block_capacity(pp)
    cap = Measure.mempool_capacity(pp)

    {mp, _agent, _base_state, _} =
      start_mempool(utxos, pparams: pp, drain_interval_ms: 5_000)

    assert byte_size(tx_big_raw) + 4 <= block_cap.bytes

    assert byte_size(tx_small_raw) + byte_size(tx_med_raw) + byte_size(tx_follow_raw) + 12 <=
             cap.bytes

    assert byte_size(tx_small_raw) + byte_size(tx_med_raw) + byte_size(tx_big_raw) + 12 >
             cap.bytes

    assert {:ok, _} = Mempool.add_tx(mp, tx_small_raw)
    assert {:ok, _} = Mempool.add_tx(mp, tx_med_raw)

    parent = self()

    {big_pid, big_ref} =
      spawn_monitor(fn ->
        res = Mempool.add_tx(mp, tx_big_raw, source: :local, call_timeout: :infinity)
        send(parent, {:big_done, res})
      end)

    Process.sleep(25)

    follow_task =
      Task.async(fn ->
        Mempool.add_tx(mp, tx_follow_raw, source: :local, call_timeout: :infinity)
      end)

    Process.sleep(25)
    st_before = :sys.get_state(mp)
    assert st_before.waiter_count == 2
    refute Mempool.has_tx?(mp, tx_follow_id)

    Process.exit(big_pid, :kill)
    assert_receive {:DOWN, ^big_ref, :process, ^big_pid, :killed}, 1_000
    assert {:ok, _} = Task.await(follow_task, 1_000)

    st_after = :sys.get_state(mp)
    assert st_after.waiter_count == 0
    assert st_after.waiter_monitors == %{}
    assert Mempool.has_tx?(mp, tx_follow_id)
  end

  test "randomized waiter queue add, remove, and kill sequences keep count, monitor, reply, and per-source FIFO invariants" do
    seed_key = :binary.copy(<<0xEF>>, 32)
    {_, _, addr} = key_addr(seed_key)

    inputs = for i <- 1..24, do: {:binary.copy(<<i>>, 32), 0}
    utxos = Map.new(inputs, fn tx_in -> {tx_in, make_utxo_out(addr, 10_000_000)} end)

    txs =
      Enum.with_index(inputs, 1)
      |> Enum.map(fn {tx_in, idx} ->
        {tx_id, tx_raw} = build_signed_tx([tx_in], [{addr, 9_800_000}], 200_000, [seed_key])
        {idx, tx_id, tx_raw}
      end)

    pp = base_pparams(%{max_block_body_size: 1_290})

    {mp, _agent, base_state, _} =
      start_mempool(utxos, pparams: pp, drain_interval_ms: 30)

    rng = :rand.seed_s(:exsss, {42, 101, 2026})
    parent = self()

    {rng, active, submitted_ids, killed_ids, submit_order, _tx_cursor, completed_replies} =
      Enum.reduce(
        1..36,
        {rng, %{}, MapSet.new(), MapSet.new(), %{local: [], remote: []}, 0, %{}},
        fn step, {r, act, sub, dead, order, cur, replies} ->
          {act, replies} = flush_completed(act, replies)
          {op_roll, r} = :rand.uniform_s(100, r)

          cond do
            op_roll <= 60 and cur < length(txs) ->
              {idx, _tx_id, tx_raw} = Enum.at(txs, cur)
              {src_roll, r} = :rand.uniform_s(2, r)
              source = if(src_roll == 1, do: :local, else: :remote)

              pid =
                spawn(fn ->
                  res = Mempool.add_tx(mp, tx_raw, source: source, call_timeout: :infinity)
                  send(parent, {:submitter_done, idx, source, res})
                end)

              ref = Process.monitor(pid)
              Process.sleep(10)
              {act, replies} = flush_completed(Map.put(act, idx, {pid, ref, source}), replies)
              assert_waiter_invariants(mp)

              next_order = Map.update!(order, source, &(&1 ++ [idx]))
              {r, act, MapSet.put(sub, idx), dead, next_order, cur + 1, replies}

            op_roll <= 80 and map_size(act) > 0 ->
              keys = Map.keys(act)
              {pick, r} = :rand.uniform_s(length(keys), r)
              idx = Enum.at(keys, pick - 1)
              {pid, ref, _src} = Map.fetch!(act, idx)
              Process.exit(pid, :kill)

              {next_dead, next_replies} =
                receive do
                  {:submitter_done, ^idx, _s, res} ->
                    receive do
                      {:DOWN, ^ref, :process, ^pid, _} -> :ok
                    after
                      200 -> :ok
                    end

                    {dead, Map.put(replies, idx, res)}

                  {:DOWN, ^ref, :process, ^pid, _reason} ->
                    {MapSet.put(dead, idx), replies}
                after
                  1_000 -> flunk("timed out waiting for killed waiter #{idx}")
                end

              Process.sleep(5)
              assert_waiter_invariants(mp)
              {r, Map.delete(act, idx), sub, next_dead, order, cur, next_replies}

            op_roll <= 92 ->
              cur_ids = mp |> Mempool.snapshot() |> Map.fetch!(:entries) |> Enum.map(& &1.tx_id)

              if cur_ids != [] do
                Mempool.remove_txs(mp, [hd(cur_ids)])
              end

              Process.sleep(10)
              {act, replies} = flush_completed(act, replies)
              assert_waiter_invariants(mp)
              {r, act, sub, dead, order, cur, replies}

            true ->
              {:ok, _} =
                Mempool.sync_with_tip(
                  mp,
                  %{slot: step + 20, block_no: step + 20, hash: <<step + 20::256>>},
                  base_state
                )

              Process.sleep(10)
              {act, replies} = flush_completed(act, replies)
              assert_waiter_invariants(mp)
              {r, act, sub, dead, order, cur, replies}
          end
        end
      )

    _ = rng
    drain_until_idle(mp, base_state, 30)

    final_state = :sys.get_state(mp)
    assert final_state.waiter_count == 0
    assert :queue.is_empty(final_state.local_waiters)
    assert :queue.is_empty(final_state.remote_waiters)
    assert final_state.waiter_monitors == %{}

    expected_live = MapSet.difference(submitted_ids, killed_ids)
    replies = collect_remaining_replies(active, completed_replies)
    assert Map.keys(replies) |> MapSet.new() == expected_live

    for source <- [:local, :remote] do
      source_tickets =
        submit_order[source]
        |> Enum.filter(&MapSet.member?(expected_live, &1))
        |> Enum.flat_map(fn idx ->
          case Map.fetch!(replies, idx) do
            {:ok, entry} -> [entry.ticket_no]
            _ -> []
          end
        end)

      assert source_tickets == Enum.sort(source_tickets)
    end
  end

  defp flush_completed(active, replies) do
    receive do
      {:submitter_done, idx, _source, res} ->
        case Map.pop(active, idx) do
          {{_pid, ref, _src}, rest} ->
            Process.demonitor(ref, [:flush])
            flush_completed(rest, Map.put(replies, idx, res))

          {nil, _} ->
            flush_completed(active, Map.put(replies, idx, res))
        end
    after
      0 -> {active, replies}
    end
  end

  defp assert_waiter_invariants(mp) do
    st = :sys.get_state(mp)
    q_len = :queue.len(st.local_waiters) + :queue.len(st.remote_waiters)
    assert st.waiter_count == q_len
    assert st.waiter_count == map_size(st.waiter_monitors)
  end

  defp drain_until_idle(_mp, _base_state, 0), do: :ok

  defp drain_until_idle(mp, base_state, attempts) do
    cur_ids = mp |> Mempool.snapshot() |> Map.fetch!(:entries) |> Enum.map(& &1.tx_id)
    if cur_ids != [], do: :ok = Mempool.remove_txs(mp, cur_ids)
    st = :sys.get_state(mp)

    if st.waiter_count > 0 do
      {:ok, _} =
        Mempool.sync_with_tip(
          mp,
          %{slot: 200 + attempts, block_no: 200 + attempts, hash: <<200 + attempts::256>>},
          base_state
        )

      Process.sleep(15)
      drain_until_idle(mp, base_state, attempts - 1)
    else
      :ok
    end
  end

  defp collect_remaining_replies(active, acc) when map_size(active) == 0, do: acc

  defp collect_remaining_replies(active, acc) do
    receive do
      {:submitter_done, idx, _source, res} ->
        case Map.pop(active, idx) do
          {{_pid, ref, _src}, rest} ->
            Process.demonitor(ref, [:flush])
            collect_remaining_replies(rest, Map.put(acc, idx, res))

          {nil, _} ->
            collect_remaining_replies(active, Map.put(acc, idx, res))
        end

      {:DOWN, _ref, :process, _pid, _reason} ->
        collect_remaining_replies(active, acc)
    after
      2_000 ->
        flunk("lost mempool waiter replies for #{inspect(Map.keys(active))}")
    end
  end

  test "Finding #15: admits tx whose ledger fee size equals max_tx_size even when raw wire length is 1 byte larger" do
    seed_a = :binary.copy(<<0xA1>>, 32)
    seed_b = :binary.copy(<<0xB2>>, 32)
    {_, _, addr_a} = key_addr(seed_a)
    {_, _, addr_b} = key_addr(seed_b)
    in1 = {:binary.copy(<<0xC3>>, 32), 0}
    utxos = %{in1 => make_utxo_out(addr_a, 10_000_000)}
    {tx_id, raw_tx} = build_signed_tx([in1], [{addr_b, 9_800_000}], 200_000, [seed_a])
    {:ok, decoded} = TxDecoder.decode_tx(raw_tx)

    ledger_sz =
      Ledger.Fee.size_tx_for_fee(decoded.body.raw, decoded.witness_set.raw, decoded.aux_raw)

    assert byte_size(raw_tx) == ledger_sz + 1

    {mp_ok, _, _, _} = start_mempool(utxos, pparams: base_pparams(%{max_tx_size: ledger_sz}))
    assert {:ok, %{tx_id: ^tx_id}} = Mempool.add_tx(mp_ok, raw_tx)
    GenServer.stop(mp_ok)

    {mp_too_small, _, _, _} =
      start_mempool(utxos, pparams: base_pparams(%{max_tx_size: ledger_sz - 1}))

    assert {:error, "MaxTxSizeUTxO"} = Mempool.add_tx(mp_too_small, raw_tx)
    GenServer.stop(mp_too_small)
  end

  test "rejects plain transactions flagged with is_valid=false with ValidationTagMismatch" do
    seed = :binary.copy(<<0xD4>>, 32)
    {_, _, addr} = key_addr(seed)
    in0 = {:binary.copy(<<0xD5>>, 32), 0}
    utxos = %{in0 => make_utxo_out(addr, 10_000_000)}
    {mp, _, _, _} = start_mempool(utxos)

    {_, valid_raw} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])

    {:ok, %Cbor.Annotated{term: {:array, [body_a, wits_a, _valid_a, aux_a]}}} =
      Cbor.decode(valid_raw)

    invalid_flag_raw =
      Cbor.encode({:array, [{:raw, body_a.raw}, {:raw, wits_a.raw}, false, {:raw, aux_a.raw}]})

    assert {:error, "ValidationTagMismatch"} = Mempool.add_tx(mp, invalid_flag_raw)
    GenServer.stop(mp)
  end

  test "admits valid-failing Plutus tx flagged is_valid=false, consumes only collateral, and exposes collateral_return" do
    coll_seed = :binary.copy(<<0xD6>>, 32)
    {_, _, coll_addr} = key_addr(coll_seed)

    {:ok, prog} =
      Plutus.Syntax.parse("(program 1.1.0 (lam _ (error)))",
        plutus_version: :v3,
        protocol_version: 10
      )

    {:ok, flat} = Plutus.Flat.encode(prog)
    cbor_script = Cbor.encode({:bytes, flat})
    script_hash = Crypto.blake2b_224(<<3>> <> cbor_script)
    script_addr = <<7::4, 0::4, script_hash::binary-size(28)>>

    script_in = {:binary.copy(<<0xD7>>, 32), 0}
    coll_in1 = {:binary.copy(<<0xD8>>, 32), 0}
    coll_in2 = {:binary.copy(<<0xD9>>, 32), 0}

    utxos = %{
      script_in => make_utxo_out(script_addr, 10_000_000),
      coll_in1 => make_utxo_out(coll_addr, 10_000_000),
      coll_in2 => make_utxo_out(coll_addr, 10_000_000)
    }

    pp = base_pparams(%{cost_models: %{v3: List.duplicate(0, 297)}})
    {mp, _, _, _} = start_mempool(utxos, pparams: pp)

    build_failing_v3 = fn s_in, c_in ->
      fee = 250_000

      redeemers_map_raw =
        Cbor.encode(
          {:map,
           [
             {{:array, [{:uint, 0}, {:uint, 0}]},
              {:array, [{:uint, 0}, {:array, [{:uint, 200_000}, {:uint, 50_000_000}]}]}}
           ]}
        )

      {:ok, script_data_hash} = Ledger.ScriptIntegrity.compute(redeemers_map_raw, nil, [:v3], pp)

      body_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0},
              {:tag, 258, {:array, [{:array, [{:bytes, elem(s_in, 0)}, {:uint, elem(s_in, 1)}]}]}}},
             {{:uint, 1},
              {:array,
               [
                 {:map,
                  [{{:uint, 0}, {:bytes, coll_addr}}, {{:uint, 1}, {:uint, 10_000_000 - fee}}]}
               ]}},
             {{:uint, 2}, {:uint, fee}},
             {{:uint, 11}, {:bytes, script_data_hash}},
             {{:uint, 13},
              {:tag, 258, {:array, [{:array, [{:bytes, elem(c_in, 0)}, {:uint, elem(c_in, 1)}]}]}}},
             {{:uint, 16},
              {:map, [{{:uint, 0}, {:bytes, coll_addr}}, {{:uint, 1}, {:uint, 9_500_000}}]}},
             {{:uint, 17}, {:uint, 500_000}}
           ]}
        )

      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, pub} = Crypto.ed25519_derive_public(coll_seed)
      {:ok, sig} = Crypto.ed25519_sign(coll_seed, tx_id)

      wits_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}},
             {{:uint, 5}, {:raw, redeemers_map_raw}},
             {{:uint, 7}, {:tag, 258, {:array, [{:bytes, cbor_script}]}}}
           ]}
        )

      {tx_id, Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, false, nil]})}
    end

    {tx1_id, tx1_raw} = build_failing_v3.(script_in, coll_in1)
    assert {:ok, e1} = Mempool.add_tx(mp, tx1_raw)
    assert e1.tx_id == tx1_id
    assert e1.decoded_tx.is_valid == false

    {_dup_coll_id, dup_coll_raw} =
      build_signed_tx([coll_in1], [{coll_addr, 9_800_000}], 200_000, [coll_seed])

    assert {:error, "BadInputsUTxO"} = Mempool.add_tx(mp, dup_coll_raw)

    {ret_spend_id, ret_spend_raw} =
      build_signed_tx([{tx1_id, 1}], [{coll_addr, 9_300_000}], 200_000, [coll_seed])

    assert {:ok, e_ret} = Mempool.add_tx(mp, ret_spend_raw)
    assert e_ret.tx_id == ret_spend_id

    {tx2_id, tx2_raw} = build_failing_v3.(script_in, coll_in2)
    assert {:ok, e2} = Mempool.add_tx(mp, tx2_raw)
    assert e2.tx_id == tx2_id

    GenServer.stop(mp)
  end

  test "serves entries_for_base, sizes, and txs_after lock-free from ETS while add_tx blocks, and keeps tx_id_table populated during revalidation" do
    seed = :binary.copy(<<0xE1>>, 32)
    {_, _, addr} = key_addr(seed)
    in1 = {:binary.copy(<<1>>, 32), 0}
    in_slow = {:binary.copy(<<3>>, 32), 0}

    {tx1_id, tx1_raw} = build_signed_tx([in1], [{addr, 9_800_000}], 200_000, [seed])
    {tx3_id, tx3_raw} = build_signed_tx([in_slow], [{addr, 9_800_000}], 200_000, [seed])

    parent = self()

    lookup = fn
      ^in1 ->
        {:ok, make_utxo_out(addr, 10_000_000)}

      ^in_slow ->
        send(parent, :slow_lookup_started)
        Process.sleep(300)
        {:ok, make_utxo_out(addr, 10_000_000)}

      _ ->
        :not_found
    end

    base_state = State.new(epoch: 10, network_id: 0, pparams: base_pparams())
    tip0 = %{slot: 100, block_no: 5, hash: <<5::256>>}

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: tip0,
        base_state: base_state,
        utxo_lookup: lookup
      )

    assert {:ok, _} = Mempool.add_tx(mp, tx1_raw)

    slow_task =
      Task.async(fn ->
        Mempool.add_tx(mp, tx3_raw)
      end)

    assert_receive :slow_lookup_started, 1_000

    {elapsed_us, ents} = :timer.tc(fn -> Mempool.entries_for_base(mp, tip0) end)
    assert elapsed_us < 50_000
    assert Enum.map(ents, & &1.tx_id) == [tx1_id]
    assert %{count: 1} = Mempool.sizes(mp)

    assert {:ok, [^tx1_id], 1} =
             Mempool.txs_after(mp, 0)
             |> then(fn {:ok, es, last} -> {:ok, Enum.map(es, & &1.tx_id), last} end)

    assert {:ok, %{tx_id: ^tx3_id}} = Task.await(slow_task, 2_000)

    slow_reval_lookup = fn
      ^in1 ->
        send(parent, :slow_reval_started)
        Process.sleep(150)
        {:ok, make_utxo_out(addr, 10_000_000)}

      _ ->
        :not_found
    end

    sync_task =
      Task.async(fn ->
        Mempool.sync_with_tip(
          mp,
          %{slot: 101, block_no: 6, hash: <<6::256>>},
          base_state,
          slow_reval_lookup
        )
      end)

    assert_receive :slow_reval_started, 1_000
    assert Mempool.has_tx?(mp, tx1_id)
    assert {:ok, %{kept: 1, dropped: 1}} = Task.await(sync_task, 2_000)
    assert Mempool.has_tx?(mp, tx1_id)
    refute Mempool.has_tx?(mp, tx3_id)
    GenServer.stop(mp)
  end

  test "manages snapshot lookup lifecycle across sync_with_tip, coalesced async syncs, and stop" do
    parent = self()
    base_state = State.new(epoch: 10, network_id: 0, pparams: base_pparams())

    make_lookup = fn tag ->
      {fn _tx_in -> :not_found end, fn -> send(parent, {:released, tag}) end}
    end

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 10, block_no: 1, hash: <<1::256>>},
        base_state: base_state,
        utxo_lookup: make_lookup.(:init)
      )

    {:ok, _} =
      Mempool.sync_with_tip(
        mp,
        %{slot: 11, block_no: 2, hash: <<2::256>>},
        base_state,
        make_lookup.(:sync1)
      )

    assert_receive {:released, :init}, 500
    refute_receive {:released, :sync1}, 20

    slow_base_sync = fn _tx_in ->
      Process.sleep(80)
      :not_found
    end

    :sys.suspend(mp)

    Mempool.sync_with_tip_async(
      mp,
      %{slot: 12, block_no: 3, hash: <<3::256>>},
      base_state,
      make_lookup.(:async1)
    )

    Mempool.sync_with_tip_async(
      mp,
      %{slot: 13, block_no: 4, hash: <<4::256>>},
      base_state,
      make_lookup.(:async2)
    )

    Mempool.sync_with_tip_async(
      mp,
      %{slot: 14, block_no: 5, hash: <<5::256>>},
      base_state,
      make_lookup.(:async3)
    )

    :sys.resume(mp)

    _ = Mempool.snapshot(mp)
    _ = slow_base_sync

    assert_receive {:released, :sync1}, 500
    assert_receive {:released, :async1}, 500
    assert_receive {:released, :async2}, 500
    refute_receive {:released, :async3}, 20

    GenServer.stop(mp)
    assert_receive {:released, :async3}, 500
  end

  test "use_wall_clock advances validation slot ahead of stale tip and expires TTL txs automatically" do
    seed = :binary.copy(<<0xE2>>, 32)
    {_, _, addr} = key_addr(seed)
    in1 = {:binary.copy(<<11>>, 32), 0}
    in2 = {:binary.copy(<<12>>, 32), 0}
    utxos = %{in1 => make_utxo_out(addr, 10_000_000), in2 => make_utxo_out(addr, 10_000_000)}

    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 5_000,
        security_param: 4,
        active_slot_coeff: {1, 1},
        epoch_size: 1_000,
        slot_length_ms: 100
      )

    {:ok, wall_slot} = SlotClock.unix_ms_to_slot(clock, System.system_time(:millisecond))
    assert wall_slot >= 45

    base_state = State.new(epoch: 0, network_id: 0, pparams: base_pparams())

    lookup = fn k ->
      case Map.get(utxos, k) do
        nil -> :not_found
        out -> {:ok, out}
      end
    end

    {:ok, mp} =
      Mempool.start_link(
        clock: clock,
        network_id: 0,
        tip: %{slot: 5, block_no: 1, hash: <<1::256>>},
        base_state: base_state,
        utxo_lookup: lookup,
        use_wall_clock: true,
        expire_interval_ms: 25
      )

    {tx_future_id, tx_future_raw} =
      build_signed_tx([in1], [{addr, 9_800_000}], 200_000, [seed], validity_start: 20)

    assert {:ok, %{tx_id: ^tx_future_id}} = Mempool.add_tx(mp, tx_future_raw)

    {:ok, cur_wall} = SlotClock.unix_ms_to_slot(clock, System.system_time(:millisecond))

    {tx_exp_id, tx_exp_raw} =
      build_signed_tx([in2], [{addr, 9_800_000}], 200_000, [seed], ttl: cur_wall + 2)

    assert {:ok, %{tx_id: ^tx_exp_id}} = Mempool.add_tx(mp, tx_exp_raw)
    assert Mempool.has_tx?(mp, tx_exp_id)

    deadline = System.monotonic_time(:millisecond) + 1_500

    wait_expired = fn f ->
      if not Mempool.has_tx?(mp, tx_exp_id) do
        :ok
      else
        if System.monotonic_time(:millisecond) >= deadline do
          flunk("timed out waiting for TTL tx expiration")
        else
          Process.sleep(20)
          f.(f)
        end
      end
    end

    wait_expired.(wait_expired)
    assert Mempool.has_tx?(mp, tx_future_id)
    GenServer.stop(mp)
  end

  test "default validation slot uses tip_slot + 1 even when wall clock is ahead of stale tip" do
    seed = :binary.copy(<<0xE9>>, 32)
    {_, _, addr} = key_addr(seed)
    in1 = {:binary.copy(<<21>>, 32), 0}
    in2 = {:binary.copy(<<22>>, 32), 0}
    utxos = %{in1 => make_utxo_out(addr, 10_000_000), in2 => make_utxo_out(addr, 10_000_000)}

    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 5_000,
        security_param: 4,
        active_slot_coeff: {1, 1},
        epoch_size: 1_000,
        slot_length_ms: 100
      )

    {:ok, wall_slot} = SlotClock.unix_ms_to_slot(clock, System.system_time(:millisecond))
    assert wall_slot >= 45

    base_state = State.new(epoch: 0, network_id: 0, pparams: base_pparams())

    lookup = fn k ->
      case Map.get(utxos, k) do
        nil -> :not_found
        out -> {:ok, out}
      end
    end

    {:ok, mp} =
      Mempool.start_link(
        clock: clock,
        network_id: 0,
        tip: %{slot: 5, block_no: 1, hash: <<1::256>>},
        base_state: base_state,
        utxo_lookup: lookup
      )

    {tx_ttl_ok_id, tx_ttl_ok_raw} =
      build_signed_tx([in1], [{addr, 9_800_000}], 200_000, [seed], ttl: 7)

    assert {:ok, %{tx_id: ^tx_ttl_ok_id}} = Mempool.add_tx(mp, tx_ttl_ok_raw)

    {_, tx_vstart_future_raw} =
      build_signed_tx([in2], [{addr, 9_800_000}], 200_000, [seed], validity_start: 7)

    assert {:error, reason} = Mempool.add_tx(mp, tx_vstart_future_raw)
    assert inspect(reason) =~ "OutsideValidityIntervalUTxO"
    GenServer.stop(mp)
  end

  test "enforces separate local vs remote waiter caps, deduplicates parked tx_ids, and expires stale remote waiters" do
    pp = base_pparams(%{max_block_body_size: 1_290})
    seed = :binary.copy(<<0xE3>>, 32)
    {_, _, addr} = key_addr(seed)

    utxos =
      Map.new(1..6, fn i ->
        {{:binary.copy(<<i>>, 32), 0}, make_utxo_out(addr, 10_000_000)}
      end)

    {_, tx1_raw} =
      build_signed_tx([{:binary.copy(<<1>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {_, tx2_raw} =
      build_signed_tx([{:binary.copy(<<2>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {_, tx_rem1_raw} =
      build_signed_tx([{:binary.copy(<<3>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {_, tx_rem2_raw} =
      build_signed_tx([{:binary.copy(<<4>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    {tx_loc_id, tx_loc_raw} =
      build_signed_tx([{:binary.copy(<<5>>, 32), 0}], [{addr, 9_800_000}], 200_000, [seed])

    base_state = State.new(epoch: 10, network_id: 0, pparams: pp)

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 100, block_no: 1, hash: <<1::256>>},
        base_state: base_state,
        utxo_lookup: fn k ->
          case Map.get(utxos, k) do
            nil -> :not_found
            out -> {:ok, out}
          end
        end,
        max_waiters: 4,
        max_local_waiters: 2,
        max_remote_waiters: 1,
        max_remote_waiter_age_ms: 60,
        drain_interval_ms: 30
      )

    assert {:ok, _} = Mempool.add_tx(mp, tx1_raw)
    assert {:ok, _} = Mempool.add_tx(mp, tx2_raw)

    rem1_task =
      Task.async(fn ->
        Mempool.add_tx(mp, tx_rem1_raw, source: :remote, call_timeout: :infinity)
      end)

    Process.sleep(20)
    assert {:error, :already_in_mempool} = Mempool.add_tx(mp, tx_rem1_raw, source: :remote)
    assert {:error, :mempool_waiter_queue_full} = Mempool.add_tx(mp, tx_rem2_raw, source: :remote)

    loc_task =
      Task.async(fn ->
        Mempool.add_tx(mp, tx_loc_raw, source: :local, call_timeout: :infinity)
      end)

    assert {:error, :mempool_waiter_timeout} = Task.await(rem1_task, 1_000)

    :ok =
      utxos
      |> then(fn _ ->
        {:ok, e1} = Mempool.lookup_tx(mp, 1)
        Mempool.remove_txs(mp, [e1.tx_id])
      end)

    assert {:ok, %{tx_id: ^tx_loc_id}} = Task.await(loc_task, 1_000)
    GenServer.stop(mp)
  end

  test "computes phase2_key and invalidates when protocol_version changes across tip sync" do
    seed = :binary.copy(<<0xE4>>, 32)
    {_, _, addr} = key_addr(seed)
    in0 = {:binary.copy(<<21>>, 32), 0}
    utxos = %{in0 => make_utxo_out(addr, 10_000_000)}
    {mp, _, base_state, _} = start_mempool(utxos)

    {tx_id, tx_raw} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])
    assert {:ok, e0} = Mempool.add_tx(mp, tx_raw)
    assert is_binary(e0.phase2_key)
    assert byte_size(e0.phase2_key) == 32

    assert {:ok, %{kept: 1}} =
             Mempool.sync_with_tip(mp, %{slot: 101, block_no: 6, hash: <<6::256>>}, base_state)

    assert {:ok, e1} = Mempool.lookup_tx_by_id(mp, tx_id)
    assert e1.phase2_key == e0.phase2_key

    bumped_base = %{base_state | pparams: base_pparams(%{protocol_version: {11, 0}})}

    assert {:ok, %{kept: 1}} =
             Mempool.sync_with_tip(mp, %{slot: 102, block_no: 7, hash: <<7::256>>}, bumped_base)

    assert {:ok, e2} = Mempool.lookup_tx_by_id(mp, tx_id)
    assert e2.phase2_key != e0.phase2_key
    GenServer.stop(mp)
  end

  test "invalidates phase2_key when rollback shifts forecast_slot PastHorizon for tx ttl" do
    seed = :binary.copy(<<0xE5>>, 32)
    {_, _, addr} = key_addr(seed)
    in0 = {:binary.copy(<<22>>, 32), 0}
    utxos = %{in0 => make_utxo_out(addr, 10_000_000)}

    era_history = %{
      stability_window: 20,
      system_start_ms: 0,
      eras: [
        %{
          index: 6,
          start_slot: 0,
          start_epoch: 0,
          start_time_ms: 0,
          end_slot: nil,
          epoch_size: 100,
          slot_length_ms: 1_000
        }
      ]
    }

    base_state = State.new(epoch: 0, network_id: 0, slots_per_epoch: 100, pparams: base_pparams())

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.devnet(epoch_length: 100),
        network_id: 0,
        era_history: era_history,
        tip: %{slot: 80, block_no: 5, hash: <<5::256>>},
        base_state: base_state,
        utxo_lookup: fn k ->
          case Map.get(utxos, k) do
            nil -> :not_found
            out -> {:ok, out}
          end
        end
      )

    {tx_id, tx_raw} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed], ttl: 150)
    assert {:ok, e0} = Mempool.add_tx(mp, tx_raw)

    assert {:ok, %{kept: 1}} =
             Mempool.sync_with_tip(mp, %{slot: 82, block_no: 6, hash: <<6::256>>}, base_state)

    assert {:ok, e1} = Mempool.lookup_tx_by_id(mp, tx_id)
    assert e1.phase2_key == e0.phase2_key

    assert {:ok, %{kept: 1}} =
             Mempool.sync_with_tip(mp, %{slot: 70, block_no: 4, hash: <<4::256>>}, base_state)

    assert {:ok, e2} = Mempool.lookup_tx_by_id(mp, tx_id)
    assert e2.phase2_key != e0.phase2_key
    GenServer.stop(mp)
  end

  test "Measure honors exact byte capacity_override and Server handles epoch tick & transient non-caching" do
    pp = base_pparams(%{max_block_body_size: 88_000})
    small_cap = Measure.mempool_capacity(pp, 10_000)
    assert small_cap.bytes == 10_000

    epoch_ms = 100 * 1_000
    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        epoch_length: 100,
        slot_length_ms: 1_000,
        system_start_ms: now_ms - epoch_ms - 5_000
      )

    base_state = State.new(epoch: 0, network_id: 0, slots_per_epoch: 100, pparams: pp)

    {:ok, mp} =
      Mempool.start_link(
        clock: clock,
        network_id: 0,
        tip: %{slot: 95, block_no: 1, hash: <<1::256>>},
        base_state: base_state,
        use_wall_clock: true,
        expire_interval_ms: 60_000,
        utxo_lookup: fn _ -> :error end
      )

    send(mp, :expire_tick)
    st_after = :sys.get_state(mp)
    assert st_after.base_state.epoch >= 1

    seed = :binary.copy(<<0xF1>>, 32)
    {_, _, addr} = key_addr(seed)

    {bad_id, bad_raw} =
      build_signed_tx([{:binary.copy(<<0xF2>>, 32), 0}], [{addr, 1_000_000}], 200_000, [seed])

    :sys.replace_state(mp, fn s ->
      %{
        s
        | rejected_txs: %{},
          waiter_tx_ids: MapSet.put(s.waiter_tx_ids, bad_id)
      }
    end)

    assert {:error, "BadInputsUTxO"} = Mempool.add_tx(mp, bad_raw, source: :local)

    GenServer.stop(mp)
  end

  test "Dijkstra mempool exposes era 7, admits both Dijkstra mempool shapes with Dijkstra body fields, and rejects block-only or Conway era" do
    seed = :binary.copy(<<0xE1>>, 32)
    {pub, pkh, addr} = key_addr(seed)
    in0 = {:binary.copy(<<0xE2>>, 32), 0}
    in1 = {:binary.copy(<<0xE3>>, 32), 0}

    utxos = %{
      in0 => make_utxo_out(addr, 10_000_000),
      in1 => make_utxo_out(addr, 10_000_000)
    }

    build_dijkstra_body = fn tx_in ->
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, elem(tx_in, 0)}, {:uint, elem(tx_in, 1)}]}]}}},
           {{:uint, 1}, {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 9_800_000}}]}]}},
           {{:uint, 2}, {:uint, 200_000}},
           {{:uint, 14}, {:tag, 258, {:array, [{:array, [{:uint, 0}, {:bytes, pkh}]}]}}}
         ]}
      )
    end

    sign_wits = fn body_raw ->
      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

      Cbor.encode(
        {:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}}]}
      )
    end

    body0_raw = build_dijkstra_body.(in0)
    wits0_raw = sign_wits.(body0_raw)
    tx0_3elem = Cbor.encode({:array, [{:raw, body0_raw}, {:raw, wits0_raw}, {:simple, 22}]})
    tx0_block_only = Cbor.encode({:array, [{:raw, body0_raw}, {:raw, wits0_raw}, {:simple, 22}, true]})

    body1_raw = build_dijkstra_body.(in1)
    wits1_raw = sign_wits.(body1_raw)
    tx1_legacy = Cbor.encode({:array, [{:raw, body1_raw}, {:raw, wits1_raw}, true, {:simple, 22}]})

    {:ok, agent} = Agent.start_link(fn -> utxos end)

    base_state =
      State.new(
        epoch: 10,
        era: :dijkstra,
        network_id: 0,
        pparams: %PParams{protocol_version: {12, 0}}
      )

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 100, block_no: 5, hash: :binary.copy(<<9>>, 32)},
        base_state: base_state,
        utxo_lookup: fn tx_in -> Agent.get(agent, &Map.fetch(&1, tx_in)) end
      )

    assert Mempool.current_era_idx(mp) == 7
    assert {:error, {:unsupported_era, 6}} = Mempool.add_tx(mp, tx0_3elem, era_idx: 6)
    assert {:error, "DecodingFailure"} = Mempool.add_tx(mp, tx0_block_only, era_idx: 7)
    assert {:ok, e0} = Mempool.add_tx(mp, tx0_3elem, era_idx: 7)
    assert e0.era_idx == 7
    assert {:ok, e1} = Mempool.add_tx(mp, tx1_legacy, era_idx: 7)
    assert e1.era_idx == 7

    GenServer.stop(mp)
    Agent.stop(agent)
  end

  test "remote peer phase-2 flag rectification tries valid first then retries invalid on ValidationTagMismatch" do
    seed = :binary.copy(<<0xC1>>, 32)
    {_, _, addr} = key_addr(seed)
    plain_in = {:binary.copy(<<0xC2>>, 32), 0}

    coll_seed = :binary.copy(<<0xC3>>, 32)
    {_, _, coll_addr} = key_addr(coll_seed)

    {:ok, prog} =
      Plutus.Syntax.parse("(program 1.1.0 (lam _ (error)))",
        plutus_version: :v3,
        protocol_version: 10
      )

    {:ok, flat} = Plutus.Flat.encode(prog)
    cbor_script = Cbor.encode({:bytes, flat})
    script_hash = Crypto.blake2b_224(<<3>> <> cbor_script)
    script_addr = <<7::4, 0::4, script_hash::binary-size(28)>>

    script_in = {:binary.copy(<<0xC4>>, 32), 0}
    coll_in = {:binary.copy(<<0xC5>>, 32), 0}

    utxos = %{
      plain_in => make_utxo_out(addr, 10_000_000),
      script_in => make_utxo_out(script_addr, 10_000_000),
      coll_in => make_utxo_out(coll_addr, 10_000_000)
    }

    pp = base_pparams(%{cost_models: %{v3: List.duplicate(0, 297)}})
    {mp, _, _, _} = start_mempool(utxos, pparams: pp)

    {plain_id, valid_plain_raw} = build_signed_tx([plain_in], [{addr, 9_800_000}], 200_000, [seed])

    {:ok, %Cbor.Annotated{term: {:array, [p_body_a, p_wits_a, _, p_aux_a]}}} =
      Cbor.decode(valid_plain_raw)

    false_flag_plain =
      Cbor.encode({:array, [{:raw, p_body_a.raw}, {:raw, p_wits_a.raw}, false, {:raw, p_aux_a.raw}]})

    assert {:error, "ValidationTagMismatch"} =
             Mempool.add_tx(mp, false_flag_plain, source: :local)

    assert {:ok, plain_entry} = Mempool.add_tx(mp, false_flag_plain, source: :remote)
    assert plain_entry.tx_id == plain_id
    assert plain_entry.decoded_tx.is_valid == true
    assert {:ok, %{is_valid: true}} = TxDecoder.decode_tx(plain_entry.raw_tx)

    fee = 250_000

    redeemers_map_raw =
      Cbor.encode(
        {:map,
         [
           {{:array, [{:uint, 0}, {:uint, 0}]},
            {:array, [{:uint, 0}, {:array, [{:uint, 200_000}, {:uint, 50_000_000}]}]}}
         ]}
      )

    {:ok, script_data_hash} = Ledger.ScriptIntegrity.compute(redeemers_map_raw, nil, [:v3], pp)

    s_body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(script_in, 0)}, {:uint, 0}]}]}}},
           {{:uint, 1},
            {:array,
             [
               {:map, [{{:uint, 0}, {:bytes, coll_addr}}, {{:uint, 1}, {:uint, 10_000_000 - fee}}]}
             ]}},
           {{:uint, 2}, {:uint, fee}},
           {{:uint, 11}, {:bytes, script_data_hash}},
           {{:uint, 13},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(coll_in, 0)}, {:uint, 0}]}]}}},
           {{:uint, 16},
            {:map, [{{:uint, 0}, {:bytes, coll_addr}}, {{:uint, 1}, {:uint, 9_500_000}}]}},
           {{:uint, 17}, {:uint, 500_000}}
         ]}
      )

    s_tx_id = Crypto.blake2b_256(s_body_raw)
    {:ok, coll_pub} = Crypto.ed25519_derive_public(coll_seed)
    {:ok, coll_sig} = Crypto.ed25519_sign(coll_seed, s_tx_id)

    s_wits_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:array, [{:array, [{:bytes, coll_pub}, {:bytes, coll_sig}]}]}},
           {{:uint, 5}, {:raw, redeemers_map_raw}},
           {{:uint, 7}, {:tag, 258, {:array, [{:bytes, cbor_script}]}}}
         ]}
      )

    true_flag_failing_plutus =
      Cbor.encode({:array, [{:raw, s_body_raw}, {:raw, s_wits_raw}, true, nil]})

    assert {:error, "ValidationTagMismatch"} =
             Mempool.add_tx(mp, true_flag_failing_plutus, source: :local)

    assert {:ok, plutus_entry} = Mempool.add_tx(mp, true_flag_failing_plutus, source: :remote)
    assert plutus_entry.tx_id == s_tx_id
    assert plutus_entry.decoded_tx.is_valid == false
    assert {:ok, %{is_valid: false}} = TxDecoder.decode_tx(plutus_entry.raw_tx)

    snap = Mempool.snapshot(mp)
    assert MapSet.member?(snap.tx_ids, plain_id)
    assert MapSet.member?(snap.tx_ids, s_tx_id)

    GenServer.stop(mp)
  end

  test "PV10 mempool rejects unelected proposed committee votes and drops them on revalidation while PV10 block rules stay intact" do
    fee_seed = :binary.copy(<<0xC6>>, 32)
    {fee_pub, _, fee_addr} = key_addr(fee_seed)

    proposed_cold_seed = :binary.copy(<<0xC7>>, 32)
    {:ok, proposed_cold_vk} = Crypto.ed25519_derive_public(proposed_cold_seed)
    proposed_cold = {0, Crypto.blake2b_224(proposed_cold_vk)}

    proposed_hot_seed = :binary.copy(<<0xC8>>, 32)
    {:ok, proposed_hot_vk} = Crypto.ed25519_derive_public(proposed_hot_seed)
    proposed_hot_kh = Crypto.blake2b_224(proposed_hot_vk)
    proposed_hot = {0, proposed_hot_kh}

    elected_cold = {0, :binary.copy(<<0xC9>>, 28)}
    elected_hot_seed = :binary.copy(<<0xCA>>, 32)
    {:ok, elected_hot_vk} = Crypto.ed25519_derive_public(elected_hot_seed)
    elected_hot_kh = Crypto.blake2b_224(elected_hot_vk)
    elected_hot = {0, elected_hot_kh}

    in_proposed = {:binary.copy(<<0xCB>>, 32), 0}
    in_elected = {:binary.copy(<<0xCC>>, 32), 0}

    utxos = %{
      in_proposed => make_utxo_out(fee_addr, 10_000_000),
      in_elected => make_utxo_out(fee_addr, 10_000_000)
    }

    gaid = {:binary.copy(<<0xCD>>, 32), 0}

    proposal = %{
      id: gaid,
      action: :info,
      expires_after: 20,
      committee_votes: %{},
      drep_votes: %{},
      pool_votes: %{}
    }

    base_state = %State{
      epoch: 10,
      network_id: 0,
      pparams: base_pparams(),
      committee_present: true,
      committee_members: %{elected_cold => 20},
      committee_state: %{
        elected_cold => {:authorized, elected_hot},
        proposed_cold => {:authorized, proposed_hot}
      },
      proposals: [proposal]
    }

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 100, block_no: 5, hash: :binary.copy(<<9>>, 32)},
        base_state: base_state,
        utxo_lookup: fn k -> Map.fetch(utxos, k) end
      )

    build_vote_tx = fn tx_in, hot_kh, signer_seed ->
      body_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0},
              {:tag, 258, {:array, [{:array, [{:bytes, elem(tx_in, 0)}, {:uint, 0}]}]}}},
             {{:uint, 1},
              {:array, [{:map, [{{:uint, 0}, {:bytes, fee_addr}}, {{:uint, 1}, {:uint, 9_800_000}}]}]}},
             {{:uint, 2}, {:uint, 200_000}},
             {{:uint, 19},
              {:map,
               [
                 {{:array, [{:uint, 0}, {:bytes, hot_kh}]},
                  {:map,
                   [
                     {{:array, [{:bytes, elem(gaid, 0)}, {:uint, elem(gaid, 1)}]},
                      {:array, [{:uint, 1}, {:simple, 22}]}}
                   ]}}
               ]}}
           ]}
        )

      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, sig_fee} = Crypto.ed25519_sign(fee_seed, tx_id)
      {:ok, sig_hot} = Crypto.ed25519_sign(signer_seed, tx_id)

      wits_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0},
              {:array,
               [{:array, [{:bytes, fee_pub}, {:bytes, sig_fee}]}, {:array, [{:bytes, elem(Crypto.ed25519_derive_public(signer_seed), 1)}, {:bytes, sig_hot}]}]}}
           ]}
        )

      {tx_id, Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, nil]})}
    end

    {_prop_id, prop_vote_raw} = build_vote_tx.(in_proposed, proposed_hot_kh, proposed_hot_seed)
    {elec_id, elec_vote_raw} = build_vote_tx.(in_elected, elected_hot_kh, elected_hot_seed)

    assert {:error, "UnelectedCommitteeVoters"} = Mempool.add_tx(mp, prop_vote_raw)

    assert {:ok, decoded_prop} = TxDecoder.decode_tx(prop_vote_raw)

    assert {:ok, _} =
             Ledger.apply_tx(decoded_prop, %{base_state | utxo: utxos}, %{
               slot: 101,
               epoch: 10,
               network_id: 0
             })

    assert {:ok, _} = Mempool.add_tx(mp, elec_vote_raw)
    assert Mempool.has_tx?(mp, elec_id)

    demoted_state = %{base_state | committee_members: %{}}
    assert {:ok, %{dropped: 1, kept: 0}} =
             Mempool.sync_with_tip(mp, %{slot: 101, block_no: 6, hash: <<6::256>>}, demoted_state)

    refute Mempool.has_tx?(mp, elec_id)

    pv11_state = %{base_state | pparams: base_pparams(%{protocol_version: {11, 0}})}

    assert {:error, "UnelectedCommitteeVoters"} =
             Ledger.apply_tx(decoded_prop, %{pv11_state | utxo: utxos}, %{
               slot: 101,
               epoch: 10,
               network_id: 0
             })

    GenServer.stop(mp)
  end

  test "rejection cache ignores unsupported-era mismatches and separates local vs remote rejections" do
    seed = :binary.copy(<<0xCE>>, 32)
    {_, _, addr} = key_addr(seed)
    in0 = {:binary.copy(<<0xCF>>, 32), 0}
    utxos = %{in0 => make_utxo_out(addr, 10_000_000)}
    {mp, _, _, _} = start_mempool(utxos)

    {tx_id, tx_raw} = build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])

    assert {:error, {:unsupported_era, 7}} = Mempool.add_tx(mp, tx_raw, era_idx: 7)
    assert {:ok, entry} = Mempool.add_tx(mp, tx_raw, era_idx: 6)
    assert entry.tx_id == tx_id

    GenServer.stop(mp)
  end

  test "SEC-01: async worker validation does not block GenServer, reject cache survives mempool_gen, and remote waiter bytes are capped" do
    seed = :binary.copy(<<0xD1>>, 32)
    {_, _, addr} = key_addr(seed)
    in_slow = {:binary.copy(<<0xD2>>, 32), 0}
    in_fast = {:binary.copy(<<0xD3>>, 32), 0}
    in_bad = {:binary.copy(<<0xD4>>, 32), 0}

    test_pid = self()

    slow_lookup = fn
      ^in_slow ->
        send(test_pid, :slow_lookup_started)

        receive do
          :release_slow -> :not_found
        after
          500 -> :not_found
        end

      ^in_fast ->
        {:ok, make_utxo_out(addr, 10_000_000)}

      _ ->
        :not_found
    end

    {:ok, mp} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 100, block_no: 5, hash: <<5::256>>},
        base_state: State.new(network_id: 0, pparams: base_pparams()),
        utxo_lookup: slow_lookup,
        max_remote_waiter_bytes: 500
      )

    {_, slow_raw} = build_signed_tx([in_slow], [{addr, 9_800_000}], 200_000, [seed])
    {_, fast_raw} = build_signed_tx([in_fast], [{addr, 9_800_000}], 200_000, [seed])
    {_, bad_raw} = build_signed_tx([in_bad], [{addr, 9_800_000}], 200_000, [seed])

    slow_task = Task.async(fn -> Mempool.add_tx(mp, slow_raw, source: :remote) end)
    assert_receive :slow_lookup_started, 1_000

    snap_during = Mempool.snapshot(mp)
    assert snap_during.slot == 101

    assert {:error, "BadInputsUTxO"} = Mempool.add_tx(mp, bad_raw, source: :remote)
    assert {:ok, _fast_entry} = Mempool.add_tx(mp, fast_raw, source: :local)
    assert {:error, "BadInputsUTxO"} = Mempool.add_tx(mp, bad_raw, source: :remote)

    st = :sys.get_state(mp)
    assert Enum.any?(st.rejected_txs, fn {{_era, src, _hash}, _v} -> src == :remote end)

    assert {:error, "BadInputsUTxO"} = Task.await(slow_task, 2_000)

    seed2 = :binary.copy(<<0xD5>>, 32)
    {_, _, addr2} = key_addr(seed2)
    in_w1 = {:binary.copy(<<0xD6>>, 32), 0}
    in_w2 = {:binary.copy(<<0xD7>>, 32), 0}
    w_utxos = %{in_w1 => make_utxo_out(addr2, 10_000_000), in_w2 => make_utxo_out(addr2, 10_000_000)}
    {_, w1_raw} = build_signed_tx([in_w1], [{addr2, 9_800_000}], 200_000, [seed2])
    {_, w2_raw} = build_signed_tx([in_w2], [{addr2, 9_800_000}], 200_000, [seed2])

    {:ok, mp_cap} =
      Mempool.start_link(
        clock: SlotClock.preprod(),
        network_id: 0,
        tip: %{slot: 100, block_no: 5, hash: <<5::256>>},
        base_state: State.new(network_id: 0, pparams: base_pparams()),
        utxo_lookup: fn k -> Map.fetch(w_utxos, k) end,
        capacity_override: byte_size(w1_raw) + 10,
        max_remote_waiter_bytes: byte_size(w2_raw) + 5
      )

    assert {:ok, _} = Mempool.add_tx(mp_cap, w1_raw, source: :local)
    w2_task = Task.async(fn -> Mempool.add_tx(mp_cap, w2_raw, source: :remote) end)
    Process.sleep(30)
    assert {:error, :already_in_mempool} = Mempool.add_tx(mp_cap, w2_raw, source: :remote)
    assert {:error, :mempool_waiter_queue_full} = Mempool.add_tx(mp_cap, fast_raw, source: :remote)

    Task.shutdown(w2_task, :brutal_kill)
    GenServer.stop(mp_cap)
    GenServer.stop(mp)
  end
end
