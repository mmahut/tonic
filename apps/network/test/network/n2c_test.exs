defmodule Network.N2CTest do
  use ExUnit.Case, async: true

  alias Network.Mux.{Framer, SDU}

  alias Network.Protocol.{
    ChainSync,
    HandshakeN2C,
    LocalTxSubmissionServer
  }

  defmodule MockN2CStateProvider do
    def acquire_state(_arg, :volatile_tip), do: {:ok, :snap_v}
    def acquire_state(_arg, :immutable_tip), do: {:ok, :snap_i}
    def acquire_state(_arg, {:point, :origin}), do: {:ok, :snap_origin}
    def acquire_state(%{known_point: pt}, {:point, pt}), do: {:ok, :snap_pt}
    def acquire_state(_arg, {:point, {slot, _}}) when slot < 100, do: {:error, :point_too_old}
    def acquire_state(_arg, {:point, _}), do: {:error, :point_not_on_chain}
    def release_state(_arg, _handle), do: :ok

    def query_state(cfg, _handle, :get_system_start), do: {:ok, cfg.system_start_ms}
    def query_state(cfg, _handle, :get_chain_block_no), do: {:ok, cfg.tip.block_no}
    def query_state(cfg, _handle, :get_chain_point), do: {:ok, cfg.tip.point}

    def query_state(cfg, _handle, :get_interpreter) do
      {:ok, %{eras: cfg.eras, stability_window: 129_600}}
    end

    def query_state(_cfg, _handle, :get_current_era), do: {:ok, 6}
    def query_state(cfg, _handle, {:shelley, :get_ledger_tip}), do: {:ok, cfg.tip.point}
    def query_state(cfg, _handle, {:shelley, :get_epoch_no}), do: {:ok, cfg.epoch}
    def query_state(cfg, _handle, {:shelley, :get_current_pparams}), do: {:ok, cfg.pparams}
    def query_state(cfg, _handle, {:shelley, :get_genesis_config}), do: {:ok, cfg.genesis}

    def query_state(cfg, _handle, {:shelley, {:get_utxo_by_tx_in, ins}}) do
      {:ok, Map.take(cfg.utxos, ins)}
    end

    def query_state(cfg, _handle, {:shelley, :get_utxo_whole}), do: {:ok, cfg.utxos}

    def query_state(_cfg, _handle, {:shelley, :get_account_state}) do
      {:ok, %{treasury: 123_456, reserves: 789_012}}
    end
  end

  defmodule MockN2CMempoolProvider do
    use GenServer

    def start_link(opts \\ []), do: GenServer.start_link(__MODULE__, opts)
    def slot(pid), do: GenServer.call(pid, :slot)
    def set_slot(pid, slot), do: GenServer.call(pid, {:set_slot, slot})
    def add_tx(pid, raw_tx, opts \\ []), do: GenServer.call(pid, {:add_tx, raw_tx, opts})
    def snapshot(pid), do: GenServer.call(pid, :snapshot)
    def subscribe(pid, sub), do: GenServer.call(pid, {:subscribe, sub})
    def unsubscribe(pid, sub), do: GenServer.call(pid, {:unsubscribe, sub})

    @impl true
    def init(opts) do
      {:ok,
       %{
         slot: Keyword.get(opts, :slot, 141_214_604),
         entries: [],
         by_id: %{},
         last_ticket: 0,
         subscribers: MapSet.new()
       }}
    end

    @impl true
    def handle_call(:slot, _from, state), do: {:reply, state.slot, state}

    def handle_call({:set_slot, slot}, _from, state) do
      next = %{state | slot: slot}
      broadcast(next)
      {:reply, :ok, next}
    end

    def handle_call({:add_tx, raw_tx, opts}, _from, state) do
      if Keyword.get(opts, :reject, false) or byte_size(raw_tx) < 4 do
        {:reply, {:error, "BadInputsUTxO"}, state}
      else
        era_idx = Keyword.get(opts, :era_idx, 6)
        tx_id = derive_tx_id(raw_tx)

        if Map.has_key?(state.by_id, tx_id) do
          {:reply, {:error, :already_in_mempool}, state}
        else
          tkt = state.last_ticket + 1

          entry = %{
            tx_id: tx_id,
            ticket_no: tkt,
            raw_tx: raw_tx,
            era_idx: era_idx,
            measure: %{
              bytes: byte_size(raw_tx) + 4,
              ex_units_mem: 0,
              ex_units_steps: 0,
              ref_scripts_bytes: 0
            }
          }

          next = %{
            state
            | entries: state.entries ++ [entry],
              by_id: Map.put(state.by_id, tx_id, entry),
              last_ticket: tkt
          }

          broadcast(next)
          {:reply, {:ok, entry}, next}
        end
      end
    end

    def handle_call(:snapshot, _from, state) do
      total_bytes = Enum.reduce(state.entries, 0, &(&1.measure.bytes + &2))

      snap = %{
        slot: state.slot,
        entries: state.entries,
        ticket_nos: Enum.map(state.entries, & &1.ticket_no),
        tx_ids: MapSet.new(Map.keys(state.by_id)),
        used: %{bytes: total_bytes, ex_units_mem: 0, ex_units_steps: 0, ref_scripts_bytes: 0},
        capacity: %{
          bytes: 178_176,
          ex_units_mem: 124_000_000,
          ex_units_steps: 40_000_000_000,
          ref_scripts_bytes: 2_097_152
        }
      }

      {:reply, snap, state}
    end

    def handle_call({:subscribe, pid}, _from, state) do
      Process.monitor(pid)
      {:reply, :ok, %{state | subscribers: MapSet.put(state.subscribers, pid)}}
    end

    def handle_call({:unsubscribe, pid}, _from, state) do
      {:reply, :ok, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    @impl true
    def handle_info({:DOWN, _ref, :process, pid, _}, state) do
      {:noreply, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    defp broadcast(state) do
      Enum.each(state.subscribers, fn pid ->
        send(pid, {:mempool_updated, %{slot: state.slot, last_ticket_no: state.last_ticket}})
      end)
    end

    defp derive_tx_id(raw_tx) do
      with {:ok, %Cbor.Annotated{term: {k, [body_ann | _]}}}
           when k in [:array, :array_indef] <- Cbor.decode(raw_tx) do
        Crypto.blake2b_256(body_ann.raw)
      else
        _ -> Crypto.blake2b_256(raw_tx)
      end
    end
  end

  defmodule MockN2CChainProvider do
    def tip(cfg), do: {:ok, cfg.tip}

    def find_intersect(cfg, points) do
      blk = cfg.block
      pt = {blk.slot, blk.hash}

      found =
        Enum.find(points, fn
          :origin -> true
          p -> p == pt
        end)

      case found do
        nil -> {:not_found, cfg.tip}
        hit -> {:found, hit, cfg.tip}
      end
    end

    def next_after(cfg, :origin, :blocks) do
      blk = cfg.block
      {:roll_forward, blk.raw_wrapped, {blk.slot, blk.hash}, cfg.tip}
    end

    def next_after(_cfg, _cursor, :blocks), do: :at_tip
    def subscribe(_cfg, _pid), do: :ok
    def unsubscribe(_cfg, _pid), do: :ok
  end

  defp preprod_eras do
    [
      %{
        index: 0,
        start_epoch: 0,
        start_slot: 0,
        start_time_ms: 0,
        end_epoch: 4,
        end_slot: 86_400,
        end_time_ms: 1_728_000_000,
        epoch_size: 21_600,
        slot_length_ms: 20_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 1,
        start_epoch: 4,
        start_slot: 86_400,
        start_time_ms: 1_728_000_000,
        end_epoch: 5,
        end_slot: 518_400,
        end_time_ms: 2_160_000_000,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 2,
        start_epoch: 5,
        start_slot: 518_400,
        start_time_ms: 2_160_000_000,
        end_epoch: 6,
        end_slot: 950_400,
        end_time_ms: 2_592_000_000,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 3,
        start_epoch: 6,
        start_slot: 950_400,
        start_time_ms: 2_592_000_000,
        end_epoch: 7,
        end_slot: 1_382_400,
        end_time_ms: 3_024_000_000,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 4,
        start_epoch: 7,
        start_slot: 1_382_400,
        start_time_ms: 3_024_000_000,
        end_epoch: 12,
        end_slot: 3_542_400,
        end_time_ms: 5_184_000_000,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 5,
        start_epoch: 12,
        start_slot: 3_542_400,
        start_time_ms: 5_184_000_000,
        end_epoch: 163,
        end_slot: 68_774_400,
        end_time_ms: 70_416_000_000,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 129_600
      },
      %{
        index: 6,
        start_epoch: 163,
        start_slot: 68_774_400,
        start_time_ms: 70_416_000_000,
        end_epoch: nil,
        end_slot: nil,
        end_time_ms: nil,
        epoch_size: 432_000,
        slot_length_ms: 1_000,
        randomness_stabilisation_window: 172_800
      }
    ]
  end

  defp default_pparams do
    %{
      min_fee_a: 44,
      min_fee_b: 155_381,
      max_block_body_size: 90_112,
      max_tx_size: 16_384,
      max_block_header_size: 1_100,
      key_deposit: 2_000_000,
      pool_deposit: 500_000_000,
      pool_retire_max_epoch: 18,
      n_opt: 500,
      a0: {3, 10},
      rho: {3, 1_000},
      tau: {2, 10},
      protocol_version: {10, 0},
      min_pool_cost: 170_000_000,
      coins_per_utxo_byte: 4_310,
      cost_models: %{v1: Enum.to_list(1..166), v2: Enum.to_list(1..175), v3: Enum.to_list(1..251)},
      price_mem: {577, 10_000},
      price_step: {721, 10_000_000},
      max_tx_ex_units: %{mem: 14_000_000, steps: 10_000_000_000},
      max_block_ex_units: %{mem: 62_000_000, steps: 20_000_000_000},
      max_val_size: 5_000,
      collateral_percentage: 150,
      max_collateral_inputs: 3,
      pool_voting_thresholds: %{
        motion_no_confidence: {51, 100},
        committee_normal: {51, 100},
        committee_no_confidence: {51, 100},
        hard_fork_initiation: {51, 100},
        security_voting_threshold: {51, 100}
      },
      drep_voting_thresholds: %{
        motion_no_confidence: {67, 100},
        committee_normal: {67, 100},
        committee_no_confidence: {60, 100},
        update_constitution: {75, 100},
        hard_fork_initiation: {60, 100},
        pp_network_group: {67, 100},
        pp_economic_group: {67, 100},
        pp_technical_group: {67, 100},
        pp_governance_group: {75, 100},
        treasury_withdrawal: {67, 100}
      },
      committee_min_size: 7,
      committee_max_term_length: 146,
      gov_action_lifetime: 6,
      gov_action_deposit: 100_000_000_000,
      drep_deposit: 500_000_000,
      drep_activity: 20,
      ref_script_base: {15, 1}
    }
  end

  defp default_genesis do
    %{
      system_start_ms: 1_654_041_600_000,
      network_magic: 1,
      network_id: 0,
      active_slot_coeff: {1, 20},
      security_param: 2_160,
      epoch_length: 432_000,
      slots_per_kes_period: 129_600,
      max_kes_evolutions: 62,
      slot_length_ms: 1_000,
      update_quorum: 5,
      max_lovelace_supply: 45_000_000_000_000_000,
      protocol_params: %{}
    }
  end

  defp make_dummy_block(block_no, slot) do
    header_body =
      {:array,
       [
         {:uint, block_no},
         {:uint, slot},
         {:simple, 22},
         {:bytes, :binary.copy(<<1>>, 32)},
         {:bytes, :binary.copy(<<2>>, 32)},
         {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
         {:uint, 0},
         {:bytes, :binary.copy(<<5>>, 32)},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    raw_header = Cbor.encode({:array, [header_body, {:bytes, :binary.copy(<<8>>, 448)}]})
    hash = Crypto.blake2b_256(raw_header)

    raw_block =
      Cbor.encode(
        {:array, [{:raw, raw_header}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]}
      )

    raw_wrapped = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_block}]})
    %{block_no: block_no, slot: slot, hash: hash, raw_wrapped: raw_wrapped}
  end

  defp unix_connect(socket_path) do
    :gen_tcp.connect({:local, String.to_charlist(socket_path)}, 0, [
      :binary,
      active: false,
      packet: :raw
    ])
  end

  defp send_msg(sock, proto_id, payload) do
    {:ok, frames} = SDU.encode_chunks(proto_id, :initiator, payload)
    :gen_tcp.send(sock, frames)
  end

  defp recv_msg(sock, expected_proto, buf \\ <<>>) do
    {:ok, data} = :gen_tcp.recv(sock, 0, 5_000)

    case SDU.decode_stream(buf <> data) do
      {:ok, sdus, rest} ->
        payload =
          sdus
          |> Enum.filter(&(&1.protocol_id == expected_proto and &1.mode == :responder))
          |> Enum.map(& &1.payload)
          |> IO.iodata_to_binary()

        if byte_size(payload) > 0 do
          case Framer.push(Framer.new(expected_proto, ingress_limit: 4_294_967_295), payload) do
            {:ok, [msg_ann | _], _} -> {:ok, msg_ann, rest}
            {:ok, [], _} -> recv_msg(sock, expected_proto, buf <> data)
          end
        else
          recv_msg(sock, expected_proto, rest)
        end
    end
  end

  test "HandshakeN2C negotiates v16..v24, rejects wrong magic, and handles query" do
    sock_path = "/tmp/tonic-hs-n2c-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    blk = make_dummy_block(5_512_294, 141_214_603)
    tip = %{point: {blk.slot, blk.hash}, block_no: blk.block_no}

    state_cfg = %{
      system_start_ms: 1_654_041_600_000,
      tip: tip,
      epoch: 330,
      eras: preprod_eras(),
      pparams: default_pparams(),
      genesis: default_genesis(),
      utxos: %{},
      known_point: {blk.slot, blk.hash}
    }

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{tip: tip, block: blk}},
        state_provider: {MockN2CStateProvider, state_cfg},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, s1} = unix_connect(sock_path)
    assert {:ok, hs} = HandshakeN2C.execute(s1, network_magic: 1)
    assert hs.version_number == 23
    :gen_tcp.close(s1)

    {:ok, s2} = unix_connect(sock_path)
    assert {:query_reply, table} = HandshakeN2C.execute(s2, network_magic: 1, query: true)
    assert Map.has_key?(table, 32_784)
    assert Map.has_key?(table, 32_791)
    refute Map.has_key?(table, 32_792)
    :gen_tcp.close(s2)

    {:ok, s3} = unix_connect(sock_path)

    assert {:error, {:handshake_refused, {:refused, _, _}}} =
             HandshakeN2C.execute(s3, network_magic: 2)

    :gen_tcp.close(s3)

    GenServer.stop(server)
  end

  test "N2C Server serves LocalStateQuery, LocalTxSubmission, LocalTxMonitor, and LocalChainSync over Unix socket" do
    sock_path = "/tmp/tonic-n2c-full-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    blk = make_dummy_block(5_512_294, 141_214_603)
    tip = %{point: {blk.slot, blk.hash}, block_no: blk.block_no}
    tx_in = {:binary.copy(<<0xAA>>, 32), 0}

    tx_out_raw =
      Cbor.encode(
        {:map,
         [{{:uint, 0}, {:bytes, :binary.copy(<<0x61>>, 29)}}, {{:uint, 1}, {:uint, 2_000_000}}]}
      )

    state_cfg = %{
      system_start_ms: 1_654_041_600_000,
      tip: tip,
      epoch: 330,
      eras: preprod_eras(),
      pparams: default_pparams(),
      genesis: default_genesis(),
      utxos: %{tx_in => tx_out_raw},
      known_point: {blk.slot, blk.hash}
    }

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{tip: tip, block: blk}},
        state_provider: {MockN2CStateProvider, state_cfg},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, sock} = unix_connect(sock_path)
    {:ok, _hs} = HandshakeN2C.execute(sock, network_magic: 1)

    :ok = send_msg(sock, 7, Cbor.encode({:array, [{:uint, 8}]}))
    {:ok, ann_acq, _} = recv_msg(sock, 7)
    assert {:array, [%{term: {:uint, 1}}]} = ann_acq.term

    :ok =
      send_msg(
        sock,
        7,
        Cbor.encode(
          {:array,
           [
             {:uint, 3},
             {:array,
              [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 3}]}]}]}]}
           ]}
        )
      )

    {:ok, ann_pp, _} = recv_msg(sock, 7)

    assert {:array, [%{term: {:uint, 4}}, %{term: {:array, [%{term: {:array, pp_fields}}]}}]} =
             ann_pp.term

    assert length(pp_fields) == 31

    :ok =
      send_msg(
        sock,
        7,
        Cbor.encode(
          {:array,
           [
             {:uint, 3},
             {:array,
              [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 5}, {:array, [{:uint, 1}]}]}]}]}
           ]}
        )
      )

    {:ok, ann_mis, _} = recv_msg(sock, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{
                term:
                  {:array,
                   [
                     %{term: {:array, [%{term: {:uint, 5}}, _]}},
                     %{term: {:array, [%{term: {:uint, 6}}, _]}}
                   ]}
              }
            ]} = ann_mis.term

    :ok = send_msg(sock, 7, Cbor.encode({:array, [{:uint, 5}]}))
    :ok = send_msg(sock, 7, Cbor.encode({:array, [{:uint, 7}]}))

    raw_tx =
      Cbor.encode({:array, [Cbor.encode({:map, []}) |> then(&{:raw, &1}), {:map, []}, true, nil]})

    tx_id = Crypto.blake2b_256(Cbor.encode({:map, []}))

    :ok = send_msg(sock, 6, LocalTxSubmissionServer.encode_submit_tx(6, raw_tx))
    {:ok, ann_acc, _} = recv_msg(sock, 6)
    assert {:array, [%{term: {:uint, 1}}]} = ann_acc.term

    :ok = send_msg(sock, 6, LocalTxSubmissionServer.encode_submit_tx(6, <<1, 2>>))
    {:ok, ann_rej, _} = recv_msg(sock, 6)

    assert {:array,
            [
              %{term: {:uint, 2}},
              %{term: {:array, [%{term: {:array, [%{term: {:uint, 6}}, _]}}]}}
            ]} = ann_rej.term

    :ok = send_msg(sock, 6, LocalTxSubmissionServer.encode_submit_tx(5, raw_tx))
    {:ok, ann_era, _} = recv_msg(sock, 6)

    assert {:array,
            [
              %{term: {:uint, 2}},
              %{term: {:array, [%{term: {:array, [%{term: {:uint, 5}}, _]}}, _]}}
            ]} = ann_era.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 1}]}))
    {:ok, ann_m1, _} = recv_msg(sock, 9)
    assert {:array, [%{term: {:uint, 2}}, %{term: {:uint, 141_214_604}}]} = ann_m1.term

    :ok =
      send_msg(
        sock,
        9,
        Cbor.encode({:array, [{:uint, 7}, {:array, [{:uint, 6}, {:bytes, tx_id}]}]})
      )

    {:ok, ann_has, _} = recv_msg(sock, 9)
    assert {:array, [%{term: {:uint, 8}}, %{term: {:simple, 21}}]} = ann_has.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 9}]}))
    {:ok, ann_sz, _} = recv_msg(sock, 9)

    assert {:array, [%{term: {:uint, 10}}, %{term: {:array, [_, _, %{term: {:uint, 1}}]}}]} =
             ann_sz.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 11}]}))
    {:ok, ann_meas, _} = recv_msg(sock, 9)

    assert {:array, [%{term: {:uint, 12}}, %{term: {:uint, 1}}, %{term: {:map, _}}]} =
             ann_meas.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 5}]}))
    {:ok, ann_next, _} = recv_msg(sock, 9)
    assert {:array, [%{term: {:uint, 6}}, _]} = ann_next.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 5}]}))
    {:ok, ann_end, _} = recv_msg(sock, 9)
    assert {:array, [%{term: {:uint, 6}}]} = ann_end.term

    :ok = send_msg(sock, 9, Cbor.encode({:array, [{:uint, 1}]}))

    Task.start(fn ->
      Process.sleep(40)
      MockN2CMempoolProvider.set_slot(mp, 141_214_605)
    end)

    {:ok, ann_await, _} = recv_msg(sock, 9)
    assert {:array, [%{term: {:uint, 2}}, %{term: {:uint, 141_214_605}}]} = ann_await.term

    :ok = send_msg(sock, 5, ChainSync.encode_find_intersect([:origin]))
    {:ok, ann_cs1, _} = recv_msg(sock, 5)
    assert {:array, [%{term: {:uint, 5}}, _, _]} = ann_cs1.term

    :ok = send_msg(sock, 5, ChainSync.encode_request_next())
    {:ok, ann_cs2, _} = recv_msg(sock, 5)
    assert {:array, [%{term: {:uint, 3}}, _, _]} = ann_cs2.term

    :ok = send_msg(sock, 5, ChainSync.encode_request_next())
    {:ok, ann_cs3, _} = recv_msg(sock, 5)

    assert {:array, [%{term: {:uint, 2}}, %{term: {:tag, 24, %{term: {:bytes, rw}}}}, _]} =
             ann_cs3.term

    assert rw == blk.raw_wrapped

    :gen_tcp.close(sock)
    GenServer.stop(server)
  end

  test "real cardano-cli query tip and protocol-parameters succeed against N2C Server" do
    cli = System.find_executable("cardano-cli")

    if cli do
      sock_path = "/tmp/tonic-cli-#{System.unique_integer([:positive])}.sock"
      on_exit(fn -> File.rm(sock_path) end)

      blk = make_dummy_block(5_512_294, 141_214_603)
      expected_hash = Base.encode16(blk.hash, case: :lower)
      tip = %{point: {blk.slot, blk.hash}, block_no: blk.block_no}

      state_cfg = %{
        system_start_ms: 1_654_041_600_000,
        tip: tip,
        epoch: 330,
        eras: preprod_eras(),
        pparams: default_pparams(),
        genesis: default_genesis(),
        utxos: %{},
        known_point: {blk.slot, blk.hash}
      }

      {:ok, mp} = MockN2CMempoolProvider.start_link()

      {:ok, server} =
        Network.N2C.Server.start_link(
          socket_path: sock_path,
          network_magic: 1,
          chain_provider: {MockN2CChainProvider, %{tip: tip, block: blk}},
          state_provider: {MockN2CStateProvider, state_cfg},
          mempool_provider: {MockN2CMempoolProvider, mp}
        )

      {tip_out, tip_status} =
        System.cmd(cli, ["query", "tip", "--testnet-magic", "1", "--socket-path", sock_path],
          stderr_to_stdout: true
        )

      assert tip_status == 0, "cardano-cli query tip failed: #{tip_out}"
      tip_json = JSON.decode!(tip_out)
      assert tip_json["block"] == 5_512_294
      assert tip_json["slot"] == 141_214_603
      assert tip_json["epoch"] == 330
      assert tip_json["era"] == "Conway"
      assert tip_json["hash"] == expected_hash
      assert tip_json["slotInEpoch"] == 296_203
      assert tip_json["slotsToEpochEnd"] == 135_797

      {pp_out, pp_status} =
        System.cmd(
          cli,
          ["query", "protocol-parameters", "--testnet-magic", "1", "--socket-path", sock_path],
          stderr_to_stdout: true
        )

      assert pp_status == 0, "cardano-cli query protocol-parameters failed: #{pp_out}"
      pp_json = JSON.decode!(pp_out)
      assert pp_json["txFeePerByte"] == 44
      assert pp_json["txFeeFixed"] == 155_381
      assert pp_json["maxBlockBodySize"] == 90_112
      assert pp_json["protocolVersion"] == %{"major" => 10, "minor" => 0}
      assert pp_json["minFeeRefScriptCostPerByte"] == 15

      GenServer.stop(server)
    end
  end

  test "N2C.Server refuses live socket hijack and LSQ encodes StrictMaybe anchors & nested GetCBOR" do
    sock_path = "/tmp/tonic-n2c-hijack-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server1} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider:
          {MockN2CChainProvider, %{tip: %{point: :origin, block_no: 0}, block: <<>>}},
        state_provider: {MockN2CStateProvider, %{}},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    Process.flag(:trap_exit, true)

    assert {:error, {:socket_in_use, ^sock_path}} =
             Network.N2C.Server.start_link(
               socket_path: sock_path,
               network_magic: 1,
               chain_provider:
                 {MockN2CChainProvider, %{tip: %{point: :origin, block_no: 0}, block: <<>>}},
               state_provider: {MockN2CStateProvider, %{}},
               mempool_provider: {MockN2CMempoolProvider, mp}
             )

    Process.flag(:trap_exit, false)

    defmodule StrictAnchorProvider do
      def acquire_state(_arg, :volatile_tip), do: {:ok, :snap}
      def release_state(_arg, :snap), do: :ok
      def query_state(_arg, :snap, {:shelley, :get_epoch_no}), do: {:ok, 330}

      def query_state(_arg, :snap, {:shelley, {:get_drep_state, _}}) do
        {:ok,
         %{
           {0, :binary.copy(<<1>>, 28)} => %{
             expiry: 400,
             anchor: nil,
             deposit: 500_000_000,
             delegators: []
           },
           {0, :binary.copy(<<2>>, 28)} => %{
             expiry: 410,
             anchor: {"https://example.org", :binary.copy(<<3>>, 32)},
             deposit: 500_000_000,
             delegators: []
           }
         }}
      end
    end

    sock2 = "/tmp/tonic-n2c-drep-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock2) end)

    {:ok, server2} =
      Network.N2C.Server.start_link(
        socket_path: sock2,
        network_magic: 1,
        chain_provider:
          {MockN2CChainProvider, %{tip: %{point: :origin, block_no: 0}, block: <<>>}},
        state_provider: {StrictAnchorProvider, :ok},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, c} =
      :gen_tcp.connect({:local, String.to_charlist(sock2)}, 0, [
        :binary,
        active: false,
        packet: :raw
      ])

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32789 => %{network_magic: 1, query: false}})

    {:ok, hs_frames} = SDU.encode_chunks(0, :initiator, hs_payload)
    :ok = :gen_tcp.send(c, hs_frames)
    {:ok, _, <<>>} = recv_msg(c, 0)

    :ok =
      :gen_tcp.send(
        c,
        SDU.encode_chunks(7, :initiator, Cbor.encode({:array, [{:uint, 8}]})) |> elem(1)
      )

    {:ok, ann_acq, <<>>} = recv_msg(c, 7)
    assert {:array, [%Cbor.Annotated{term: {:uint, 1}}]} = ann_acq.term

    drep_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array,
               [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 25}, {:array, []}]}]}]}
            ]}
         ]}
      )

    :ok = :gen_tcp.send(c, SDU.encode_chunks(7, :initiator, drep_q) |> elem(1))
    {:ok, ann_drep, <<>>} = recv_msg(c, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{term: {:array, [%{term: {:map, entries}}]}}
            ]} =
             ann_drep.term

    anchors =
      Enum.map(entries, fn {_k, %Cbor.Annotated{term: {:array, [_exp, anc, _dep, _dels]}}} ->
        anc.term
      end)

    assert {:array, []} in anchors

    assert Enum.any?(anchors, fn
             {:array, [%Cbor.Annotated{term: {:array, [_, _]}}]} -> true
             _ -> false
           end)

    nested_cbor_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array,
               [
                 {:uint, 0},
                 {:array,
                  [
                    {:uint, 6},
                    {:array, [{:uint, 9}, {:array, [{:uint, 9}, {:array, [{:uint, 1}]}]}]}
                  ]}
               ]}
            ]}
         ]}
      )

    :ok = :gen_tcp.send(c, SDU.encode_chunks(7, :initiator, nested_cbor_q) |> elem(1))
    {:ok, ann_cbor, <<>>} = recv_msg(c, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{term: {:array, [%{term: {:tag, 24, %{term: {:bytes, _}}}}]}}
            ]} =
             ann_cbor.term

    :gen_tcp.close(c)
    GenServer.stop(server2)
    GenServer.stop(server1)
  end

  test "LocalTxSubmissionServer holds StBusy under backpressure and replies AcceptTx once add_tx unblocks" do
    defmodule BlockingMempoolProvider do
      def subscribe(_arg, _sub), do: :ok
      def unsubscribe(_arg, _sub), do: :ok
      def snapshot(_arg), do: %{slot: 0, entries: [], ticket_nos: [], last_ticket_no: 0}

      def add_tx(agent, raw_tx, opts) do
        notify_pid = Agent.get(agent, & &1.notify)
        send(notify_pid, {:blocked_add_tx, self(), raw_tx, opts})

        receive do
          {:unblock, res} -> res
        after
          5_000 -> {:error, :timeout}
        end
      end
    end

    test_pid = self()
    {:ok, agent} = Agent.start_link(fn -> %{notify: test_pid} end)
    sock_path = "/tmp/tonic-n2c-backpressure-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider:
          {MockN2CChainProvider, %{tip: %{point: :origin, block_no: 0}, block: <<>>}},
        state_provider: {MockN2CStateProvider, %{}},
        mempool_provider: {BlockingMempoolProvider, agent}
      )

    {:ok, c} =
      :gen_tcp.connect({:local, String.to_charlist(sock_path)}, 0, [
        :binary,
        active: false,
        packet: :raw
      ])

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32789 => %{network_magic: 1, query: false}})

    :ok = :gen_tcp.send(c, SDU.encode_chunks(0, :initiator, hs_payload) |> elem(1))
    {:ok, _, <<>>} = recv_msg(c, 0)

    raw_tx = <<0x84, 0xA0, 0xA0, 0xF5, 0xF6>>

    :ok =
      :gen_tcp.send(
        c,
        SDU.encode_chunks(6, :initiator, LocalTxSubmissionServer.encode_submit_tx(6, raw_tx))
        |> elem(1)
      )

    assert_receive {:blocked_add_tx, worker_pid, ^raw_tx, opts}, 1_000
    assert Keyword.get(opts, :source) == :local
    assert Keyword.get(opts, :call_timeout) == :infinity
    assert {:error, :timeout} = :gen_tcp.recv(c, 0, 100)

    send(worker_pid, {:unblock, {:ok, %{tx_id: <<1::256>>}}})
    {:ok, ann_reply, <<>>} = recv_msg(c, 6)
    assert {:array, [%Cbor.Annotated{term: {:uint, 1}}]} = ann_reply.term

    :gen_tcp.close(c)
    GenServer.stop(server)
  end

  test "N4/N13: LSQ decodes Maybe (Set PoolId), rejects unsupported query cleanly, and encodes vote fallback" do
    alias Network.Protocol.LocalStateQuery

    pool_a = :binary.copy(<<0xAA>>, 28)
    raw_nothing = Cbor.encode({:array, [{:uint, 36}, {:array, []}]})
    {:ok, ann_nothing} = Cbor.decode(raw_nothing)
    assert {:ok, {:get_pool_distr2, nil}} = LocalStateQuery.decode_shelley_query(ann_nothing)

    raw_just =
      Cbor.encode({:array, [{:uint, 36}, {:array, [{:tag, 258, {:array, [{:bytes, pool_a}]}}]}]})

    {:ok, ann_just} = Cbor.decode(raw_just)
    assert {:ok, {:get_pool_distr2, [^pool_a]}} = LocalStateQuery.decode_shelley_query(ann_just)

    raw_snap_just =
      Cbor.encode({:array, [{:uint, 20}, {:array, [{:tag, 258, {:array, [{:bytes, pool_a}]}}]}]})

    {:ok, ann_snap_just} = Cbor.decode(raw_snap_just)

    assert {:ok, {:get_stake_snapshots, [^pool_a]}} =
             LocalStateQuery.decode_shelley_query(ann_snap_just)

    raw_gov_with_weird_vote = %{
      proposals_roots: %{},
      proposals: [
        %{
          id: {<<1::256>>, 0},
          committee_votes: %{{0, :binary.copy(<<2>>, 28)} => :unexpected_vote},
          drep_votes: %{},
          spo_votes: %{},
          deposit: 1_000_000,
          return_account: <<0xE0, :binary.copy(<<3>>, 28)::binary>>,
          action: :info_action,
          anchor: {"", <<0::256>>},
          proposed_in: 0,
          expires_after: 5
        }
      ],
      committee_present: false,
      committee_members: %{},
      committee_quorum: {1, 1},
      constitution: %{anchor: nil, guardrails_script: nil},
      cur_pparams: default_pparams(),
      prev_pparams: default_pparams(),
      drep_pulser_ratify: nil,
      dreps: %{},
      treasury: 0
    }

    encoded_gov = LocalStateQuery.encode_gov_state(raw_gov_with_weird_vote) |> Cbor.encode()
    assert is_binary(encoded_gov)

    sock_path = "/tmp/tonic-n2c-unsupported-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    blk = make_dummy_block(1, 10)
    tip = %{point: {blk.slot, blk.hash}, block_no: blk.block_no}

    state_cfg = %{
      system_start_ms: 1_654_041_600_000,
      tip: tip,
      epoch: 42,
      eras: preprod_eras(),
      pparams: default_pparams(),
      genesis: default_genesis(),
      utxos: %{},
      known_point: {blk.slot, blk.hash}
    }

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{tip: tip, block: blk}},
        state_provider: {MockN2CStateProvider, state_cfg},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, sock} = unix_connect(sock_path)
    {:ok, _hs} = HandshakeN2C.execute(sock, network_magic: 1)

    :ok = send_msg(sock, 7, Cbor.encode({:array, [{:uint, 8}]}))
    {:ok, ann_acq, _} = recv_msg(sock, 7)
    assert {:array, [%{term: {:uint, 1}}]} = ann_acq.term

    epoch_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 1}]}]}]}
            ]}
         ]}
      )

    :ok = send_msg(sock, 7, epoch_q)
    {:ok, ann_ep, _} = recv_msg(sock, 7)

    assert {:array, [%{term: {:uint, 4}}, %{term: {:array, [%{term: {:uint, 42}}]}}]} =
             ann_ep.term

    {:ok, acct_ann} = Cbor.encode({:array, [{:uint, 29}]}) |> Cbor.decode()
    assert {:ok, :get_account_state} = LocalStateQuery.decode_shelley_query(acct_ann)

    acct_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 29}]}]}]}
            ]}
         ]}
      )

    :ok = send_msg(sock, 7, acct_q)
    {:ok, ann_acct, _} = recv_msg(sock, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{
                term:
                  {:array,
                   [%{term: {:array, [%{term: {:uint, 123_456}}, %{term: {:uint, 789_012}}]}}]}
              }
            ]} = ann_acct.term

    unsupported_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 99}]}]}]}
            ]}
         ]}
      )

    :ok = send_msg(sock, 7, unsupported_q)
    assert {:error, :closed} = :gen_tcp.recv(sock, 0, 5_000)

    :gen_tcp.close(sock)
    GenServer.stop(server)
  end

  test "Finding #11: GetProposals (tag 31) decodes gov_action_id filters and encodes proposal states" do
    tx_a = :binary.copy(<<0xA1>>, 32)
    tx_b = :binary.copy(<<0xB2>>, 32)
    id_a = {tx_a, 0}
    id_b = {tx_b, 1}

    prop_a = %{
      id: id_a,
      committee_votes: %{},
      drep_votes: %{},
      spo_votes: %{},
      deposit: 100_000_000_000,
      return_account: <<0xE0, 1::224>>,
      action: :info_action,
      anchor: {"https://example.org/a", :binary.copy(<<1>>, 32)},
      proposed_in: 100,
      expires_after: 106
    }

    prop_b = %{
      id: id_b,
      committee_votes: %{},
      drep_votes: %{},
      spo_votes: %{},
      deposit: 100_000_000_000,
      return_account: <<0xE0, 2::224>>,
      action: :info_action,
      anchor: {"https://example.org/b", :binary.copy(<<2>>, 32)},
      proposed_in: 101,
      expires_after: 107
    }

    {:ok, empty_ann} =
      Cbor.encode({:array, [{:uint, 31}, {:tag, 258, {:array, []}}]}) |> Cbor.decode()

    assert {:ok, {:get_proposals, []}} =
             Network.Protocol.LocalStateQuery.decode_shelley_query(empty_ann)

    {:ok, filtered_ann} =
      Cbor.encode(
        {:array, [{:uint, 31}, {:tag, 258, {:array, [{:array, [{:bytes, tx_a}, {:uint, 0}]}]}}]}
      )
      |> Cbor.decode()

    assert {:ok, {:get_proposals, [^id_a]}} =
             Network.Protocol.LocalStateQuery.decode_shelley_query(filtered_ann)

    {:ok, bad_ann} =
      Cbor.encode({:array, [{:uint, 31}, {:array, [{:bytes, <<1, 2, 3>>}]}]}) |> Cbor.decode()

    assert {:error, :invalid_gov_action_id} =
             Network.Protocol.LocalStateQuery.decode_shelley_query(bad_ann)

    defmodule ProposalsProvider do
      def acquire_state(_arg, :volatile_tip), do: {:ok, :snap}
      def release_state(_arg, :snap), do: :ok

      def query_state(all, :snap, {:shelley, {:get_proposals, []}}) do
        {:ok, all}
      end

      def query_state(all, :snap, {:shelley, {:get_proposals, ids}}) do
        {:ok, Enum.filter(all, fn p -> p.id in ids end)}
      end
    end

    sock_path = "/tmp/tonic-n2c-props-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 2,
        chain_provider: {MockN2CChainProvider, %{tip: :origin, block: nil}},
        state_provider: {ProposalsProvider, [prop_a, prop_b]},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, sock} = unix_connect(sock_path)
    {:ok, _hs} = HandshakeN2C.execute(sock, network_magic: 2)
    :ok = send_msg(sock, 7, Cbor.encode({:array, [{:uint, 8}]}))
    {:ok, %{term: {:array, [%{term: {:uint, 1}}]}}, _} = recv_msg(sock, 7)

    filter_q =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array,
               [
                 {:uint, 0},
                 {:array,
                  [
                    {:uint, 6},
                    {:array,
                     [
                       {:uint, 31},
                       {:tag, 258, {:array, [{:array, [{:bytes, tx_a}, {:uint, 0}]}]}}
                     ]}
                  ]}
               ]}
            ]}
         ]}
      )

    :ok = send_msg(sock, 7, filter_q)
    {:ok, ann_resp, _} = recv_msg(sock, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{
                term:
                  {:array,
                   [
                     %{
                       term:
                         {:array,
                          [
                            %{
                              term:
                                {:array,
                                 [
                                   %{
                                     term:
                                       {:array, [%{term: {:bytes, ^tx_a}}, %{term: {:uint, 0}}]}
                                   },
                                   _,
                                   _,
                                   _,
                                   _,
                                   %{term: {:uint, 100}},
                                   %{term: {:uint, 106}}
                                 ]}
                            }
                          ]}
                     }
                   ]}
              }
            ]} = ann_resp.term

    :gen_tcp.close(sock)
    GenServer.stop(server)
  end

  test "HandshakeN2C closes silently on malformed propose, LocalTxMonitor gates GetMeasures by version, LocalStateQuery handles PoolState/DRepStakeDistr/SPOStakeDistr/FuturePParams, and LocalTxSubmission maps structured Conway failures" do
    alias Network.Protocol.LocalStateQuery

    sock_path = "/tmp/tonic-n2c-4c-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    blk = make_dummy_block(1, 10)
    tip = %{point: {blk.slot, blk.hash}, block_no: blk.block_no}

    state_cfg = %{
      system_start_ms: 1_654_041_600_000,
      tip: tip,
      epoch: 42,
      eras: preprod_eras(),
      pparams: default_pparams(),
      genesis: default_genesis(),
      utxos: %{},
      known_point: {blk.slot, blk.hash}
    }

    {:ok, mp} = MockN2CMempoolProvider.start_link()

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{tip: tip, block: blk}},
        state_provider: {MockN2CStateProvider, state_cfg},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, bad_sock} = unix_connect(sock_path)
    :ok = send_msg(bad_sock, 0, Cbor.encode({:uint, 99}))
    assert {:error, :closed} = :gen_tcp.recv(bad_sock, 0, 2_000)
    :gen_tcp.close(bad_sock)

    {:ok, v19_sock} = unix_connect(sock_path)
    assert {:ok, hs19} = HandshakeN2C.execute(v19_sock, network_magic: 1, versions: [19])
    assert hs19.version_number == 19
    :ok = send_msg(v19_sock, 9, Cbor.encode({:array, [{:uint, 1}]}))
    {:ok, %{term: {:array, [%{term: {:uint, 2}}, _]}}, _} = recv_msg(v19_sock, 9)
    :ok = send_msg(v19_sock, 9, Cbor.encode({:array, [{:uint, 11}]}))
    assert {:error, :closed} = :gen_tcp.recv(v19_sock, 0, 2_000)
    :gen_tcp.close(v19_sock)

    {:ok, v20_sock} = unix_connect(sock_path)
    assert {:ok, hs20} = HandshakeN2C.execute(v20_sock, network_magic: 1, versions: [20])
    assert hs20.version_number == 20
    :ok = send_msg(v20_sock, 9, Cbor.encode({:array, [{:uint, 1}]}))
    {:ok, %{term: {:array, [%{term: {:uint, 2}}, _]}}, _} = recv_msg(v20_sock, 9)
    :ok = send_msg(v20_sock, 9, Cbor.encode({:array, [{:uint, 11}]}))
    {:ok, %{term: {:array, [%{term: {:uint, 12}}, _, _]}}, _} = recv_msg(v20_sock, 9)
    :gen_tcp.close(v20_sock)

    GenServer.stop(server)

    pool_a = :binary.copy(<<0x11>>, 28)
    drep_kh = :binary.copy(<<0x22>>, 28)

    {:ok, ps_ann} =
      Cbor.decode(
        Cbor.encode(
          {:array, [{:uint, 19}, {:array, [{:tag, 258, {:array, [{:bytes, pool_a}]}}]}]}
        )
      )

    assert {:ok, {:get_pool_state, [^pool_a]}} = LocalStateQuery.decode_shelley_query(ps_ann)

    {:ok, drep_ann} =
      Cbor.decode(
        Cbor.encode(
          {:array,
           [{:uint, 26}, {:tag, 258, {:array, [{:array, [{:uint, 0}, {:bytes, drep_kh}]}]}}]}
        )
      )

    assert {:ok, {:get_drep_stake_distr, [{0, ^drep_kh}]}} =
             LocalStateQuery.decode_shelley_query(drep_ann)

    {:ok, spo_ann} =
      Cbor.decode(Cbor.encode({:array, [{:uint, 30}, {:tag, 258, {:array, [{:bytes, pool_a}]}}]}))

    assert {:ok, {:get_spo_stake_distr, [^pool_a]}} =
             LocalStateQuery.decode_shelley_query(spo_ann)

    base_pp = default_pparams()
    next_pp = %{base_pp | min_fee_a: 99}

    gov_no_upd = %{
      proposals_roots: %{},
      proposals: [],
      committee_present: false,
      committee_members: %{},
      committee_quorum: {1, 1},
      constitution: %{anchor: nil, guardrails_script: nil},
      cur_pparams: base_pp,
      prev_pparams: base_pp,
      drep_pulser_ratify: nil,
      dreps: %{},
      treasury: 0
    }

    gov_def_upd = %{
      gov_no_upd
      | drep_pulser_ratify: %{
          snapshot: %{proposals: [], drep_distr: %{}, drep_state: %{}, pool_distr: %{}},
          ratify_state: %{
            enact_state: %{
              committee_present: false,
              committee_members: %{},
              committee_quorum: {1, 1},
              constitution: %{anchor: nil, guardrails_script: nil},
              cur_pparams: next_pp,
              prev_pparams: base_pp,
              treasury: 0,
              withdrawals: %{},
              roots: %{}
            },
            enacted: [],
            expired: MapSet.new(),
            delayed: false
          }
        }
    }

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 0}]}, _]} =
             LocalStateQuery.encode_gov_state(gov_no_upd)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 1}, _]}, _]} =
             LocalStateQuery.encode_gov_state(gov_def_upd)

    gov_no_upd_unsolid = Map.put(gov_no_upd, :future_pparams_solidified, false)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 2}, {:array, []}]}, _]} =
             LocalStateQuery.encode_gov_state(gov_no_upd_unsolid)

    gov_pot_none =
      put_in(
        gov_def_upd,
        [:drep_pulser_ratify, :ratify_state, :enact_state, :cur_pparams],
        base_pp
      )
      |> Map.put(:future_pparams_solidified, false)

    gov_pot_some = Map.put(gov_def_upd, :future_pparams_solidified, false)

    gov_unpredicted =
      gov_pot_some
      |> Map.put(:future_pparams_predicted, false)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 2}, {:array, []}]}, _]} =
             LocalStateQuery.encode_gov_state(gov_pot_none)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 2}, {:array, [_]}]}, _]} =
             LocalStateQuery.encode_gov_state(gov_pot_some)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 2}, {:array, []}]}, _]} =
             LocalStateQuery.encode_gov_state(gov_unpredicted)

    assert {:array, [_, _, _, _, _, {:array, [{:uint, 0}]}, _]} =
             LocalStateQuery.encode_gov_state(Map.put(gov_def_upd, :future_pparams_none, true))

    assert {:ok, rej_ann} =
             LocalTxSubmissionServer.encode_reject_conway("BadInputsUTxO") |> Cbor.decode()

    assert {:array,
            [
              %{term: {:uint, 2}},
              %{
                term:
                  {:array,
                   [
                     %{
                       term:
                         {:array,
                          [
                            %{term: {:uint, 6}},
                            %{
                              term:
                                {:array,
                                 [
                                   %{
                                     term:
                                       {:array,
                                        [
                                          %{term: {:uint, 7}},
                                          %{term: {:text, "BadInputsUTxO"}}
                                        ]}
                                   }
                                 ]}
                            }
                          ]}
                     }
                   ]}
              }
            ]} = rej_ann.term
  end

  test "LocalStateQueryServer uses dynamic current_era_idx for IfCurrent queries" do
    defmodule DynamicEraProvider do
      def acquire_state(era_idx, _target), do: {:ok, era_idx}
      def release_state(_arg, _handle), do: :ok
      def query_state(era_idx, _handle, :get_current_era), do: {:ok, era_idx}
      def query_state(_arg, _handle, {:shelley, :get_epoch_no}), do: {:ok, 42}
      def query_state(_arg, _handle, _q), do: {:error, :unsupported_query}
    end

    {:ok, mp} = MockN2CMempoolProvider.start_link()
    sock_path = "/tmp/tonic-dyn-era-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider:
          {MockN2CChainProvider, %{tip: %{point: :origin, block_no: 0}, block: <<>>}},
        state_provider: {DynamicEraProvider, 7},
        mempool_provider: {MockN2CMempoolProvider, mp}
      )

    {:ok, c} = unix_connect(sock_path)

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32789 => %{network_magic: 1, query: false}})

    :ok = send_msg(c, 0, hs_payload)
    {:ok, _, <<>>} = recv_msg(c, 0)

    :ok = send_msg(c, 7, Cbor.encode({:array, [{:uint, 8}]}))
    {:ok, acq_ann, <<>>} = recv_msg(c, 7)
    assert {:array, [%{term: {:uint, 1}}]} = acq_ann.term

    q_era_mismatch =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 1}]}]}]}
            ]}
         ]}
      )

    :ok = send_msg(c, 7, q_era_mismatch)
    {:ok, mm_ann, <<>>} = recv_msg(c, 7)

    assert {:array,
            [
              %{term: {:uint, 4}},
              %{
                term:
                  {:array,
                   [
                     %{term: {:array, [%{term: {:uint, 6}}, %{term: {:text, "Conway"}}]}},
                     %{term: {:array, [%{term: {:uint, 7}}, %{term: {:text, "Dijkstra"}}]}}
                   ]}
              }
            ]} = mm_ann.term

    q_era_match =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, 7}, {:array, [{:uint, 1}]}]}]}
            ]}
         ]}
      )

    :ok = send_msg(c, 7, q_era_match)
    {:ok, ok_ann, <<>>} = recv_msg(c, 7)

    assert {:array, [%{term: {:uint, 4}}, %{term: {:array, [%{term: {:uint, 42}}]}}]} =
             ok_ann.term

    :ok = send_msg(c, 7, Cbor.encode({:array, [{:uint, 7}]}))
    :gen_tcp.close(c)
    GenServer.stop(server)
    GenServer.stop(mp)
  end

  test "LocalStateQuery enforces 28B pool hashes, rejects obsolete/invalid queries, and preserves zero stake snapshot totals" do
    alias Network.Protocol.LocalStateQuery

    bad_hash = {:tag, 258, {:array, [{:bytes, :binary.copy(<<1>>, 27)}]}}

    for tag <- [19, 20, 36] do
      {:ok, ann} = Cbor.decode(Cbor.encode({:array, [{:uint, tag}, bad_hash]}))
      assert {:error, :invalid_hash28} = LocalStateQuery.decode_shelley_query(ann)
    end

    for removed_tag <- [5, 21] do
      {:ok, ann} = Cbor.decode(Cbor.encode({:array, [{:uint, removed_tag}]}))

      assert {:error, {:unsupported_shelley_query, ^removed_tag}} =
               LocalStateQuery.decode_shelley_query(ann)
    end

    {:ok, bad_props} = Cbor.decode(Cbor.encode({:array, [{:uint, 30}, {:uint, 99}]}))
    assert {:error, :invalid_set} = LocalStateQuery.decode_shelley_query(bad_props)

    assert {:array, [{:map, []}, {:uint, 0}, {:uint, 0}, {:uint, 0}]} =
             LocalStateQuery.encode_stake_snapshots(%{
               pools: %{},
               mark_total: 0,
               set_total: 0,
               go_total: 0
             })
  end

  test "N2C.Connection applies finite timeouts by default and LocalTxMonitorServer serves immutable snapshots" do
    seed = :binary.copy(<<0xC1>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    addr = <<6::4, 0::4, pkh::binary-size(28)>>
    tx_in = {:binary.copy(<<0xD1>>, 32), 0}

    utxos = %{
      tx_in => %{
        address_info: Ledger.TxDecoder.parse_address(addr),
        address: addr,
        value: %{coin: 5_000_000, multiasset: %{}},
        value_raw: Cbor.encode({:uint, 5_000_000}),
        datum: nil,
        script_ref: nil,
        raw: Cbor.encode({:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 5_000_000}}]})
      }
    }

    body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(tx_in, 0)}, {:uint, 0}]}]}}},
           {{:uint, 1},
            {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 4_800_000}}]}]}},
           {{:uint, 2}, {:uint, 200_000}}
         ]}
      )

    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    wits_raw =
      Cbor.encode(
        {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}}}]}
      )

    raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, nil]})

    st = Ledger.State.new(network_id: 0, utxo: utxos)
    {:ok, mp} = Mempool.start_link(base_state: st, utxo_lookup: fn k -> Map.fetch(utxos, k) end)
    {:ok, _entry} = Mempool.add_tx(mp, raw_tx)

    sock_path =
      Path.join(System.tmp_dir!(), "n2c_ltm_atomic_#{System.unique_integer([:positive])}.sock")

    File.rm(sock_path)

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{}},
        state_provider: {MockN2CStateProvider, %{}},
        mempool_provider: {Mempool, mp}
      )

    {:ok, c} = unix_connect(sock_path)

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32789 => %{network_magic: 1, query: false}})

    :ok = send_msg(c, 0, hs_payload)
    {:ok, _, <<>>} = recv_msg(c, 0)

    conns = DynamicSupervisor.which_children(:sys.get_state(server).conn_sup_pool)
    assert [{_, conn_pid, _, _} | _] = conns
    %{mux: mux_pid} = Network.N2C.Connection.pids(conn_pid)

    assert %{sdu_timeout_ms: 60_000, inactivity_timeout_ms: 300_000} =
             :sys.get_state(mux_pid)

    :ok = send_msg(c, 9, Cbor.encode({:array, [{:uint, 1}]}))
    {:ok, acq_ann, <<>>} = recv_msg(c, 9)
    assert {:array, [%{term: {:uint, 2}}, _]} = acq_ann.term

    assert :ok = Mempool.remove_txs(mp, [tx_id])
    assert {:ok, [], _} = Mempool.txs_after(mp, 0, 10)

    :ok = send_msg(c, 9, Cbor.encode({:array, [{:uint, 5}]}))
    {:ok, next_ann, <<>>} = recv_msg(c, 9)

    assert {:array,
            [
              %{term: {:uint, 6}},
              %{
                term:
                  {:array, [%{term: {:uint, 6}}, %{term: {:tag, 24, %{term: {:bytes, ^raw_tx}}}}]}
              }
            ]} =
             next_ann.term

    :gen_tcp.close(c)
    GenServer.stop(server)
    GenServer.stop(mp)
    File.rm(sock_path)
  end

  test "LocalTxSubmissionServer uses active Dijkstra era 7 for admission, rejections, and era mismatch" do
    seed = :binary.copy(<<0xE4>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    addr = <<6::4, 0::4, pkh::binary-size(28)>>
    in0 = {:binary.copy(<<0xE5>>, 32), 0}

    utxos = %{
      in0 => %{
        address: addr,
        address_info: Ledger.TxDecoder.parse_address(addr),
        value: %{coin: 10_000_000, multiasset: %{}},
        value_raw: Cbor.encode({:uint, 10_000_000}),
        datum: nil,
        script_ref: nil,
        raw:
          Cbor.encode({:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 10_000_000}}]})
      }
    }

    body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, elem(in0, 0)}, {:uint, 0}]}]}}},
           {{:uint, 1},
            {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 9_800_000}}]}]}},
           {{:uint, 2}, {:uint, 200_000}},
           {{:uint, 14}, {:tag, 258, {:array, [{:array, [{:uint, 0}, {:bytes, pkh}]}]}}}
         ]}
      )

    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    wits_raw =
      Cbor.encode({:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}}]})

    dijkstra_raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:simple, 22}]})

    st =
      Ledger.State.new(
        era: :dijkstra,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {12, 0}}
      )

    {:ok, mp} =
      Mempool.start_link(
        base_state: st,
        utxo_lookup: fn k -> Map.fetch(utxos, k) end
      )

    sock_path =
      Path.join(System.tmp_dir!(), "n2c_dijkstra_lts_#{System.unique_integer([:positive])}.sock")

    File.rm(sock_path)

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{}},
        state_provider: {MockN2CStateProvider, %{}},
        mempool_provider: {Mempool, mp}
      )

    {:ok, c} = unix_connect(sock_path)

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32789 => %{network_magic: 1, query: false}})

    :ok = send_msg(c, 0, hs_payload)
    {:ok, _, <<>>} = recv_msg(c, 0)

    :ok = send_msg(c, 6, LocalTxSubmissionServer.encode_submit_tx(6, dijkstra_raw_tx))
    {:ok, mismatch_ann, <<>>} = recv_msg(c, 6)

    assert {:array,
            [
              %{term: {:uint, 2}},
              %{
                term:
                  {:array,
                   [
                     %{term: {:array, [%{term: {:uint, 6}}, %{term: {:text, "Conway"}}]}},
                     %{term: {:array, [%{term: {:uint, 7}}, %{term: {:text, "Dijkstra"}}]}}
                   ]}
              }
            ]} = mismatch_ann.term

    :ok = send_msg(c, 6, LocalTxSubmissionServer.encode_submit_tx(7, <<1, 2>>))
    {:ok, rej_ann, <<>>} = recv_msg(c, 6)

    assert {:array,
            [
              %{term: {:uint, 2}},
              %{
                term:
                  {:array,
                   [
                     %{
                       term:
                         {:array,
                          [
                            %{term: {:uint, 7}},
                            %{
                              term:
                                {:array,
                                 [%{term: {:array, [%{term: {:uint, 2}}, %{term: {:text, _}}]}}]}
                            }
                          ]}
                     }
                   ]}
              }
            ]} = rej_ann.term

    {:ok, bad_era_ann} = Cbor.decode(LocalTxSubmissionServer.encode_submit_tx(99, <<1, 2>>))

    assert {:error, :invalid_local_tx_submission_message} =
             LocalTxSubmissionServer.decode_message(bad_era_ann)

    :ok = send_msg(c, 6, LocalTxSubmissionServer.encode_submit_tx(7, dijkstra_raw_tx))
    {:ok, acc_ann, <<>>} = recv_msg(c, 6)
    assert {:array, [%{term: {:uint, 1}}]} = acc_ann.term
    assert Mempool.has_tx?(mp, tx_id)

    :ok = send_msg(c, 9, Cbor.encode({:array, [{:uint, 1}]}))
    {:ok, ltm_acq, <<>>} = recv_msg(c, 9)
    assert {:array, [%{term: {:uint, 2}}, _]} = ltm_acq.term

    :ok =
      send_msg(c, 9, Cbor.encode({:array, [{:uint, 7}, {:array, [{:uint, 7}, {:bytes, tx_id}]}]}))

    {:ok, has7_ann, <<>>} = recv_msg(c, 9)
    assert {:array, [%{term: {:uint, 8}}, %{term: {:simple, 21}}]} = has7_ann.term

    :ok =
      send_msg(c, 9, Cbor.encode({:array, [{:uint, 7}, {:array, [{:uint, 6}, {:bytes, tx_id}]}]}))

    {:ok, has6_ann, <<>>} = recv_msg(c, 9)
    assert {:array, [%{term: {:uint, 8}}, %{term: {:simple, 20}}]} = has6_ann.term

    :ok = send_msg(c, 9, Cbor.encode({:array, [{:uint, 5}]}))
    {:ok, next7_ann, <<>>} = recv_msg(c, 9)

    assert {:array,
            [
              %{term: {:uint, 6}},
              %{
                term:
                  {:array,
                   [%{term: {:uint, 7}}, %{term: {:tag, 24, %{term: {:bytes, ^dijkstra_raw_tx}}}}]}
              }
            ]} = next7_ann.term

    assert {:map,
            [{{:uint, 0}, {:array, [{:int, 1}]}}, {{:uint, 3}, {:array, [{:int, 2}, {:int, 3}]}}]} =
             Network.Protocol.LocalStateQuery.encode_cost_models(%{v1: [1], v4: [2, 3]})

    pid_a = :binary.copy(<<0xA1>>, 28)
    pid_b = :binary.copy(<<0xB2>>, 28)
    vrf = :binary.copy(<<0xC3>>, 32)
    bls_pk = :binary.copy(<<0xD4>>, 96)
    bls_pop = :binary.copy(<<0xE5>>, 48)

    pid_a_key = {:bytes, pid_a}
    pid_b_key = {:bytes, pid_b}

    assert {:array,
            [
              {:map,
               [
                 {^pid_a_key,
                  {:array,
                   [
                     _,
                     {:uint, 100},
                     {:bytes, ^vrf},
                     {:array, [{:bytes, ^bls_pk}, {:bytes, ^bls_pop}]}
                   ]}},
                 {^pid_b_key, {:array, [_, {:uint, 50}, {:bytes, ^vrf}]}}
               ]},
              {:uint, 150}
            ]} =
             Network.Protocol.LocalStateQuery.encode_stake_distribution2(%{
               pools: %{
                 pid_a => %{
                   stake: 100,
                   total_stake: 150,
                   vrf_hash: vrf,
                   bls_key: {bls_pk, bls_pop}
                 },
                 pid_b => %{stake: 50, total_stake: 150, vrf_hash: vrf, bls_key: nil}
               },
               total_stake: 150
             })

    :gen_tcp.close(c)
    GenServer.stop(server)
    GenServer.stop(mp)
    File.rm(sock_path)
  end

  test "SEC-11 & SEC-12: HandshakeN2C uses finite default timeout and LocalStateQueryServer gates V21 queries below V21" do
    assert HandshakeN2C.default_timeout_ms() == 10_000

    sock_path =
      Path.join(System.tmp_dir!(), "n2c_v20_gate_#{System.unique_integer([:positive])}.sock")

    File.rm(sock_path)

    {:ok, mp} = Mempool.start_link(base_state: Ledger.State.new(network_id: 0))

    {:ok, server} =
      Network.N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        chain_provider: {MockN2CChainProvider, %{}},
        state_provider: {MockN2CStateProvider, %{}},
        mempool_provider: {Mempool, mp}
      )

    {:ok, c} = unix_connect(sock_path)

    hs_payload =
      HandshakeN2C.encode_propose_versions(%{32788 => %{network_magic: 1, query: false}})

    :ok = send_msg(c, 0, hs_payload)
    {:ok, acc_hs, <<>>} = recv_msg(c, 0)
    assert {:array, [%{term: {:uint, 1}}, %{term: {:uint, 32788}}, _]} = acc_hs.term

    :ok = send_msg(c, 7, Cbor.encode({:array, [{:uint, 8}]}))
    {:ok, acq_ann, <<>>} = recv_msg(c, 7)
    assert {:array, [%{term: {:uint, 1}}]} = acq_ann.term

    q_v21 =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [{:uint, 0}, {:array, [{:uint, 0}, {:array, [{:uint, 6}, {:array, [{:uint, 37}]}]}]}]}
         ]}
      )

    :ok = send_msg(c, 7, q_v21)
    assert {:error, :closed} = :gen_tcp.recv(c, 0, 2_000)

    :gen_tcp.close(c)
    GenServer.stop(server)
    GenServer.stop(mp)
    File.rm(sock_path)
  end
end
