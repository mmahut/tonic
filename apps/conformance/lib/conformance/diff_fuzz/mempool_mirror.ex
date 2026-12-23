defmodule Conformance.DiffFuzz.MempoolMirror do
  @moduledoc """
  Live shadow-mempool differential tap comparing cardano-node and Tonic over N2C.
  """

  alias Cbor.Annotated
  alias Conformance.DiffFuzz.{LtmClient, N2CClient}

  @magics %{mainnet: 764_824_073, preview: 2, preprod: 1, devnet: 42}

  @doc "Runs the live mempool mirror and returns the summary report map."
  def run(opts \\ []) do
    network = normalize_network(Keyword.get(opts, :network, :mainnet))

    magic =
      Keyword.get_lazy(opts, :network_magic, fn ->
        Map.fetch!(@magics, network)
      end)

    cnode_socket = Keyword.fetch!(opts, :cnode_socket)
    tonic_socket = Keyword.fetch!(opts, :tonic_socket)
    duration_minutes = Keyword.get(opts, :duration_minutes, 15)
    max_txs = normalize_max_txs(Keyword.get(opts, :max_txs, 200))
    mutate? = Keyword.get(opts, :mutate, true)
    repro_dir = Path.expand(Keyword.get(opts, :repro_dir, "tmp/mempool-mirror-repros"))
    report_path = Path.expand(Keyword.get(opts, :report_path, "data/mempool-mirror/report.json"))

    File.mkdir_p!(Path.dirname(report_path))
    File.mkdir_p!(repro_dir)

    started_ms = System.monotonic_time(:millisecond)
    deadline_ms = started_ms + trunc(duration_minutes * 60_000)

    state = %{
      network: network,
      network_magic: magic,
      cnode_socket: cnode_socket,
      tonic_socket: tonic_socket,
      mutate?: mutate?,
      max_txs: max_txs,
      deadline_ms: deadline_ms,
      started_ms: started_ms,
      started_at: iso_now(),
      repro_dir: repro_dir,
      report_path: report_path,
      oracle_ltm: LtmClient.new(:oracle_ltm, cnode_socket, network_magic: magic),
      oracle_check_ltm: LtmClient.new(:oracle_check_ltm, cnode_socket, network_magic: magic),
      tonic_ltm: LtmClient.new(:tonic_ltm, tonic_socket, network_magic: magic),
      oracle_n2c: N2CClient.new(:oracle_n2c, cnode_socket, network_magic: magic),
      tonic_n2c: N2CClient.new(:tonic_n2c, tonic_socket, network_magic: magic),
      seen: MapSet.new(),
      live_seen: 0,
      last_flushed_live_seen: 0,
      both_accept_n2n: 0,
      both_accept_n2c: 0,
      skipped_already_mined: 0,
      mutated_tested: 0,
      mutated_counts: %{},
      divergences: []
    }

    IO.puts(
      "MempoolMirror starting: network=#{network} max_txs=#{inspect(max_txs)} duration_minutes=#{duration_minutes} mutate=#{mutate?}"
    )

    final_state =
      try do
        run_loop(state)
      after
        :ok
      end

    close_all_clients(final_state)
    report = build_report(final_state)
    write_report!(report_path, report)
    print_scoreboard(report)
    report
  end

  @doc "Replays real transactions extracted from a cardano-node volatile directory with all adversarial mutations."
  def replay_volatile_dir(opts) when is_list(opts) do
    network = normalize_network(Keyword.get(opts, :network, :mainnet))

    magic =
      Keyword.get_lazy(opts, :network_magic, fn ->
        Map.fetch!(@magics, network)
      end)

    volatile_dir = Path.expand(Keyword.fetch!(opts, :replay_volatile_dir))
    cnode_socket = Keyword.fetch!(opts, :cnode_socket)
    tonic_socket = Keyword.fetch!(opts, :tonic_socket)
    max_txs = Keyword.get(opts, :replay_max_txs, 500)
    repro_dir = Path.expand(Keyword.get(opts, :repro_dir, "tmp/mempool-mirror-repros"))

    report_path =
      Path.expand(Keyword.get(opts, :report_path, "data/mempool-mirror/volatile_report.json"))

    File.mkdir_p!(Path.dirname(report_path))
    File.mkdir_p!(repro_dir)

    started_ms = System.monotonic_time(:millisecond)
    started_at = iso_now()

    oracle_slot = fetch_oracle_slot(cnode_socket, magic)
    txs = load_prioritized_volatile_txs(volatile_dir, max_txs)

    oracle_n2c = N2CClient.new(:oracle_n2c, cnode_socket, network_magic: magic)
    tonic_n2c = N2CClient.new(:tonic_n2c, tonic_socket, network_magic: magic)

    init_acc = %{
      oracle_n2c: oracle_n2c,
      tonic_n2c: tonic_n2c,
      orig_tested: 0,
      orig_counts: %{},
      mutated_tested: 0,
      mutated_counts: %{},
      divergences: [],
      repro_dir: repro_dir
    }

    final_acc =
      Enum.reduce(txs, init_acc, fn %{era_idx: era_idx, raw_tx: raw_tx, tx_id: tx_id}, acc ->
        tx_hex = Base.encode16(tx_id, case: :lower)

        {orig_res, next_o, next_t} =
          N2CClient.submit_both(acc.oracle_n2c, acc.tonic_n2c, era_idx, raw_tx, 15_000)

        orig_key = Atom.to_string(orig_res.status)

        acc1 = %{
          acc
          | oracle_n2c: next_o,
            tonic_n2c: next_t,
            orig_tested: acc.orig_tested + 1,
            orig_counts: Map.update(acc.orig_counts, orig_key, 1, &(&1 + 1))
        }

        acc2 =
          if orig_res.divergence? do
            div_entry = %{
              type: "volatile_orig_divergence",
              tx_id: tx_hex,
              era_idx: era_idx,
              status: orig_key,
              oracle_outcome: Atom.to_string(orig_res.oracle_outcome),
              oracle_reason: orig_res.oracle_reason,
              oracle_detail: orig_res.oracle_detail,
              tonic_outcome: Atom.to_string(orig_res.tonic_outcome),
              tonic_reason: orig_res.tonic_reason,
              tonic_detail: orig_res.tonic_detail
            }

            dump_live_repro!(acc1.repro_dir, tx_hex, raw_tx, div_entry)
            IO.puts("DIVERGENCE volatile orig tx #{tx_hex}: #{orig_key}")
            %{acc1 | divergences: [div_entry | acc1.divergences]}
          else
            acc1
          end

        raw_tx
        |> build_mutations(oracle_slot: oracle_slot)
        |> Enum.reduce(acc2, fn {mut_name, mut_raw}, m_acc ->
          {res, mo, mt} =
            N2CClient.submit_both(m_acc.oracle_n2c, m_acc.tonic_n2c, era_idx, mut_raw, 15_000)

          status_key = Atom.to_string(res.status)

          m_acc2 = %{
            m_acc
            | oracle_n2c: mo,
              tonic_n2c: mt,
              mutated_tested: m_acc.mutated_tested + 1,
              mutated_counts: Map.update(m_acc.mutated_counts, status_key, 1, &(&1 + 1))
          }

          if res.divergence? do
            div_entry = %{
              type: "volatile_mutation_divergence",
              mutation: mut_name,
              orig_tx_id: tx_hex,
              era_idx: era_idx,
              status: status_key,
              oracle_outcome: Atom.to_string(res.oracle_outcome),
              oracle_reason: res.oracle_reason,
              oracle_detail: res.oracle_detail,
              tonic_outcome: Atom.to_string(res.tonic_outcome),
              tonic_reason: res.tonic_reason,
              tonic_detail: res.tonic_detail
            }

            dump_mutation_repro!(
              m_acc2.repro_dir,
              "#{tx_hex}_#{mut_name}",
              raw_tx,
              mut_raw,
              div_entry
            )

            IO.puts("DIVERGENCE volatile mutation #{mut_name} on #{tx_hex}: #{status_key}")
            %{m_acc2 | divergences: [div_entry | m_acc2.divergences]}
          else
            m_acc2
          end
        end)
      end)

    N2CClient.close(final_acc.oracle_n2c)
    N2CClient.close(final_acc.tonic_n2c)

    elapsed_s = Float.round((System.monotonic_time(:millisecond) - started_ms) / 1_000.0, 2)

    report = %{
      mode: "volatile_replay",
      network: Atom.to_string(network),
      network_magic: magic,
      volatile_dir: volatile_dir,
      oracle_slot: oracle_slot,
      started_at: started_at,
      updated_at: iso_now(),
      elapsed_seconds: elapsed_s,
      orig_tested: final_acc.orig_tested,
      orig_counts: final_acc.orig_counts,
      mutated_tested: final_acc.mutated_tested,
      mutated_counts: final_acc.mutated_counts,
      total_divergences: length(final_acc.divergences),
      divergences: Enum.reverse(final_acc.divergences)
    }

    write_report!(report_path, report)
    IO.puts("\n=== VOLATILE BLOCK REPLAY SCOREBOARD ===")

    IO.puts(
      "Network: #{report.network} | Elapsed: #{report.elapsed_seconds}s | Oracle slot: #{inspect(oracle_slot)}"
    )

    IO.puts("Orig txs tested: #{report.orig_tested} counts=#{inspect(report.orig_counts)}")
    IO.puts("Mutations: tested=#{report.mutated_tested} counts=#{inspect(report.mutated_counts)}")
    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    report
  end

  @doc "Extracts individual wire transactions from concatenated cardano-node volatile CBOR blocks."
  def extract_block_txs(binary) when is_binary(binary) do
    do_extract_block_txs(binary, []) |> Enum.reverse()
  end

  defp do_extract_block_txs(<<>>, acc), do: acc

  defp do_extract_block_txs(bin, acc) do
    case Cbor.decode_prefix(bin, max_depth: Cbor.block_max_depth()) do
      {:ok, %Annotated{term: {:array, [%Annotated{term: {:uint, era_tag}}, block_ann]}}, rest}
      when era_tag >= 2 ->
        txs = extract_shelley_plus_block_txs(era_tag - 1, block_ann)
        do_extract_block_txs(rest, Enum.reverse(txs, acc))

      {:ok, _other, rest} ->
        do_extract_block_txs(rest, acc)

      {:error, _} ->
        acc
    end
  end

  defp extract_shelley_plus_block_txs(era_idx, %Annotated{term: block_term}) do
    elems =
      case block_term do
        {:array, items} -> items
        {:array_indef, items} -> items
        _ -> []
      end

    case elems do
      [_hdr, bodies_ann, wits_ann, aux_ann] ->
        build_block_tx_records(era_idx, bodies_ann, wits_ann, aux_ann, MapSet.new())

      [_hdr, bodies_ann, wits_ann, aux_ann, invalid_ann] ->
        invalid_set =
          invalid_ann
          |> unwrap_seq()
          |> Enum.reduce(MapSet.new(), fn
            %Annotated{term: {:uint, idx}}, set -> MapSet.put(set, idx)
            _, set -> set
          end)

        build_block_tx_records(era_idx, bodies_ann, wits_ann, aux_ann, invalid_set)

      _ ->
        []
    end
  end

  defp build_block_tx_records(era_idx, bodies_ann, wits_ann, aux_ann, invalid_set) do
    bodies = unwrap_seq(bodies_ann)
    wits = unwrap_seq(wits_ann)

    if length(bodies) != length(wits) or bodies == [] do
      []
    else
      aux_map = unwrap_uint_raw_map(aux_ann)
      has_invalid_flag? = era_idx >= 4

      bodies
      |> Enum.zip(wits)
      |> Enum.with_index()
      |> Enum.map(fn {{body_ann, wit_ann}, idx} ->
        aux_term = Map.get(aux_map, idx, {:simple, 22})

        raw_tx =
          if has_invalid_flag? do
            is_valid_term =
              if MapSet.member?(invalid_set, idx), do: {:simple, 20}, else: {:simple, 21}

            Cbor.encode(
              {:array, [{:raw, body_ann.raw}, {:raw, wit_ann.raw}, is_valid_term, aux_term]}
            )
          else
            Cbor.encode({:array, [{:raw, body_ann.raw}, {:raw, wit_ann.raw}, aux_term]})
          end

        %{
          era_idx: era_idx,
          raw_tx: raw_tx,
          tx_id: Crypto.blake2b_256(body_ann.raw),
          rich_score: score_tx_richness(body_ann, wit_ann)
        }
      end)
    end
  end

  defp unwrap_seq(%Annotated{term: {:tag, 258, inner}}), do: unwrap_seq(inner)
  defp unwrap_seq(%Annotated{term: {:array, items}}), do: items
  defp unwrap_seq(%Annotated{term: {:array_indef, items}}), do: items
  defp unwrap_seq(_), do: []

  defp unwrap_uint_raw_map(%Annotated{term: {:map, entries}}), do: collect_uint_raw_map(entries)

  defp unwrap_uint_raw_map(%Annotated{term: {:map_indef, entries}}),
    do: collect_uint_raw_map(entries)

  defp unwrap_uint_raw_map(_), do: %{}

  defp collect_uint_raw_map(entries) do
    Enum.reduce(entries, %{}, fn
      {%Annotated{term: {:uint, idx}}, %Annotated{raw: v_raw}}, acc ->
        Map.put(acc, idx, {:raw, v_raw})

      _, acc ->
        acc
    end)
  end

  defp score_tx_richness(body_ann, wit_ann) do
    body_score =
      case body_ann.term do
        {:map, entries} ->
          keys = MapSet.new(entries, fn {k, _} -> k.term end)

          if(MapSet.member?(keys, {:uint, 13}), do: 8, else: 0) +
            if(MapSet.member?(keys, {:uint, 16}), do: 4, else: 0) +
            if(MapSet.member?(keys, {:uint, 17}), do: 4, else: 0) +
            if(MapSet.member?(keys, {:uint, 18}), do: 4, else: 0)

        _ ->
          0
      end

    wit_score =
      case wit_ann.term do
        {:map, entries} ->
          has_redeemers =
            if Enum.any?(entries, fn {k, _} -> k.term == {:uint, 5} end), do: 16, else: 0

          multi_vk =
            case find_uint_entry(entries, 0) do
              {_idx, v_ann} ->
                if length(unwrap_seq(v_ann)) >= 2, do: 2, else: 0

              nil ->
                0
            end

          has_redeemers + multi_vk

        _ ->
          0
      end

    body_score + wit_score
  end

  defp fetch_oracle_slot(cnode_socket, magic) do
    ltm = LtmClient.new(:volatile_slot_ltm, cnode_socket, network_magic: magic)

    try do
      with {:ok, slot, ltm1} <- LtmClient.acquire(ltm, 10_000),
           {:ok, _ltm2} <- LtmClient.release(ltm1, 5_000) do
        slot
      else
        _ -> nil
      end
    after
      LtmClient.close(ltm)
    end
  end

  defp load_prioritized_volatile_txs(volatile_dir, max_txs) do
    files =
      volatile_dir
      |> Path.join("blocks-*.dat")
      |> Path.wildcard()
      |> Enum.sort(&(&1 >= &2))

    txs =
      files
      |> Enum.flat_map(fn path ->
        case File.read(path) do
          {:ok, bin} -> extract_block_txs(bin)
          _ -> []
        end
      end)
      |> Enum.uniq_by(& &1.tx_id)
      |> Enum.sort_by(& &1.rich_score, :desc)

    if is_integer(max_txs) and max_txs > 0 do
      Enum.take(txs, max_txs)
    else
      txs
    end
  end

  @doc "Generates deterministic adversarial CBOR mutations from a raw transaction."
  def build_mutations(raw_tx, opts \\ []) when is_binary(raw_tx) and is_list(opts) do
    base = [{"trailing_byte", raw_tx <> <<0xFF>>}]
    oracle_slot = Keyword.get(opts, :oracle_slot)

    case Cbor.decode(raw_tx, max_depth: Cbor.block_max_depth()) do
      {:ok, %Annotated{term: {:array, [body_ann, wit_ann | rest]}}} ->
        body_muts = mutate_body(body_ann, wit_ann, rest, oracle_slot)
        wit_muts = mutate_witness_set(body_ann, wit_ann, rest)
        top_muts = mutate_top_level(body_ann, wit_ann, rest)
        base ++ body_muts ++ wit_muts ++ top_muts

      _ ->
        base
    end
  end

  defp mutate_body(%Annotated{term: {:map, entries}}, wit_ann, rest, oracle_slot) do
    tail = Enum.map(rest, &{:raw, &1.raw})

    encode_body = fn raw_entries ->
      Cbor.encode({:array, [{:map, raw_entries}, {:raw, wit_ann.raw} | tail]})
    end

    fee_muts =
      case find_uint_entry(entries, 2) do
        {_idx, %Annotated{term: {:uint, fee}}} when fee > 0 ->
          [
            {"fee_minus_1", encode_body.(replace_uint_entry(entries, 2, {:uint, fee - 1}))},
            {"noncanonical_fee_uint64",
             encode_body.(replace_uint_entry(entries, 2, {:raw, <<27, fee::unsigned-big-64>>}))}
          ]

        _ ->
          []
      end

    ttl_zero_mut = [
      {"ttl_expired_zero", encode_body.(put_uint_entry(entries, 3, {:uint, 0}))}
    ]

    ttl_minus_1_mut =
      if is_integer(oracle_slot) and oracle_slot > 0 do
        [
          {"ttl_minus_1",
           encode_body.(put_uint_entry(entries, 3, {:uint, max(oracle_slot - 1, 0)}))}
        ]
      else
        []
      end

    future_start_slot = if(is_integer(oracle_slot), do: oracle_slot, else: 200_000_000) + 10_000

    validity_future_mut = [
      {"validity_start_future",
       encode_body.(put_uint_entry(entries, 8, {:uint, future_start_slot}))}
    ]

    drop_muts =
      [
        {13, "drop_collateral_input"},
        {16, "drop_collateral_return"},
        {18, "drop_ref_input"}
      ]
      |> Enum.flat_map(fn {key_int, label} ->
        case delete_uint_entry(entries, key_int) do
          {:ok, kept} -> [{label, encode_body.(kept)}]
          :none -> []
        end
      end)

    total_coll_mut =
      case find_uint_entry(entries, 17) do
        {_idx, %Annotated{term: {:uint, val}}} when val > 0 ->
          [
            {"total_collateral_minus_1",
             encode_body.(replace_uint_entry(entries, 17, {:uint, val - 1}))}
          ]

        _ ->
          []
      end

    dup_input_mut =
      case find_uint_entry(entries, 0) do
        {_idx, inputs_ann} ->
          case duplicate_first_item(inputs_ann) do
            {:ok, mutated_inputs} ->
              [{"dup_first_input", encode_body.(replace_uint_entry(entries, 0, mutated_inputs))}]

            :none ->
              []
          end

        nil ->
          []
      end

    fee_muts ++
      ttl_zero_mut ++
      ttl_minus_1_mut ++
      validity_future_mut ++
      drop_muts ++
      total_coll_mut ++
      dup_input_mut
  end

  defp mutate_body(_body_ann, _wit_ann, _rest, _oracle_slot), do: []

  defp mutate_witness_set(body_ann, %Annotated{term: {:map, wit_entries}}, rest) do
    tail = Enum.map(rest, &{:raw, &1.raw})

    encode_wits = fn raw_wits ->
      Cbor.encode({:array, [{:raw, body_ann.raw}, {:map, raw_wits} | tail]})
    end

    drop_mut =
      case delete_uint_entry(wit_entries, 0) do
        {:ok, kept} -> [{"drop_vkey_wits", encode_wits.(kept)}]
        :none -> []
      end

    drop_last_mut =
      case find_uint_entry(wit_entries, 0) do
        {_idx, v_ann} ->
          case drop_last_vk_item(v_ann) do
            {:ok, :empty} ->
              case delete_uint_entry(wit_entries, 0) do
                {:ok, kept} -> [{"drop_last_vkey_wit", encode_wits.(kept)}]
                :none -> []
              end

            {:ok, mutated_v} ->
              [
                {"drop_last_vkey_wit",
                 encode_wits.(replace_uint_entry(wit_entries, 0, mutated_v))}
              ]

            :none ->
              []
          end

        nil ->
          []
      end

    sig_muts =
      case find_uint_entry(wit_entries, 0) do
        nil ->
          []

        {_idx, v_ann} ->
          [
            {"sig_truncated_63b", fn sig -> binary_part(sig, 0, 63) end},
            {"sig_corrupt_1bit",
             fn <<b, tail_bytes::binary>> -> <<Bitwise.bxor(b, 1), tail_bytes::binary>> end}
          ]
          |> Enum.flat_map(fn {label, mut_fn} ->
            case mutate_first_vk_sig(v_ann, mut_fn) do
              {:ok, mutated_v} ->
                [{label, encode_wits.(replace_uint_entry(wit_entries, 0, mutated_v))}]

              :none ->
                []
            end
          end)
      end

    redeemer_muts =
      case find_uint_entry(wit_entries, 5) do
        nil ->
          []

        {_idx, redeemers_ann} ->
          [
            {"exunits_mem_minus_1", :mem},
            {"exunits_steps_minus_1", :steps}
          ]
          |> Enum.flat_map(fn {label, field} ->
            case mutate_first_redeemer(redeemers_ann, field) do
              {:ok, mutated_r} ->
                [{label, encode_wits.(replace_uint_entry(wit_entries, 5, mutated_r))}]

              :none ->
                []
            end
          end)
      end

    drop_mut ++ drop_last_mut ++ sig_muts ++ redeemer_muts
  end

  defp mutate_witness_set(_body_ann, _wit_ann, _rest), do: []

  defp mutate_top_level(body_ann, wit_ann, [is_valid_ann, aux_ann]) do
    case is_valid_ann.term do
      {:simple, 21} ->
        [
          {"flip_is_valid",
           Cbor.encode(
             {:array,
              [{:raw, body_ann.raw}, {:raw, wit_ann.raw}, {:simple, 20}, {:raw, aux_ann.raw}]}
           )}
        ]

      {:simple, 20} ->
        [
          {"flip_is_valid",
           Cbor.encode(
             {:array,
              [{:raw, body_ann.raw}, {:raw, wit_ann.raw}, {:simple, 21}, {:raw, aux_ann.raw}]}
           )}
        ]

      _ ->
        []
    end
  end

  defp mutate_top_level(_body_ann, _wit_ann, _rest), do: []

  defp find_uint_entry(entries, key_int) do
    case Enum.find_index(entries, fn {k_ann, _v_ann} -> k_ann.term == {:uint, key_int} end) do
      nil ->
        nil

      idx ->
        {_k_ann, v_ann} = Enum.at(entries, idx)
        {idx, v_ann}
    end
  end

  defp preserve_entries(entries) do
    Enum.map(entries, fn {k, v} -> {{:raw, k.raw}, {:raw, v.raw}} end)
  end

  defp replace_uint_entry(entries, key_int, new_val_term) do
    idx = Enum.find_index(entries, fn {k_ann, _v_ann} -> k_ann.term == {:uint, key_int} end)
    {k_ann, _v_ann} = Enum.at(entries, idx)

    entries
    |> preserve_entries()
    |> List.replace_at(idx, {{:raw, k_ann.raw}, new_val_term})
  end

  defp put_uint_entry(entries, key_int, new_val_term) do
    case find_uint_entry(entries, key_int) do
      nil -> preserve_entries(entries) ++ [{{:uint, key_int}, new_val_term}]
      _ -> replace_uint_entry(entries, key_int, new_val_term)
    end
  end

  defp delete_uint_entry(entries, key_int) do
    if Enum.any?(entries, fn {k_ann, _v_ann} -> k_ann.term == {:uint, key_int} end) do
      kept =
        entries
        |> Enum.reject(fn {k_ann, _v_ann} -> k_ann.term == {:uint, key_int} end)
        |> preserve_entries()

      {:ok, kept}
    else
      :none
    end
  end

  defp duplicate_first_item(%Annotated{
         term: {:tag, 258, %Annotated{term: {:array, [first | _] = items}}}
       }) do
    {:ok, {:tag, 258, {:array, [{:raw, first.raw} | Enum.map(items, &{:raw, &1.raw})]}}}
  end

  defp duplicate_first_item(%Annotated{term: {:array, [first | _] = items}}) do
    {:ok, {:array, [{:raw, first.raw} | Enum.map(items, &{:raw, &1.raw})]}}
  end

  defp duplicate_first_item(_), do: :none

  defp drop_last_vk_item(%Annotated{term: {:tag, 258, %Annotated{term: {:array, items}}}}) do
    case items do
      [_only] -> {:ok, :empty}
      [_ | _] -> {:ok, {:tag, 258, {:array, items |> Enum.drop(-1) |> Enum.map(&{:raw, &1.raw})}}}
      _ -> :none
    end
  end

  defp drop_last_vk_item(%Annotated{term: {:array, items}}) do
    case items do
      [_only] -> {:ok, :empty}
      [_ | _] -> {:ok, {:array, items |> Enum.drop(-1) |> Enum.map(&{:raw, &1.raw})}}
      _ -> :none
    end
  end

  defp drop_last_vk_item(_), do: :none

  defp mutate_first_redeemer(%Annotated{term: {:map, r_entries}}, field) do
    idx =
      Enum.find_index(r_entries, fn {_k_ann, v_ann} ->
        match?({:ok, _}, mutate_redeemer_map_val(v_ann, field))
      end)

    case idx do
      nil ->
        :none

      i ->
        {k_ann, v_ann} = Enum.at(r_entries, i)
        {:ok, mutated_val} = mutate_redeemer_map_val(v_ann, field)

        raw_entries =
          r_entries
          |> preserve_entries()
          |> List.replace_at(i, {{:raw, k_ann.raw}, mutated_val})

        {:ok, {:map, raw_entries}}
    end
  end

  defp mutate_first_redeemer(%Annotated{term: {:array, r_items}}, field) do
    idx =
      Enum.find_index(r_items, fn item_ann ->
        match?({:ok, _}, mutate_redeemer_array_item(item_ann, field))
      end)

    case idx do
      nil ->
        :none

      i ->
        {:ok, mutated_item} = mutate_redeemer_array_item(Enum.at(r_items, i), field)

        raw_items =
          r_items
          |> Enum.map(&{:raw, &1.raw})
          |> List.replace_at(i, mutated_item)

        {:ok, {:array, raw_items}}
    end
  end

  defp mutate_first_redeemer(_, _field), do: :none

  defp mutate_redeemer_map_val(
         %Annotated{
           term:
             {:array,
              [
                data_ann,
                %Annotated{term: {:array, [mem_ann, steps_ann]}}
              ]}
         },
         field
       ) do
    with {:ok, ex_pair} <- decrement_exunits_pair(mem_ann, steps_ann, field) do
      {:ok, {:array, [{:raw, data_ann.raw}, ex_pair]}}
    end
  end

  defp mutate_redeemer_map_val(_, _field), do: :none

  defp mutate_redeemer_array_item(
         %Annotated{
           term:
             {:array,
              [
                tag_ann,
                idx_ann,
                data_ann,
                %Annotated{term: {:array, [mem_ann, steps_ann]}}
              ]}
         },
         field
       ) do
    with {:ok, ex_pair} <- decrement_exunits_pair(mem_ann, steps_ann, field) do
      {:ok, {:array, [{:raw, tag_ann.raw}, {:raw, idx_ann.raw}, {:raw, data_ann.raw}, ex_pair]}}
    end
  end

  defp mutate_redeemer_array_item(_, _field), do: :none

  defp decrement_exunits_pair(
         %Annotated{term: {:uint, mem}},
         %Annotated{raw: steps_raw},
         :mem
       )
       when mem > 0 do
    {:ok, {:array, [{:uint, mem - 1}, {:raw, steps_raw}]}}
  end

  defp decrement_exunits_pair(
         %Annotated{raw: mem_raw},
         %Annotated{term: {:uint, steps}},
         :steps
       )
       when steps > 0 do
    {:ok, {:array, [{:raw, mem_raw}, {:uint, steps - 1}]}}
  end

  defp decrement_exunits_pair(_, _, _), do: :none

  defp mutate_first_vk_sig(
         %Annotated{term: {:tag, 258, %Annotated{term: {:array, items}}}},
         mut_fn
       ) do
    case mutate_first_vk_list(items, mut_fn) do
      {:ok, mutated_items} -> {:ok, {:tag, 258, {:array, mutated_items}}}
      :none -> :none
    end
  end

  defp mutate_first_vk_sig(%Annotated{term: {:array, items}}, mut_fn) do
    case mutate_first_vk_list(items, mut_fn) do
      {:ok, mutated_items} -> {:ok, {:array, mutated_items}}
      :none -> :none
    end
  end

  defp mutate_first_vk_sig(_, _mut_fn), do: :none

  defp mutate_first_vk_list(
         [%Annotated{term: {:array, [vk_ann, %Annotated{term: {:bytes, sig}}]}} | rest],
         mut_fn
       )
       when byte_size(sig) == 64 do
    mut_first = {:array, [{:raw, vk_ann.raw}, {:bytes, mut_fn.(sig)}]}
    {:ok, [mut_first | Enum.map(rest, &{:raw, &1.raw})]}
  end

  defp mutate_first_vk_list(_, _mut_fn), do: :none

  defp run_loop(state) do
    if stop?(state) do
      state
    else
      case acquire_initial_or_await(state) do
        {:ok, oracle_slot, entries, next_state} ->
          processed_state =
            entries
            |> process_entries(oracle_slot, next_state)
            |> maybe_flush_report()

          run_loop(processed_state)

        {:timeout, next_state} ->
          run_loop(next_state)

        {:error, reason, next_state} ->
          IO.puts("MempoolMirror reconnecting oracle_ltm after #{inspect(reason)}...")
          Process.sleep(500)
          closed_oracle = LtmClient.close(next_state.oracle_ltm)
          run_loop(%{next_state | oracle_ltm: closed_oracle})
      end
    end
  end

  defp acquire_initial_or_await(state) do
    case state.oracle_ltm.state do
      :idle ->
        with {:ok, slot, ltm1} <- LtmClient.acquire(state.oracle_ltm, 15_000),
             {:ok, entries, ltm2} <- LtmClient.drain_snapshot(ltm1, 15_000) do
          {:ok, slot, entries, %{state | oracle_ltm: ltm2}}
        else
          {:error, :timeout, ltm_err} -> {:timeout, %{state | oracle_ltm: ltm_err}}
          {:error, reason, ltm_err} -> {:error, reason, %{state | oracle_ltm: ltm_err}}
        end

      :acquired ->
        run_await_acquire(state)

      :acquiring ->
        run_await_acquire(state)
    end
  end

  defp run_await_acquire(state) do
    remaining =
      max(1_000, min(60_000, state.deadline_ms - System.monotonic_time(:millisecond)))

    with {:ok, slot, ltm1} <- LtmClient.await_acquire(state.oracle_ltm, remaining),
         {:ok, entries, ltm2} <- LtmClient.drain_snapshot(ltm1, 15_000) do
      {:ok, slot, entries, %{state | oracle_ltm: ltm2}}
    else
      {:error, :timeout, ltm_err} -> {:timeout, %{state | oracle_ltm: ltm_err}}
      {:error, reason, ltm_err} -> {:error, reason, %{state | oracle_ltm: ltm_err}}
    end
  end

  defp process_entries([], _oracle_slot, state), do: state

  defp process_entries([entry | rest], oracle_slot, state) do
    if stop?(state) do
      state
    else
      tx_id = compute_tx_id(entry.raw_tx)

      next_state =
        if MapSet.member?(state.seen, tx_id) do
          state
        else
          state
          |> Map.update!(:seen, &MapSet.put(&1, tx_id))
          |> Map.update!(:live_seen, &(&1 + 1))
          |> verify_live_tx(entry, tx_id, oracle_slot)
          |> maybe_run_mutations(entry, tx_id, oracle_slot)
        end

      process_entries(rest, oracle_slot, next_state)
    end
  end

  defp verify_live_tx(state, %{era_idx: era_idx, raw_tx: raw_tx}, tx_id, oracle_slot) do
    case check_tonic_has_tx(state.tonic_ltm, era_idx, tx_id, oracle_slot, 3_000) do
      {:ok, true, tonic_ltm2} ->
        %{state | tonic_ltm: tonic_ltm2, both_accept_n2n: state.both_accept_n2n + 1}

      {:ok, false, tonic_ltm2} ->
        submit_live_fallback(
          %{state | tonic_ltm: tonic_ltm2},
          era_idx,
          raw_tx,
          tx_id,
          oracle_slot
        )

      {:error, _reason, tonic_ltm2} ->
        submit_live_fallback(
          %{state | tonic_ltm: tonic_ltm2},
          era_idx,
          raw_tx,
          tx_id,
          oracle_slot
        )
    end
  end

  defp check_tonic_has_tx(tonic_ltm, era_idx, tx_id, oracle_slot, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_check_tonic_has_tx(tonic_ltm, era_idx, tx_id, oracle_slot, deadline)
  end

  defp do_check_tonic_has_tx(tonic_ltm, era_idx, tx_id, oracle_slot, deadline) do
    with {:ok, t_slot, ltm1} <- LtmClient.acquire(tonic_ltm, 5_000),
         {:ok, has?, ltm2} <- LtmClient.has_tx?(ltm1, era_idx, tx_id, 5_000),
         {:ok, ltm3} <- LtmClient.release(ltm2, 5_000) do
      cond do
        has? ->
          {:ok, true, ltm3}

        t_slot > oracle_slot or System.monotonic_time(:millisecond) >= deadline ->
          {:ok, false, ltm3}

        true ->
          Process.sleep(150)
          do_check_tonic_has_tx(ltm3, era_idx, tx_id, oracle_slot, deadline)
      end
    else
      {:error, reason, closed_ltm} ->
        {:error, reason, closed_ltm}
    end
  end

  defp submit_live_fallback(state, era_idx, raw_tx, tx_id, oracle_slot) do
    case N2CClient.submit_tx(state.tonic_n2c, era_idx, raw_tx, 15_000) do
      {:accept, nil, next_tonic_n2c} ->
        %{state | tonic_n2c: next_tonic_n2c, both_accept_n2c: state.both_accept_n2c + 1}

      {outcome, reason_raw, next_tonic_n2c} ->
        updated = %{state | tonic_n2c: next_tonic_n2c}

        case check_oracle_still_has(updated.oracle_check_ltm, era_idx, tx_id, oracle_slot) do
          {:mined_race, next_check_ltm} ->
            %{
              updated
              | oracle_check_ltm: next_check_ltm,
                skipped_already_mined: updated.skipped_already_mined + 1
            }

          {:confirmed, next_check_ltm} ->
            tx_hex = Base.encode16(tx_id, case: :lower)
            {label, detail} = summarize_outcome(outcome, reason_raw)

            div_entry = %{
              type: "oracle_accept_vs_tonic_reject",
              tx_id: tx_hex,
              era_idx: era_idx,
              oracle_slot: oracle_slot,
              tonic_outcome: Atom.to_string(outcome),
              tonic_reason: label,
              tonic_detail: detail
            }

            dump_live_repro!(updated.repro_dir, tx_hex, raw_tx, div_entry)
            IO.puts("DIVERGENCE live tx #{tx_hex}: tonic=#{outcome} (#{label})")

            %{
              updated
              | oracle_check_ltm: next_check_ltm,
                divergences: [div_entry | updated.divergences]
            }
        end
    end
  end

  defp check_oracle_still_has(oracle_check_ltm, era_idx, tx_id, prev_slot) do
    with {:ok, new_slot, ltm1} <- LtmClient.acquire(oracle_check_ltm, 10_000),
         {:ok, has?, ltm2} <- LtmClient.has_tx?(ltm1, era_idx, tx_id, 10_000),
         {:ok, ltm3} <- LtmClient.release(ltm2, 10_000) do
      if not has? and new_slot > prev_slot do
        {:mined_race, ltm3}
      else
        {:confirmed, ltm3}
      end
    else
      {:error, _reason, closed_ltm} ->
        {:confirmed, closed_ltm}
    end
  end

  defp maybe_run_mutations(%{mutate?: false} = state, _entry, _tx_id, _oracle_slot), do: state

  defp maybe_run_mutations(state, %{era_idx: era_idx, raw_tx: raw_tx}, tx_id, oracle_slot) do
    tx_hex = Base.encode16(tx_id, case: :lower)

    raw_tx
    |> build_mutations(oracle_slot: oracle_slot)
    |> Enum.reduce(state, fn {mut_name, mut_raw}, acc ->
      {res, next_o, next_t} =
        N2CClient.submit_both(acc.oracle_n2c, acc.tonic_n2c, era_idx, mut_raw, 15_000)

      status_key = Atom.to_string(res.status)

      acc2 = %{
        acc
        | oracle_n2c: next_o,
          tonic_n2c: next_t,
          mutated_tested: acc.mutated_tested + 1,
          mutated_counts: Map.update(acc.mutated_counts, status_key, 1, &(&1 + 1))
      }

      if res.divergence? do
        div_entry = %{
          type: "mutation_divergence",
          mutation: mut_name,
          orig_tx_id: tx_hex,
          era_idx: era_idx,
          status: status_key,
          oracle_outcome: Atom.to_string(res.oracle_outcome),
          oracle_reason: res.oracle_reason,
          oracle_detail: res.oracle_detail,
          tonic_outcome: Atom.to_string(res.tonic_outcome),
          tonic_reason: res.tonic_reason,
          tonic_detail: res.tonic_detail
        }

        dump_mutation_repro!(acc2.repro_dir, "#{tx_hex}_#{mut_name}", raw_tx, mut_raw, div_entry)
        IO.puts("DIVERGENCE mutation #{mut_name} on #{tx_hex}: #{status_key}")
        %{acc2 | divergences: [div_entry | acc2.divergences]}
      else
        acc2
      end
    end)
  end

  defp summarize_outcome(:disconnect, reason),
    do: {"disconnect:#{inspect(reason)}", [inspect(reason)]}

  defp summarize_outcome(:reject, ann), do: N2CClient.classify_tonic(ann)

  defp compute_tx_id(raw_tx) do
    case Cbor.decode(raw_tx, max_depth: Cbor.block_max_depth()) do
      {:ok, %Annotated{term: {:array, [body_ann | _]}}} -> Crypto.blake2b_256(body_ann.raw)
      _ -> Crypto.blake2b_256(raw_tx)
    end
  end

  defp dump_live_repro!(repro_dir, id, raw_tx, meta) do
    dir = Path.join(repro_dir, id)
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "tx.cbor"), raw_tx)
    File.write!(Path.join(dir, "meta.json"), JSON.encode!(meta))
  end

  defp dump_mutation_repro!(repro_dir, id, orig_tx, mut_tx, meta) do
    dir = Path.join(repro_dir, id)
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "orig_tx.cbor"), orig_tx)
    File.write!(Path.join(dir, "mutated_tx.cbor"), mut_tx)
    File.write!(Path.join(dir, "meta.json"), JSON.encode!(meta))
  end

  @doc false
  def stop?(state) do
    time_up? = System.monotonic_time(:millisecond) >= state.deadline_ms

    count_up? =
      is_integer(state.max_txs) and state.max_txs > 0 and state.live_seen >= state.max_txs

    time_up? or count_up?
  end

  defp maybe_flush_report(state) do
    should_flush? =
      state.live_seen > 0 and
        (state.last_flushed_live_seen == 0 or
           state.live_seen - state.last_flushed_live_seen >= 25)

    if should_flush? do
      write_report!(state.report_path, build_report(state))
      %{state | last_flushed_live_seen: state.live_seen}
    else
      state
    end
  end

  defp normalize_max_txs(0), do: :infinity
  defp normalize_max_txs(nil), do: :infinity
  defp normalize_max_txs(:infinity), do: :infinity
  defp normalize_max_txs(val) when is_integer(val) and val > 0, do: val

  defp build_report(state) do
    elapsed_s = Float.round((System.monotonic_time(:millisecond) - state.started_ms) / 1_000.0, 2)

    %{
      network: Atom.to_string(state.network),
      network_magic: state.network_magic,
      started_at: state.started_at,
      updated_at: iso_now(),
      elapsed_seconds: elapsed_s,
      max_txs: if(state.max_txs == :infinity, do: "unlimited", else: state.max_txs),
      live_seen: state.live_seen,
      both_accept_n2n: state.both_accept_n2n,
      both_accept_n2c: state.both_accept_n2c,
      skipped_already_mined: state.skipped_already_mined,
      mutated_tested: state.mutated_tested,
      mutated_counts: state.mutated_counts,
      total_divergences: length(state.divergences),
      divergences: Enum.reverse(state.divergences)
    }
  end

  defp write_report!(path, report) do
    File.write!(path, JSON.encode!(report))
  end

  defp close_all_clients(state) do
    LtmClient.close(state.oracle_ltm)
    LtmClient.close(state.oracle_check_ltm)
    LtmClient.close(state.tonic_ltm)
    N2CClient.close(state.oracle_n2c)
    N2CClient.close(state.tonic_n2c)
    :ok
  end

  defp print_scoreboard(report) do
    IO.puts("\n=== LIVE MEMPOOL MIRROR SCOREBOARD ===")

    IO.puts(
      "Network: #{report.network} | Elapsed: #{report.elapsed_seconds}s | Live seen: #{report.live_seen}"
    )

    IO.puts(
      "Live Parity: both_accept_n2n=#{report.both_accept_n2n} both_accept_n2c=#{report.both_accept_n2c} skipped_mined=#{report.skipped_already_mined}"
    )

    IO.puts("Mutations: tested=#{report.mutated_tested} counts=#{inspect(report.mutated_counts)}")

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
  end

  defp normalize_network(net) when is_atom(net) and is_map_key(@magics, net), do: net

  defp normalize_network(net) when is_binary(net) do
    case String.downcase(net) do
      "mainnet" -> :mainnet
      "preview" -> :preview
      "preprod" -> :preprod
      "devnet" -> :devnet
      other -> raise ArgumentError, "Unsupported network: #{inspect(other)}"
    end
  end

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end
end
