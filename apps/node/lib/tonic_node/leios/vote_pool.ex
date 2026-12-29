defmodule TonicNode.Leios.VotePool do
  use GenServer

  alias Consensus.Leios.{BlsCert, Committee}
  alias TonicNode.{ChainDB, Log, Metrics}

  defmodule SecretKey do
    defstruct [:skey, :vkey, :vkey_compressed]

    defimpl Inspect do
      def inspect(key, opts) do
        Inspect.Any.inspect(%{key | skey: "REDACTED"}, opts)
      end
    end
  end

  @max_tracked_rbs 64
  @max_invalid_votes 4_096
  @max_verify_workers 4
  @max_pending_batches 64

  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  def set_bls_keys(server, bls_keys) when is_list(bls_keys) do
    put_pool_bls_keys(server, :default, bls_keys)
  end

  def put_pool_bls_keys(nil, _pool_id, _bls_keys), do: :ok

  def put_pool_bls_keys(server, pool_id, bls_keys) when is_list(bls_keys) do
    GenServer.call(server, {:put_pool_bls_keys, pool_id, bls_keys}, 10_000)
  catch
    :exit, _ -> :ok
  end

  def delete_pool_bls_keys(nil, _pool_id), do: :ok

  def delete_pool_bls_keys(server, pool_id) do
    GenServer.call(server, {:delete_pool_bls_keys, pool_id}, 10_000)
  catch
    :exit, _ -> :ok
  end

  def subscribe(server, pid \\ self()) when is_pid(pid) do
    GenServer.call(server, {:subscribe, pid}, 10_000)
  end

  def unsubscribe(server, pid \\ self()) when is_pid(pid) do
    GenServer.call(server, {:unsubscribe, pid}, 10_000)
  catch
    :exit, _ -> :ok
  end

  def broadcast_event(server, event) do
    GenServer.cast(server, {:broadcast_event, event})
  end

  def enqueue_votes(nil, _votes), do: :ok
  def enqueue_votes(_server, []), do: :ok

  def enqueue_votes(server, votes) when is_list(votes) do
    GenServer.cast(server, {:enqueue_votes, votes})
  end

  def record_votes(server, votes) when is_list(votes) do
    GenServer.call(server, {:record_votes, votes}, 30_000)
  end

  def cert_for(server, rb_hash) when is_binary(rb_hash) and byte_size(rb_hash) == 32 do
    GenServer.call(server, {:cert_for, rb_hash}, 5_000)
  catch
    :exit, _ -> :not_found
  end

  def maybe_vote(server, rb_hash) when is_binary(rb_hash) and byte_size(rb_hash) == 32 do
    GenServer.call(server, {:maybe_vote, rb_hash}, 30_000)
  catch
    :exit, _ -> :ok
  end

  @impl true
  def init(opts) do
    chain_db = Keyword.fetch!(opts, :chain_db)
    metrics = Keyword.get(opts, :metrics)
    bls_keys = opts |> Keyword.get(:bls_keys, []) |> wrap_bls_keys()
    bls_keys_by_pool = if bls_keys == [], do: %{}, else: %{default: bls_keys}
    tau = resolve_tau(Keyword.get(opts, :leios_params), Keyword.get(opts, :tau))

    {:ok,
     %{
       chain_db: chain_db,
       metrics: metrics,
       bls_keys: bls_keys,
       bls_keys_by_pool: bls_keys_by_pool,
       tau: tau,
       votes_by_rb: %{},
       certs_by_rb: %{},
       cast_rbs: MapSet.new(),
       rb_order: :queue.new(),
       rb_count: 0,
       invalid_votes: MapSet.new(),
       invalid_order: :queue.new(),
       invalid_count: 0,
       active_workers: 0,
       pending_batches: :queue.new(),
       pending_count: 0,
       in_flight_jobs: %{},
       worker_refs: %{},
       next_job_id: 1,
       subscribers: %{}
     }}
  end

  @impl true
  def format_status(status) when is_map(status) do
    Map.update(status, :state, nil, fn
      state when is_map(state) ->
        state
        |> Map.update(:bls_keys, [], fn keys ->
          Enum.map(keys, &Map.put(&1, :skey, "REDACTED"))
        end)
        |> Map.update(:bls_keys_by_pool, %{}, fn by_pool ->
          Map.new(by_pool, fn {k, keys} ->
            {k, Enum.map(keys, &Map.put(&1, :skey, "REDACTED"))}
          end)
        end)

      other ->
        other
    end)
  end

  @impl true
  def handle_call({:put_pool_bls_keys, pool_id, bls_keys}, _from, state) do
    wrapped = wrap_bls_keys(bls_keys)

    next_by_pool =
      if wrapped == [] do
        Map.delete(state.bls_keys_by_pool, pool_id)
      else
        Map.put(state.bls_keys_by_pool, pool_id, wrapped)
      end

    {:reply, :ok, %{state | bls_keys_by_pool: next_by_pool, bls_keys: flatten_pool_bls_keys(next_by_pool)}}
  end

  def handle_call({:delete_pool_bls_keys, pool_id}, _from, state) do
    next_by_pool = Map.delete(state.bls_keys_by_pool, pool_id)
    {:reply, :ok, %{state | bls_keys_by_pool: next_by_pool, bls_keys: flatten_pool_bls_keys(next_by_pool)}}
  end

  def handle_call({:subscribe, pid}, _from, state) do
    if Enum.any?(state.subscribers, fn {_ref, sub_pid} -> sub_pid == pid end) do
      {:reply, :ok, state}
    else
      ref = Process.monitor(pid)
      {:reply, :ok, %{state | subscribers: Map.put(state.subscribers, ref, pid)}}
    end
  end

  def handle_call({:unsubscribe, pid}, _from, state) do
    next_subs =
      Enum.reduce(state.subscribers, state.subscribers, fn {ref, sub_pid}, acc ->
        if sub_pid == pid do
          Process.demonitor(ref, [:flush])
          Map.delete(acc, ref)
        else
          acc
        end
      end)

    {:reply, :ok, %{state | subscribers: next_subs}}
  end

  def handle_call({:cert_for, rb_hash}, _from, state) do
    case Map.fetch(state.certs_by_rb, rb_hash) do
      {:ok, cert} -> {:reply, {:ok, cert}, state}
      :error -> {:reply, :not_found, state}
    end
  end

  def handle_call({:record_votes, []}, _from, state), do: {:reply, :ok, state}

  def handle_call({:record_votes, votes}, from, state) do
    enqueue_vote_batch(votes, from, state)
  end

  def handle_call({:maybe_vote, _rb_hash}, _from, %{bls_keys: []} = state) do
    {:reply, :ok, state}
  end

  def handle_call({:maybe_vote, rb_hash}, _from, state) do
    if MapSet.member?(state.cast_rbs, rb_hash) do
      {:reply, :ok, state}
    else
      case ChainDB.leios_committee(state.chain_db) do
        {:ok, %Committee{size: size} = committee, _seats} when size > 0 ->
          my_votes = sign_matching_seats(rb_hash, committee, state.bls_keys)
          state_with_rb = track_rb(state, rb_hash)
          state_with_cast = %{state_with_rb | cast_rbs: MapSet.put(state_with_rb.cast_rbs, rb_hash)}

          if my_votes == [] do
            {:reply, :ok, state_with_cast}
          else
            {next_state, accepted_rev, touched} =
              Enum.reduce(my_votes, {state_with_cast, [], MapSet.new()}, fn vote,
                                                                           {st, acc, rb_set} ->
                {st2, inserted?} = insert_verified_vote(vote, st)

                if inserted? do
                  {st2, [vote | acc], MapSet.put(rb_set, vote.rb_hash)}
                else
                  {st2, acc, rb_set}
                end
              end)

            next_state = maybe_aggregate_touched(next_state, touched, committee)
            cast_list = Enum.reverse(accepted_rev)

            if cast_list != [] do
              Metrics.inc_counter(next_state.metrics, :tonic_leios_votes_cast_total, length(cast_list))

              Log.info("leios", "votes_cast", %{
                rb_hash: Base.encode16(rb_hash, case: :lower),
                count: length(cast_list)
              })

              notify_subscribers(next_state.subscribers, {:votes, cast_list})
            end

            {:reply, :ok, next_state}
          end

        _ ->
          {:reply, :ok, state}
      end
    end
  end

  @impl true
  def handle_cast({:broadcast_event, event}, state) do
    notify_subscribers(state.subscribers, event)
    {:noreply, state}
  end

  def handle_cast({:enqueue_votes, votes}, state) do
    case enqueue_vote_batch(votes, nil, state) do
      {:noreply, next_state} -> {:noreply, next_state}
      {:reply, :ok, next_state} -> {:noreply, next_state}
    end
  end

  @impl true
  def handle_info({:verify_batch_done, job_id, results}, state) do
    case Map.pop(state.in_flight_jobs, job_id) do
      {nil, _jobs} ->
        {:noreply, state}

      {%{from: from, ref: ref, committee: committee}, next_jobs} ->
        Process.demonitor(ref, [:flush])

        next_state =
          %{
            state
            | in_flight_jobs: next_jobs,
              worker_refs: Map.delete(state.worker_refs, ref),
              active_workers: max(state.active_workers - 1, 0)
          }

        {next_state, accepted_rev, touched} =
          Enum.reduce(results, {next_state, [], MapSet.new()}, fn
            {:valid, vote}, {st, acc, rb_set} ->
              {st2, inserted?} = insert_verified_vote(vote, st)

              if inserted? do
                {st2, [vote | acc], MapSet.put(rb_set, vote.rb_hash)}
              else
                {st2, acc, rb_set}
              end

            {:invalid, invalid_key}, {st, acc, rb_set} ->
              {record_invalid_vote(st, invalid_key), acc, rb_set}
          end)

        next_state = maybe_aggregate_touched(next_state, touched, committee)

        if accepted_rev != [] do
          notify_subscribers(next_state.subscribers, {:votes, Enum.reverse(accepted_rev)})
        end

        if from != nil, do: GenServer.reply(from, :ok)
        {:noreply, pump_verify_queue(next_state)}
    end
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.worker_refs, ref) do
      {nil, _refs} ->
        {:noreply, %{state | subscribers: Map.delete(state.subscribers, ref)}}

      {job_id, next_worker_refs} ->
        {job, next_jobs} = Map.pop(state.in_flight_jobs, job_id)
        if job != nil and job.from != nil, do: GenServer.reply(job.from, :ok)

        next_state = %{
          state
          | worker_refs: next_worker_refs,
            in_flight_jobs: next_jobs,
            active_workers: max(state.active_workers - 1, 0)
        }

        {:noreply, pump_verify_queue(next_state)}
    end
  end

  defp enqueue_vote_batch(votes, from, state) do
    if from == nil and state.pending_count >= @max_pending_batches do
      {:noreply, state}
    else
      case ChainDB.leios_committee(state.chain_db) do
        {:ok, %Committee{size: size} = committee, _seats} when size > 0 ->
          filtered = filter_candidate_votes(votes, committee, state)

          if filtered == [] do
            if from != nil, do: {:reply, :ok, state}, else: {:noreply, state}
          else
            job = %{from: from, votes: filtered, committee: committee}

            queued = %{
              state
              | pending_batches: :queue.in(job, state.pending_batches),
                pending_count: state.pending_count + 1
            }

            {:noreply, pump_verify_queue(queued)}
          end

        _ ->
          if from != nil, do: {:reply, :ok, state}, else: {:noreply, state}
      end
    end
  end

  defp filter_candidate_votes(votes, %Committee{size: size} = committee, state) do
    {rev, _seen_batch} =
      Enum.reduce(votes, {[], MapSet.new()}, fn
        %{rb_hash: rb_hash, voter_id: voter_id, signature: sig}, {acc, seen_batch}
        when is_binary(rb_hash) and byte_size(rb_hash) == 32 and is_integer(voter_id) and
               voter_id >= 0 and voter_id < size and is_binary(sig) and byte_size(sig) == 48 ->
          dedup_key = {rb_hash, voter_id, sig}
          existing = Map.get(state.votes_by_rb, rb_hash, %{})
          seat = Committee.seat_for(committee, voter_id)

          cond do
            seat == nil or seat.bls_vkey == nil ->
              {acc, seen_batch}

            Map.has_key?(existing, voter_id) ->
              {acc, seen_batch}

            MapSet.member?(state.invalid_votes, dedup_key) ->
              {acc, seen_batch}

            MapSet.member?(seen_batch, dedup_key) ->
              {acc, seen_batch}

            true ->
              vote = %{rb_hash: rb_hash, voter_id: voter_id, signature: sig}
              {[vote | acc], MapSet.put(seen_batch, dedup_key)}
          end

        _vote, acc ->
          acc
      end)

    Enum.reverse(rev)
  end

  defp pump_verify_queue(%{active_workers: active, pending_count: count} = state)
       when active >= @max_verify_workers or count == 0 do
    state
  end

  defp pump_verify_queue(state) do
    {{:value, job}, next_q} = :queue.out(state.pending_batches)
    job_id = state.next_job_id
    pool = self()

    {_pid, ref} =
      spawn_monitor(fn ->
        results =
          Enum.map(job.votes, fn %{rb_hash: rb_hash, voter_id: voter_id, signature: sig} = vote ->
            case BlsCert.verify_single_vote(rb_hash, voter_id, sig, job.committee) do
              :ok -> {:valid, vote}
              {:error, _} -> {:invalid, {rb_hash, voter_id, sig}}
            end
          end)

        send(pool, {:verify_batch_done, job_id, results})
      end)

    next_state = %{
      state
      | active_workers: state.active_workers + 1,
        pending_batches: next_q,
        pending_count: state.pending_count - 1,
        next_job_id: job_id + 1,
        in_flight_jobs: Map.put(state.in_flight_jobs, job_id, %{from: job.from, ref: ref, committee: job.committee}),
        worker_refs: Map.put(state.worker_refs, ref, job_id)
    }

    pump_verify_queue(next_state)
  end

  defp record_invalid_vote(state, invalid_key) do
    if MapSet.member?(state.invalid_votes, invalid_key) do
      state
    else
      inv_set = MapSet.put(state.invalid_votes, invalid_key)
      inv_q = :queue.in(invalid_key, state.invalid_order)
      inv_count = state.invalid_count + 1

      if inv_count > @max_invalid_votes do
        {{:value, oldest}, inv_q2} = :queue.out(inv_q)

        %{
          state
          | invalid_votes: MapSet.delete(inv_set, oldest),
            invalid_order: inv_q2,
            invalid_count: inv_count - 1
        }
      else
        %{state | invalid_votes: inv_set, invalid_order: inv_q, invalid_count: inv_count}
      end
    end
  end

  defp insert_verified_vote(%{rb_hash: rb_hash, voter_id: voter_id, signature: sig}, state) do
    state = track_rb(state, rb_hash)
    rb_votes = Map.get(state.votes_by_rb, rb_hash, %{})

    if Map.has_key?(rb_votes, voter_id) do
      {state, false}
    else
      updated_rb_votes = Map.put(rb_votes, voter_id, sig)
      {%{state | votes_by_rb: Map.put(state.votes_by_rb, rb_hash, updated_rb_votes)}, true}
    end
  end

  defp maybe_aggregate_touched(state, touched, committee) do
    Enum.reduce(touched, state, fn rb_hash, acc ->
      if Map.has_key?(acc.certs_by_rb, rb_hash) do
        acc
      else
        rb_votes = Map.get(acc.votes_by_rb, rb_hash, %{})

        case BlsCert.aggregate_cert(rb_votes, committee, tau: acc.tau) do
          {:ok, cert} ->
            Metrics.inc_counter(acc.metrics, :tonic_leios_certs_aggregated_total, 1)

            Log.info("leios", "cert_aggregated", %{
              rb_hash: Base.encode16(rb_hash, case: :lower),
              voters: map_size(rb_votes)
            })

            %{acc | certs_by_rb: Map.put(acc.certs_by_rb, rb_hash, cert)}

          {:error, _} ->
            acc
        end
      end
    end)
  end

  defp sign_matching_seats(rb_hash, %Committee{size: size} = committee, bls_keys) do
    vkey_to_skey =
      Enum.reduce(bls_keys, %{}, fn %{skey: sk, vkey: vk, vkey_compressed: vkc}, acc ->
        acc |> Map.put_new(vk, sk) |> Map.put_new(vkc, sk)
      end)

    for idx <- 0..(size - 1),
        seat = Committee.seat_for(committee, idx),
        seat != nil,
        sk = Map.get(vkey_to_skey, seat.bls_vkey),
        sk != nil,
        {:ok, sig} <- [BlsCert.sign_vote(rb_hash, sk)] do
      %{rb_hash: rb_hash, voter_id: idx, signature: sig}
    end
  end

  defp track_rb(state, rb_hash) do
    if Map.has_key?(state.votes_by_rb, rb_hash) or MapSet.member?(state.cast_rbs, rb_hash) do
      state
    else
      q = :queue.in(rb_hash, state.rb_order)
      count = state.rb_count + 1

      if count > @max_tracked_rbs do
        {{:value, oldest}, q2} = :queue.out(q)

        %{
          state
          | rb_order: q2,
            rb_count: count - 1,
            votes_by_rb: Map.delete(state.votes_by_rb, oldest),
            certs_by_rb: Map.delete(state.certs_by_rb, oldest),
            cast_rbs: MapSet.delete(state.cast_rbs, oldest)
        }
      else
        %{state | rb_order: q, rb_count: count}
      end
    end
  end

  defp notify_subscribers(subscribers, event) do
    Enum.each(subscribers, fn {_ref, pid} ->
      send(pid, {:leios_event, event})
    end)
  end

  defp flatten_pool_bls_keys(by_pool) do
    by_pool
    |> Enum.sort_by(fn {k, _} -> to_string_key(k) end)
    |> Enum.flat_map(fn {_k, keys} -> keys end)
    |> Enum.uniq_by(& &1.vkey_compressed)
  end

  defp to_string_key(k) when is_binary(k), do: k
  defp to_string_key(k), do: inspect(k)

  defp wrap_bls_keys(keys) when is_list(keys) do
    Enum.map(keys, fn
      %SecretKey{} = k ->
        k

      %{skey: sk, vkey: vk, vkey_compressed: vkc} ->
        %SecretKey{skey: sk, vkey: vk, vkey_compressed: vkc}

      other ->
        other
    end)
  end

  defp resolve_tau(_params, {n, d}) when is_integer(n) and is_integer(d) and d > 0, do: {n, d}

  defp resolve_tau(%{} = params, nil) do
    val = Map.get(params, :quorum_threshold) || Map.get(params, :quorum_stake_threshold)

    case val do
      {n, d} when is_integer(n) and is_integer(d) and d > 0 -> {n, d}
      v when is_float(v) and v > 0.0 and v <= 1.0 -> {round(v * 10_000), 10_000}
      _ -> {3, 4}
    end
  end

  defp resolve_tau(_params, _tau), do: {3, 4}
end
