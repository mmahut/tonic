defmodule Mix.Tasks.Ledger.Audit do
  use Mix.Task

  alias Ledger.{OracleReplay, Provenance}

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          start_snapshot: :string,
          end_snapshot: :string,
          checkpoint: :keep,
          immutable_dir: :string,
          network: :string,
          out: :string,
          allow_dirty: :boolean
        ]
      )

    if invalid != [] do
      Mix.raise("invalid options: #{inspect(invalid)}")
    end

    allow_dirty? = Keyword.get(opts, :allow_dirty, false)
    root = Provenance.repo_root()
    clean? = Provenance.worktree_clean?(root)

    if not clean? and not allow_dirty? do
      Mix.raise("refusing to generate M5 audit report on a dirty git worktree (pass --allow-dirty for scratch runs)")
    end

    network =
      case Keyword.get(opts, :network, "preprod") do
        "preprod" -> :preprod
        "preview" -> :preview
        "mainnet" -> :mainnet
        other -> Mix.raise("unsupported network: #{other}")
      end

    start_snap =
      Keyword.get(opts, :start_snapshot, "oracle/data/preprod/saved_snapshots/140140795")

    checkpoints =
      case Keyword.get_values(opts, :checkpoint) do
        [] ->
          [Keyword.get(opts, :end_snapshot, "oracle/data/preprod/saved_snapshots/141102509")]

        list ->
          list
      end

    immutable_dir = Keyword.get(opts, :immutable_dir, "oracle/data/preprod/db/immutable")
    out_path = Keyword.get(opts, :out, "_build/m5-oracle-parity.json")

    progress_fn = fn p ->
      Mix.shell().info(inspect(p))
    end

    case OracleReplay.replay_with_checkpoints(start_snap, checkpoints, immutable_dir,
           network: network,
           progress_fn: progress_fn
         ) do
      {:ok, result} ->
        report = %{
          "milestone" => "m5",
          "network" => result.network,
          "generated_at" => DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
          "implementation_commit" => Provenance.code_commit(root),
          "implementation_tree_digest" => implementation_tree_digest(root),
          "git_head" => Provenance.head(root),
          "worktree_clean" => clean?,
          "start_snapshot_slot" => result.start_slot,
          "start_snapshot_tip_hash" => result.start_tip_hash,
          "start_epoch" => result.start_epoch,
          "start_meta_checksum" => result.start_meta_checksum,
          "end_snapshot_slot" => result.end_slot,
          "end_snapshot_tip_hash" => result.end_tip_hash,
          "end_epoch" => result.end_epoch,
          "end_meta_checksum" => result.end_meta_checksum,
          "blocks_applied" => result.blocks_applied,
          "txs_applied" => result.txs_applied,
          "elapsed_ms" => result.elapsed_ms,
          "chain_continuity_verified" => result.chain_continuity_verified,
          "meta_checksums_verified" => result.meta_checksums_verified,
          "epoch_boundaries_crossed" => length(result.epoch_boundaries),
          "epoch_boundaries" =>
            Enum.map(result.epoch_boundaries, fn b ->
              %{
                "epoch" => b.epoch,
                "treasury" => b.treasury,
                "reserves" => b.reserves,
                "fees" => b.fees,
                "deposited" => b.deposited,
                "mark_stake_total" => b.mark_stake_total,
                "set_stake_total" => b.set_stake_total,
                "go_stake_total" => b.go_stake_total,
                "total_rewards" => b.total_rewards
              }
            end),
          "checkpoints" => Enum.map(result.checkpoints, &format_checkpoint/1),
          "utxo_parity" => format_utxo_parity(result.utxo_parity),
          "ledger_state_hash" => format_ledger_state_hash(result.ledger_state_hash),
          "state_comparison" => format_state_comparison(result.state_comparison),
          "passed" => result.passed
        }

        File.mkdir_p!(Path.dirname(out_path))
        File.write!(out_path, JSON.encode!(report))

        Mix.shell().info(
          "M5 oracle parity: passed=#{result.passed} blocks=#{result.blocks_applied} txs=#{result.txs_applied} checkpoints=#{length(result.checkpoints)} utxos=#{result.utxo_parity.replayed_count} ledger_state_hash=#{result.ledger_state_hash.replayed_hash} -> #{out_path}"
        )

        unless result.passed do
          Mix.raise("M5 oracle parity check failed")
        end

      {:error, reason} ->
        Mix.raise("M5 oracle replay failed: #{inspect(reason)}")
    end
  end

  defp format_checkpoint(cp) do
    %{
      "slot" => cp.slot,
      "epoch" => cp.epoch,
      "tip_hash" => cp.tip_hash,
      "oracle_meta_checksum" => cp.oracle_meta_checksum,
      "blocks_applied" => cp.blocks_applied,
      "txs_applied" => cp.txs_applied,
      "reward_update_present" => cp.reward_update_present,
      "utxo_parity" => format_utxo_parity(cp.utxo_parity),
      "ledger_state_hash" => format_ledger_state_hash(cp.ledger_state_hash),
      "state_comparison" => format_state_comparison(cp.state_comparison),
      "passed" => cp.passed
    }
  end

  defp format_utxo_parity(u) do
    %{
      "verified" => u.verified,
      "matched" => u.matched,
      "replayed_count" => u.replayed_count,
      "oracle_count" => u.oracle_count,
      "replayed_hash" => u.replayed_hash,
      "oracle_hash" => u.oracle_hash
    }
  end

  defp format_ledger_state_hash(h) do
    %{
      "matched" => h.matched,
      "replayed_hash" => h.replayed_hash,
      "oracle_hash" => h.oracle_hash
    }
  end

  defp format_state_comparison(sc) do
    %{
      "all_matched" => sc.all_matched,
      "checks" => Map.new(sc.checks, fn {k, v} -> {Atom.to_string(k), v} end),
      "diff_counts" => Map.new(sc.diff_counts, fn {k, v} -> {Atom.to_string(k), v} end),
      "replayed" => Map.new(sc.replayed, fn {k, v} -> {Atom.to_string(k), v} end),
      "oracle" => Map.new(sc.oracle, fn {k, v} -> {Atom.to_string(k), v} end)
    }
  end

  defp implementation_tree_digest(root) do
    case Provenance.tree_digest(root) do
      {:ok, digest} -> digest
      {:error, reason} -> Mix.raise("unable to compute implementation tree digest: #{reason}")
    end
  end
end
