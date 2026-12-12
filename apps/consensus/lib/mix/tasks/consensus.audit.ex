defmodule Mix.Tasks.Consensus.Audit do
  use Mix.Task

  alias Consensus.OracleAudit

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _, _} =
      OptionParser.parse(args,
        strict: [db: :string, socket: :string, output: :string]
      )

    db_dir = Keyword.get(opts, :db, "oracle/data/preprod/db")
    socket = Keyword.get(opts, :socket, "oracle/socket/preprod.socket")
    output = Keyword.get(opts, :output, "reports/m4-oracle-validation.json")

    case OracleAudit.validate_from_snapshot_to_live_tip(db_dir, socket_path: socket) do
      {:ok, res} ->
        st = res.final_state

        report = %{
          "milestone" => "m4",
          "network" => "preprod",
          "generated_at" => DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
          "oracle" => "cardano-node 11.1.3",
          "snapshot_slot" => res.snapshot_slot,
          "snapshot_epoch" => res.snapshot_epoch,
          "tip_slot" => res.oracle_tip_slot,
          "tip_block_no" => res.oracle_tip_block_no,
          "tip_hash" => Base.encode16(res.oracle_tip_hash, case: :lower),
          "last_epoch" => res.last_epoch,
          "validated_headers" => res.validated_count,
          "disagreements" => 0,
          "epoch_transitions" => res.epoch_transitions,
          "oracle_nonce_parity" => res.oracle_nonce_parity,
          "oracle_ocert_counter_parity" => res.oracle_ocert_counter_parity,
          "ocert_counters_matched" => res.ocert_counters_matched,
          "validation_headers_per_sec" => res.validation_headers_per_sec,
          "wall_headers_per_sec" => res.wall_headers_per_sec,
          "ledger_view" => %{
            "max_header_size" => res.ledger_view.max_header_size,
            "max_body_size" => res.ledger_view.max_body_size,
            "protocol_version_major" => res.ledger_view.protocol_version_major
          },
          "final_nonces" => %{
            "epoch_nonce" => enc_nonce(st.epoch_nonce),
            "candidate_nonce" => enc_nonce(st.candidate_nonce),
            "evolving_nonce" => enc_nonce(st.evolving_nonce),
            "lab_nonce" => enc_nonce(st.lab_nonce),
            "last_epoch_block_nonce" => enc_nonce(st.last_epoch_block_nonce)
          }
        }

        File.mkdir_p!(Path.dirname(output))
        File.write!(output, JSON.encode!(report))

        Mix.shell().info(
          "M4 oracle audit passed: #{res.validated_count} headers (#{res.snapshot_slot} -> #{res.oracle_tip_slot}), " <>
            "#{res.epoch_transitions} epoch transitions, #{res.ocert_counters_matched} OCert counters matched, " <>
            "#{res.validation_headers_per_sec} val h/s (#{res.wall_headers_per_sec} wall h/s) -> #{output}"
        )

      {:error, reason} ->
        Mix.raise("M4 oracle audit failed: #{inspect(reason)}")
    end
  end

  defp enc_nonce(:neutral), do: "neutral"
  defp enc_nonce({:nonce, b}), do: Base.encode16(b, case: :lower)
end
