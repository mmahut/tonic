defmodule Consensus.PreprodFixtureTest do
  use ExUnit.Case, async: true

  alias Consensus.OracleAudit

  @fixture_path Path.expand("../fixtures/preprod_epoch_boundary.json", __DIR__)

  test "validates 60 real preprod Conway headers across epoch 328 -> 329 boundary and passes all 35 exact-reason invalid checks" do
    assert {:ok, res} = OracleAudit.validate_fixture(@fixture_path)
    assert res.validated_count == 60
    assert res.epoch_transitions == 1
    assert res.last_epoch == 329
    assert res.validation_headers_per_sec > 50.0
    assert res.synthetic_corpus_rejected == 20
    assert res.synthetic_corpus_total == 20
    assert res.real_corpus_rejected == 15
    assert res.real_corpus_total == 15
    assert res.invalid_corpus_rejected == 35
    assert res.invalid_corpus_total == 35
  end

  @tag :tmp_dir
  test "validate_fixture rejects missing or tampered expected_final_nonces", %{tmp_dir: dir} do
    data = @fixture_path |> File.read!() |> JSON.decode!()

    no_nonces = Path.join(dir, "no_nonces.json")
    File.write!(no_nonces, JSON.encode!(Map.delete(data, "expected_final_nonces")))
    assert {:error, :missing_expected_final_nonces} = OracleAudit.validate_fixture(no_nonces)

    bad_nonce = Path.join(dir, "bad_nonce.json")

    File.write!(
      bad_nonce,
      JSON.encode!(
        put_in(data, ["expected_final_nonces", "epoch_nonce"], String.duplicate("00", 32))
      )
    )

    assert {:error, {:fixture_nonce_mismatch, :epoch_nonce, _, _}} =
             OracleAudit.validate_fixture(bad_nonce)
  end
end
