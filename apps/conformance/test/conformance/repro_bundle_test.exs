defmodule Conformance.DiffFuzz.ReproBundleTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.ReproBundle

  test "dumps standalone repro bundle with input, sequence, genesis, verdicts, and command" do
    tmp_root =
      Path.join(System.tmp_dir!(), "repro_bundle_test_#{System.unique_integer([:positive])}")

    genesis_src = Path.join(tmp_root, "src_genesis")
    base_dir = Path.join(tmp_root, "bounty-repros")
    File.mkdir_p!(genesis_src)
    File.write!(Path.join(genesis_src, "shelley-genesis.json"), ~s({"networkMagic":42}))
    File.write!(Path.join(genesis_src, "not_json.txt"), "ignored")

    on_exit(fn -> File.rm_rf(tmp_root) end)

    bundle_dir =
      ReproBundle.dump!(
        base_dir: base_dir,
        suite: "fuzz tx",
        case_name: "dugite/63b sig",
        input_cbor: <<0x84, 0xA0, 0xA0, 0xF5, 0xF6>>,
        sequence: [{"step_a", <<0x01, 0x02>>}, <<0x03, 0x04>>],
        genesis_dir: genesis_src,
        cnode_result: %{outcome: :reject, reason: "ApplyTxError"},
        tonic_result: %{outcome: :accept, tuple: {:ok, <<0xFF, 0x00, 0xDE>>}},
        repro_command: "nix develop --command mix conformance.fuzz_tx --seed 1"
      )

    assert File.dir?(bundle_dir)
    assert String.contains?(Path.basename(bundle_dir), "-fuzz_tx-dugite_63b_sig")
    assert File.read!(Path.join(bundle_dir, "input.cbor")) == <<0x84, 0xA0, 0xA0, 0xF5, 0xF6>>
    assert File.read!(Path.join(bundle_dir, "sequence/000_step_a.cbor")) == <<0x01, 0x02>>
    assert File.read!(Path.join(bundle_dir, "sequence/001.cbor")) == <<0x03, 0x04>>

    assert File.read!(Path.join(bundle_dir, "genesis/shelley-genesis.json")) ==
             ~s({"networkMagic":42})

    refute File.exists?(Path.join(bundle_dir, "genesis/not_json.txt"))

    assert String.trim(File.read!(Path.join(bundle_dir, "repro_command.txt"))) ==
             "nix develop --command mix conformance.fuzz_tx --seed 1"

    cnode_json = bundle_dir |> Path.join("cnode_result.json") |> File.read!() |> JSON.decode!()
    tonic_json = bundle_dir |> Path.join("tonic_result.json") |> File.read!() |> JSON.decode!()

    assert cnode_json["outcome"] == "reject"
    assert tonic_json["tuple"] == ["ok", "ff00de"]
  end
end
