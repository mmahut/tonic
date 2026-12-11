defmodule Cbor.NormalizeTest do
  use ExUnit.Case, async: true

  test "matches all 20 hand-verified normalization vectors byte-for-byte" do
    root = Path.expand("../../../..", __DIR__)

    dir =
      Path.join([root, "vendor", "reference", "cardano-cbor-dataset", "dataset", "normalization"])

    inputs =
      dir
      |> File.ls!()
      |> Enum.filter(&String.ends_with?(&1, ".input.cbor"))
      |> Enum.sort()

    assert length(inputs) == 20

    for input_name <- inputs do
      expected_name = String.replace_suffix(input_name, ".input.cbor", ".expected.cbor")
      input_bytes = File.read!(Path.join(dir, input_name))
      expected_bytes = File.read!(Path.join(dir, expected_name))

      assert {:ok, ^expected_bytes} = Cbor.normalize(input_bytes)
    end
  end
end
