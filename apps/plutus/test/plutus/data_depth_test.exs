defmodule Plutus.DataDepthTest do
  use ExUnit.Case, async: true

  alias Plutus.Data

  test "CRIT-03: Data.from_cbor decodes deeply nested lists up to block_max_depth" do
    depth = 10_001
    cbor = :binary.copy(<<0x81>>, depth) <> <<0x80>>
    assert {:ok, {:list, _}} = Data.from_cbor(cbor)
  end
end
