defmodule CborSecurityTest do
  use ExUnit.Case, async: true

  test "Cbor.decode enforces max_nodes bound on flat containers and indefinite chunks" do
    flat_array = Cbor.encode({:array, Enum.map(1..20, fn i -> {:uint, i} end)})
    assert {:ok, _} = Cbor.decode(flat_array, max_nodes: 25)
    assert {:error, :max_nodes_exceeded} = Cbor.decode(flat_array, max_nodes: 10)

    indef_bytes = <<0x5F>> <> :binary.copy(<<0x41, 0xAA>>, 12) <> <<0xFF>>
    assert {:ok, _} = Cbor.decode(indef_bytes, max_nodes: 20)
    assert {:error, :max_nodes_exceeded} = Cbor.decode(indef_bytes, max_nodes: 5)
  end
end
