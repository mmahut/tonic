defmodule Codec.DijkstraTest do
  use ExUnit.Case, async: true

  @dijkstra_dataset "vendor/reference/cardano-cbor-dataset/dataset/dijkstra"

  test "decodes and encodes all new Dijkstra rules and rejects legacy formats" do
    assert {:ok, {:exact, 500}} =
             Codec.Dijkstra.decode("account-balance-interval", Cbor.encode({:uint, 500}))

    assert {:ok, {:lower_bound, 10}} =
             Codec.Dijkstra.decode(
               "account-balance-interval",
               Cbor.encode({:array, [{:uint, 10}, {:simple, 22}]})
             )

    assert {:ok, {:upper_bound, 99}} =
             Codec.Dijkstra.decode(
               "account-balance-interval",
               Cbor.encode({:array, [{:simple, 22}, {:uint, 99}]})
             )

    assert {:error, _} =
             Codec.Dijkstra.decode(
               "account-balance-interval",
               Cbor.encode({:array, [{:simple, 22}, {:simple, 22}]})
             )

    eb = Cbor.encode({:array, [{:bytes, :binary.copy(<<1>>, 32)}, {:uint, 42}]})
    assert {:ok, %{hash: _, size: 42}} = Codec.Dijkstra.decode("eb-announcement", eb)

    assert {:ok, 3} = Codec.Dijkstra.decode("language", Cbor.encode({:uint, 3}))
    assert {:ok, 13} = Codec.Dijkstra.decode("major-protocol-version", Cbor.encode({:uint, 13}))
    assert {:error, _} = Codec.Dijkstra.decode("major-protocol-version", Cbor.encode({:uint, 14}))

    assert {:ok, {13, 1}} =
             Codec.Dijkstra.decode(
               "protocol-version",
               Cbor.encode({:array, [{:uint, 13}, {:uint, 1}]})
             )

    legacy_redeemers = Base.decode16!("828400000082000084000001820000", case: :lower)

    assert {:error, :legacy_array_redeemers_removed_in_dijkstra} =
             Codec.Dijkstra.decode("redeemers", legacy_redeemers)

    assert {:ok, _} = Codec.Conway.decode("redeemers", legacy_redeemers)

    assert {:error, _} =
             Codec.Dijkstra.decode("multiasset-positive-coin", Cbor.encode({:map, []}))
  end

  test "accepts indefinite bytes in Dijkstra while preserving strict Conway behavior" do
    indef_hash = <<0x5F, 0x58, 0x20>> <> :binary.copy(<<7>>, 32) <> <<0xFF>>
    assert {:ok, _} = Codec.Dijkstra.decode("hash32", indef_hash)
    assert {:error, :expected_definite_bytes} = Codec.Conway.decode("hash32", indef_hash)
  end

  test "round-trips sample Dijkstra dataset vectors when present" do
    if File.dir?(@dijkstra_dataset) do
      for rule <- [
            "account-balance-intervals",
            "block-body",
            "header-body",
            "sub-transaction-body",
            "transaction"
          ] do
        path =
          Path.wildcard("#{@dijkstra_dataset}/#{rule}/valid/*.input.cbor")
          |> Enum.sort()
          |> hd()

        bin = File.read!(path)
        assert {:ok, decoded} = Codec.Dijkstra.decode(rule, bin)
        encoded = Codec.Dijkstra.encode(rule, decoded)
        assert {:ok, _} = Codec.Dijkstra.decode(rule, encoded)
      end
    end
  end
end
