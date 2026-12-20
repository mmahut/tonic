defmodule CborTest do
  use ExUnit.Case, async: true

  alias Cbor.Annotated

  test "decodes and preserves raw bytes for all major types" do
    samples = [
      {<<0x00>>, {:uint, 0}},
      {<<0x18, 0x05>>, {:uint, 5}},
      {<<0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF>>,
       {:uint, 18_446_744_073_709_551_615}},
      {<<0x20>>, {:nint, -1}},
      {<<0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF>>,
       {:nint, -18_446_744_073_709_551_616}},
      {<<0x43, 1, 2, 3>>, {:bytes, <<1, 2, 3>>}},
      {<<0x5F, 0x41, 1, 0x42, 2, 3, 0xFF>>, {:bytes_indef, [<<1>>, <<2, 3>>]}},
      {<<0x65, "hello">>, {:text, "hello"}},
      {<<0x7F, 0x62, "he", 0x63, "llo", 0xFF>>, {:text_indef, ["he", "llo"]}},
      {<<0xF4>>, {:simple, 20}},
      {<<0xF5>>, {:simple, 21}},
      {<<0xF6>>, {:simple, 22}},
      {<<0xF8, 0x20>>, {:simple, 32}},
      {<<0xF9, 0x3C, 0x00>>, {:float16, <<0x3C, 0x00>>}},
      {<<0xFA, 0x3F, 0x80, 0x00, 0x00>>, {:float32, <<0x3F, 0x80, 0x00, 0x00>>}},
      {<<0xFB, 0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00>>,
       {:float64, <<0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00>>}}
    ]

    for {raw, expected_term} <- samples do
      assert {:ok, %Annotated{term: ^expected_term, raw: ^raw}} = Cbor.decode(raw)
    end
  end

  test "round-trips nested definite and indefinite containers and tags" do
    term =
      {:tag, 258,
       {:array_indef,
        [
          {:map_indef,
           [
             {{:uint, 2}, {:bytes_indef, [<<1, 2>>, <<3>>]}},
             {{:uint, 1}, {:text_indef, ["ab", "cd"]}}
           ]},
          {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}},
          {:int, 18_446_744_073_709_551_616},
          {:int, -18_446_744_073_709_551_617}
        ]}}

    encoded = Cbor.encode(term)
    assert {:ok, decoded} = Cbor.decode(encoded)
    assert decoded.raw == encoded
    assert Cbor.encode(decoded) == encoded
  end

  test "rejects malformed inputs" do
    malformed = [
      <<>>,
      <<0x18>>,
      <<0x1C>>,
      <<0x1D>>,
      <<0x1E>>,
      <<0x1F>>,
      <<0x3F>>,
      <<0xDF>>,
      <<0xFF>>,
      <<0xF8, 0x1F>>,
      <<0xF9, 0x00>>,
      <<0xFA, 0x00, 0x00>>,
      <<0xFB, 0x00, 0x00, 0x00, 0x00>>,
      <<0x00, 0x00>>,
      <<0x45, 0x01, 0x02>>,
      <<0x62, 0xFF, 0xFE>>,
      <<0x5F, 0x61, "a", 0xFF>>,
      <<0x5F, 0x5F, 0xFF, 0xFF>>,
      <<0x7F, 0x41, 0x61, 0xFF>>,
      <<0x7F, 0x62, 0xFF, 0xFE, 0xFF>>,
      <<0x9F, 0x01>>,
      <<0xBF, 0x01, 0xFF>>,
      <<0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF>>,
      <<0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF>>
    ]

    for bad <- malformed do
      assert {:error, _} = Cbor.decode(bad)
    end
  end

  test "preserves raw byte spans of nested sub-terms" do
    raw = <<0x82, 0x18, 0x05, 0xD8, 0x18, 0x42, 0x01, 0x02>>
    assert {:ok, %Annotated{term: {:array, [first, second]}, raw: ^raw}} = Cbor.decode(raw)
    assert first.raw == <<0x18, 0x05>>
    assert second.raw == <<0xD8, 0x18, 0x42, 0x01, 0x02>>
    assert {:tag, 24, inner} = second.term
    assert inner.raw == <<0x42, 0x01, 0x02>>
  end

  test "enforces nesting depth cap" do
    deep = :binary.copy(<<0x81>>, 300) <> <<0x00>>
    assert {:error, :max_depth_exceeded} = Cbor.decode(deep)
    assert {:ok, _} = Cbor.decode(deep, max_depth: 300)
  end

  test "block_max_depth decodes deeply nested on-chain scripts above 10,000 levels" do
    deep = :binary.copy(<<0x81>>, 12_000) <> <<0x00>>
    assert {:ok, _} = Cbor.decode(deep, max_depth: Cbor.block_max_depth())
  end
end
