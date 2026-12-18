defmodule Codec.MultiEraTest do
  use ExUnit.Case, async: true

  alias Codec.MultiEra

  defp read_chunk_blocks(imm_dir, chunk) do
    chunk_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))

    sec_bin =
      File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

    entries =
      for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
            _::64 <- sec_bin>> do
        {block_offset, header_hash}
      end

    offsets = Enum.map(entries, &elem(&1, 0)) |> Enum.drop(1) |> Kernel.++([byte_size(chunk_bin)])

    Enum.zip(entries, offsets)
    |> Enum.map(fn {{offset, expected_hash}, next_offset} ->
      {binary_part(chunk_bin, offset, next_offset - offset), expected_hash}
    end)
  end

  test "decodes Preprod blocks across Shelley, Allegra, Mary, Alonzo, Babbage, and Conway chunks" do
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    if File.exists?(Path.join(imm_dir, "00004.chunk")) do
      expectations = [
        {4, :shelley, :tpraos},
        {24, :allegra, :tpraos},
        {44, :mary, :tpraos},
        {64, :alonzo, :tpraos},
        {164, :babbage, :praos},
        {3184, :conway, :praos}
      ]

      for {chunk, expected_era, expected_consensus} <- expectations do
        blocks = read_chunk_blocks(imm_dir, chunk)
        assert blocks != []

        for {raw, expected_hash} <- blocks do
          assert {:ok, blk} = MultiEra.decode_wrapped_block(raw)
          assert blk.era == expected_era
          assert blk.consensus_era == expected_consensus
          assert blk.header.hash == expected_hash
        end
      end
    end
  end
end
