defmodule Codec.MultiEra do
  alias Codec.MultiEra.Block

  defdelegate block_era(tag), to: Block
  defdelegate header_era(tag), to: Block
  defdelegate decode_header(era, ann), to: Block
  defdelegate decode_wrapped_block(raw, opts \\ []), to: Block
  defdelegate decode_wrapped_block_annotated(ann, opts \\ []), to: Block
end
