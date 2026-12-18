defmodule Codec.Byron do
  alias Codec.Byron.{Address, Block, Transaction, Update}

  defdelegate decode_address(raw), to: Address, as: :decode
  defdelegate key_hash(xpub), to: Address
  defdelegate redeem_key_hash(vk), to: Address
  defdelegate redeem_address(vk, protocol_magic \\ nil), to: Address
  defdelegate base58_decode(str), to: Address
  defdelegate decode_header(byron_type, raw_header, opts \\ []), to: Block
  defdelegate decode_wrapped_block(raw, opts \\ []), to: Block
  defdelegate decode_wrapped_block_annotated(ann, opts \\ []), to: Block
  defdelegate to_sign_bytes(header), to: Block
  defdelegate tx_merkle_root(tx_raws), to: Block
  defdelegate decode_tx_payload(ann), to: Transaction
  defdelegate decode_tx_aux(ann), to: Transaction
  defdelegate decode_update_payload(ann), to: Update
end
