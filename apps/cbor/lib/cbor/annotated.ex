defmodule Cbor.Annotated do
  @enforce_keys [:term, :raw]
  defstruct [:term, :raw]
end
