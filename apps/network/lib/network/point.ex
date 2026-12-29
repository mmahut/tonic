defmodule Network.Point do
  alias Cbor.Annotated
  alias Codec.Byron.Block, as: ByronBlock
  alias Network.Mux.CborScanner

  @header_eras %{
    0 => :byron,
    1 => :shelley,
    2 => :allegra,
    3 => :mary,
    4 => :alonzo,
    5 => :babbage,
    6 => :conway,
    7 => :dijkstra
  }

  @block_eras %{
    0 => :byron_ebb,
    1 => :byron,
    2 => :shelley,
    3 => :allegra,
    4 => :mary,
    5 => :alonzo,
    6 => :babbage,
    7 => :conway,
    8 => :dijkstra
  }

  def encode_point(:origin), do: {:array, []}

  def encode_point({slot, hash})
      when is_integer(slot) and slot >= 0 and is_binary(hash) and byte_size(hash) == 32 do
    {:array, [{:uint, slot}, {:bytes, hash}]}
  end

  def decode_point(%Annotated{term: {k, []}}) when k in [:array, :array_indef] do
    {:ok, :origin}
  end

  def decode_point(%Annotated{
        term:
          {k,
           [
             %Annotated{term: {:uint, slot}},
             %Annotated{term: {:bytes, hash}}
           ]}
      })
      when k in [:array, :array_indef] and byte_size(hash) == 32 do
    {:ok, {slot, hash}}
  end

  def decode_point(_), do: {:error, :invalid_point}

  def encode_tip(%{point: point, block_no: block_no})
      when is_integer(block_no) and block_no >= 0 do
    {:array, [encode_point(point), {:uint, block_no}]}
  end

  def encode_wrapped_header(%{
        era_tag: 0,
        byron_type: byron_type,
        block_size: block_size,
        raw: raw_header
      })
      when byron_type in [0, 1] and is_integer(block_size) and is_binary(raw_header) do
    {:array,
     [
       {:uint, 0},
       {:array,
        [
          {:array, [{:uint, byron_type}, {:uint, block_size}]},
          {:tag, 24, {:bytes, raw_header}}
        ]}
     ]}
  end

  def encode_wrapped_header(%{era_tag: era_tag, raw: raw_header})
      when era_tag in 1..7 and is_binary(raw_header) do
    {:array, [{:uint, era_tag}, {:tag, 24, {:bytes, raw_header}}]}
  end

  def wrapped_header_from_block(%{era_tag: tag, raw_header: raw_hdr, raw_wrapped: raw_wrapped})
      when tag in [0, 1] and is_binary(raw_hdr) and is_binary(raw_wrapped) do
    %{
      era_tag: 0,
      byron_type: tag,
      block_size: byte_size(raw_wrapped),
      raw: raw_hdr
    }
  end

  def wrapped_header_from_block(%{
        era_tag: tag,
        byron_type: bt,
        block_size: sz,
        raw_header: raw_hdr
      })
      when tag in [0, 1] and bt in [0, 1] and is_integer(sz) and is_binary(raw_hdr) do
    %{
      era_tag: 0,
      byron_type: bt,
      block_size: sz,
      raw: raw_hdr
    }
  end

  def wrapped_header_from_block(%{era_tag: tag, raw_header: raw_hdr})
      when tag in 2..8 and is_binary(raw_hdr) do
    %{era_tag: tag - 1, raw: raw_hdr}
  end

  def encode_wrapped_block(%{raw_wrapped: raw_wrapped}) when is_binary(raw_wrapped) do
    {:tag, 24, {:bytes, raw_wrapped}}
  end

  def encode_wrapped_block(raw_wrapped) when is_binary(raw_wrapped) do
    {:tag, 24, {:bytes, raw_wrapped}}
  end

  def decode_tip(%Annotated{
        term: {k, [point_ann, %Annotated{term: {:uint, block_no}}]}
      })
      when k in [:array, :array_indef] do
    with {:ok, point} <- decode_point(point_ann) do
      {:ok, %{point: point, block_no: block_no}}
    end
  end

  def decode_tip(_), do: {:error, :invalid_tip}

  def decode_wrapped_header(ann, opts \\ [])

  def decode_wrapped_header(
        %Annotated{
          term:
            {k,
             [
               %Annotated{term: {:uint, 0}},
               %Annotated{
                 term:
                   {k2,
                    [
                      %Annotated{
                        term:
                          {k3,
                           [
                             %Annotated{term: {:uint, byron_type}},
                             %Annotated{term: {:uint, block_size}}
                           ]}
                      },
                      %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_header}}}}
                    ]}
               }
             ]}
        },
        opts
      )
      when k in [:array, :array_indef] and k2 in [:array, :array_indef] and
             k3 in [:array, :array_indef] and byron_type in [0, 1] do
    with {:ok, bh} <- ByronBlock.decode_header(byron_type, raw_header, opts) do
      {:ok,
       %{
         era: bh.era,
         era_tag: 0,
         byron_type: byron_type,
         is_ebb: bh.is_ebb,
         block_size: block_size,
         hash: bh.hash,
         slot: bh.slot,
         epoch: bh.epoch,
         block_no: bh.block_no,
         prev_hash: bh.prev_hash,
         raw: raw_header
       }}
    end
  end

  def decode_wrapped_header(
        %Annotated{
          term:
            {k,
             [
               %Annotated{term: {:uint, era_tag}},
               %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_header}}}}
             ]}
        },
        _opts
      )
      when k in [:array, :array_indef] and era_tag in 1..7 do
    era = Map.fetch!(@header_eras, era_tag)

    with {:ok, meta} <- extract_shelley_header_meta(raw_header, nil, era) do
      {:ok,
       %{
         era: era,
         era_tag: era_tag,
         hash: meta.header_hash,
         slot: meta.slot,
         block_no: meta.block_no,
         prev_hash: meta.prev_hash,
         raw: raw_header
       }}
    end
  end

  def decode_wrapped_header(_, _opts), do: {:error, :invalid_wrapped_header}

  def verify_block_body(raw_wrapped) when is_binary(raw_wrapped) do
    case decode_wrapped_block(raw_wrapped, verify_body: true) do
      {:ok, _} -> :ok
      {:error, _} = err -> err
    end
  end

  def decode_wrapped_block(raw_wrapped, opts \\ []) when is_binary(raw_wrapped) do
    verify_body = Keyword.get(opts, :verify_body, false)

    with {:ok, [era_raw, block_raw]} <-
           CborScanner.scan_array_elements(raw_wrapped,
             max_depth: Cbor.block_max_depth(),
             max_nodes: Cbor.block_max_nodes()
           ),
         {:ok, %Annotated{term: {:uint, era_tag}}} <-
           Cbor.decode(era_raw, max_depth: 4, max_nodes: 4),
         {:ok, era} <- Map.fetch(@block_eras, era_tag),
         {:ok, [header_raw | body_parts_raw]} <-
           CborScanner.scan_array_elements(block_raw,
             max_depth: Cbor.block_max_depth(),
             max_nodes: Cbor.block_max_nodes()
           ) do
      case era_tag do
        tag when tag in [0, 1] ->
          with {:ok, bh} <- ByronBlock.decode_header(tag, header_raw, opts) do
            {:ok,
             %{
               era: era,
               era_tag: tag,
               byron_type: tag,
               block_size: byte_size(raw_wrapped),
               is_ebb: bh.is_ebb,
               hash: bh.hash,
               slot: bh.slot,
               epoch: bh.epoch,
               block_no: bh.block_no,
               prev_hash: bh.prev_hash,
               raw_header: header_raw,
               raw_block: block_raw,
               raw_wrapped: raw_wrapped
             }}
          end

        tag ->
          with {:ok, meta} <- extract_shelley_header_meta(header_raw, tag, era),
               :ok <-
                 if(verify_body,
                   do: verify_body_parts(tag, meta, body_parts_raw),
                   else: :ok
                 ) do
            {:ok,
             %{
               era: era,
               era_tag: tag,
               hash: meta.header_hash,
               slot: meta.slot,
               block_no: meta.block_no,
               prev_hash: meta.prev_hash,
               raw_header: header_raw,
               raw_block: block_raw,
               raw_wrapped: raw_wrapped
             }}
          end
      end
    else
      _ -> {:error, :invalid_wrapped_block}
    end
  end

  defp extract_shelley_header_meta(raw_header, era_tag, era) do
    with {:ok, ann} <- Cbor.decode(raw_header, max_depth: 32, max_nodes: 256) do
      extract_shelley_header_meta_ann(ann, raw_header, era_tag, era)
    end
  end

  defp extract_shelley_header_meta_ann(
         %Annotated{
           term:
             {k1,
              [
                %Annotated{
                  raw: hb_raw,
                  term:
                    {k2,
                     [
                       %Annotated{term: {:uint, block_no}},
                       %Annotated{term: {:uint, slot}},
                       prev_ann | _
                     ] = hb_items}
                },
                sig_ann
              ]}
         },
         raw_header,
         era_tag,
         era
       )
       when k1 in [:array, :array_indef] and k2 in [:array, :array_indef] do
    prev_hash =
      case prev_ann.term do
        {:bytes, h} when byte_size(h) == 32 -> h
        {:simple, 22} -> nil
        _ -> :invalid
      end

    if prev_hash == :invalid or (era == :dijkstra and length(hb_items) != 12) do
      {:error, :invalid_header_prev_hash}
    else
      {body_size, body_hash} = extract_body_commitment(hb_items, era_tag)

      header_hash =
        case {length(hb_items), sig_ann.term} do
          {12, {:bytes, sig}} when is_binary(hb_raw) ->
            Crypto.blake2b_256(hb_raw <> sig)

          _ ->
            Crypto.blake2b_256(raw_header)
        end

      {:ok,
       %{
         block_no: block_no,
         slot: slot,
         prev_hash: prev_hash,
         body_size: body_size,
         body_hash: body_hash,
         header_hash: header_hash
       }}
    end
  end

  defp extract_shelley_header_meta_ann(_, _, _, _), do: {:error, :invalid_shelley_header}

  defp extract_body_commitment(hb_items, era_tag) when era_tag in 2..5 do
    case {Enum.at(hb_items, 7), Enum.at(hb_items, 8)} do
      {%Annotated{term: {:uint, sz}}, %Annotated{term: {:bytes, h}}} when byte_size(h) == 32 ->
        {sz, h}

      _ ->
        {nil, nil}
    end
  end

  defp extract_body_commitment(hb_items, era_tag) when era_tag in 6..8 do
    case {Enum.at(hb_items, 6), Enum.at(hb_items, 7)} do
      {%Annotated{term: {:uint, sz}}, %Annotated{term: {:bytes, h}}} when byte_size(h) == 32 ->
        {sz, h}

      _ ->
        {nil, nil}
    end
  end

  defp extract_body_commitment(_hb_items, _era_tag), do: {nil, nil}

  defp verify_body_parts(8, %{body_size: expected_size, body_hash: expected_hash}, [body_raw])
       when is_integer(expected_size) and is_binary(expected_hash) do
    actual_size = byte_size(body_raw)

    if actual_size != expected_size do
      {:error, {:block_body_size_mismatch, expected_size, actual_size}}
    else
      actual_hash = Crypto.blake2b_256(body_raw)

      if actual_hash == expected_hash do
        :ok
      else
        {:error, {:block_body_hash_mismatch, expected_hash, actual_hash}}
      end
    end
  end

  defp verify_body_parts(era_tag, %{body_size: expected_size, body_hash: expected_hash}, parts)
       when is_integer(expected_size) and is_binary(expected_hash) and era_tag in 2..7 do
    valid_count? =
      (era_tag in 2..4 and length(parts) == 3) or (era_tag in 5..7 and length(parts) == 4)

    if not valid_count? do
      {:error, :invalid_block_body_parts}
    else
      actual_size = Enum.reduce(parts, 0, fn p, acc -> acc + byte_size(p) end)

      if actual_size != expected_size do
        {:error, {:block_body_size_mismatch, expected_size, actual_size}}
      else
        section_hashes =
          parts
          |> Enum.map(&Crypto.blake2b_256/1)
          |> IO.iodata_to_binary()

        actual_hash = Crypto.blake2b_256(section_hashes)

        if actual_hash == expected_hash do
          :ok
        else
          {:error, {:block_body_hash_mismatch, expected_hash, actual_hash}}
        end
      end
    end
  end

  defp verify_body_parts(_era_tag, _meta, _parts), do: {:error, :invalid_block_body_parts}
end
