defmodule Storage.Immutable do
  @default_chunk_size 21_600
  @secondary_entry_size 56
  @primary_version 1
  @bh_prefix "bh"

  defstruct [:dir, :chunk_size, :tip, :hash_index, :engine, index_hashes: false]

  @type secondary_entry :: %{
          block_offset: non_neg_integer(),
          block_size: non_neg_integer(),
          header_offset: non_neg_integer(),
          header_size: non_neg_integer(),
          checksum: non_neg_integer(),
          header_hash: binary(),
          block_or_ebb: non_neg_integer(),
          chunk_no: non_neg_integer(),
          rel_slot: non_neg_integer(),
          is_ebb: boolean()
        }

  @type t :: %__MODULE__{
          dir: String.t(),
          chunk_size: pos_integer(),
          tip: secondary_entry() | nil,
          hash_index: %{optional(binary()) => {non_neg_integer(), non_neg_integer()}},
          engine: {module(), Storage.Engine.db()} | nil
        }

  @spec open(String.t(), keyword()) :: {:ok, t()} | {:error, term()}
  def open(dir, opts \\ []) when is_binary(dir) and is_list(opts) do
    chunk_size = Keyword.get(opts, :chunk_size, @default_chunk_size)
    has_foreign_lock = File.exists?(Path.join(Path.dirname(dir), "lock"))
    recover? = Keyword.get(opts, :recover, not has_foreign_lock)
    index_hashes? = Keyword.get(opts, :index_hashes, false)
    engine = Keyword.get(opts, :engine)

    File.mkdir_p!(dir)

    if recover? do
      :ok = cleanup_tmp_files(dir)
      all_chunks = list_all_chunk_numbers(dir)

      if all_chunks != [] do
        recover_orphan_and_tail_chunks(dir, all_chunks)
      end
    end

    chunks = list_chunks(dir)
    tip = find_tip(dir, chunks)

    hash_index =
      if index_hashes? do
        build_hash_index(dir, chunks)
      else
        %{}
      end

    {:ok,
     %__MODULE__{
       dir: dir,
       chunk_size: chunk_size,
       tip: tip,
       hash_index: hash_index,
       engine: engine,
       index_hashes: index_hashes?
     }}
  end

  @spec tip(t()) :: secondary_entry() | nil
  def tip(%__MODULE__{tip: tip}), do: tip

  @spec chunks(t()) :: [non_neg_integer()]
  def chunks(%__MODULE__{dir: dir}), do: list_chunks(dir)

  @spec slot_to_chunk_rel(non_neg_integer(), pos_integer()) :: {non_neg_integer(), pos_integer()}
  def slot_to_chunk_rel(slot, chunk_size \\ @default_chunk_size)
      when is_integer(slot) and slot >= 0 do
    {div(slot, chunk_size), rem(slot, chunk_size) + 1}
  end

  @spec append(t(), map()) :: {:ok, t(), secondary_entry()} | {:error, term()}
  def append(%__MODULE__{} = db, %{slot: slot, hash: hash, bytes: bytes} = block)
      when is_integer(slot) and slot >= 0 and is_binary(hash) and byte_size(hash) == 32 and
             is_binary(bytes) do
    is_ebb = Map.get(block, :is_ebb, false)

    {chunk_no, rel_slot, block_or_ebb} =
      if is_ebb do
        {div(slot, db.chunk_size), 0, div(slot, db.chunk_size)}
      else
        {c, r} = slot_to_chunk_rel(slot, db.chunk_size)
        {c, r, slot}
      end

    with :ok <- validate_monotonic(db.tip, chunk_no, rel_slot) do
      {default_ho, default_hs} = derive_header_bounds(bytes)
      header_offset = Map.get(block, :header_offset, default_ho)
      header_size = Map.get(block, :header_size, default_hs)
      checksum = :erlang.crc32(bytes)

      chunk_file = chunk_path(db.dir, chunk_no, "chunk")
      sec_file = chunk_path(db.dir, chunk_no, "secondary")
      prim_file = chunk_path(db.dir, chunk_no, "primary")

      new_chunk? = not File.exists?(prim_file)
      block_offset = file_size(chunk_file)
      sec_offset = file_size(sec_file)

      sec_record =
        <<block_offset::64-big, header_offset::16-big, header_size::16-big, checksum::32-big,
          hash::binary-size(32), block_or_ebb::64-big>>

      with :ok <- append_sync(chunk_file, bytes),
           :ok <- append_sync(sec_file, sec_record),
           :ok <-
             append_primary_sync(
               prim_file,
               rel_slot,
               sec_offset,
               sec_offset + @secondary_entry_size
             ),
           :ok <- if(new_chunk?, do: sync_dir(db.dir), else: :ok),
           :ok <- persist_engine_index(db.engine, hash, chunk_no, rel_slot) do
        entry = %{
          block_offset: block_offset,
          block_size: byte_size(bytes),
          header_offset: header_offset,
          header_size: header_size,
          checksum: checksum,
          header_hash: hash,
          block_or_ebb: block_or_ebb,
          chunk_no: chunk_no,
          rel_slot: rel_slot,
          is_ebb: is_ebb
        }

        next_hash_index =
          if db.index_hashes do
            Map.put(db.hash_index, hash, {chunk_no, rel_slot})
          else
            db.hash_index
          end

        new_db = %{
          db
          | tip: entry,
            hash_index: next_hash_index
        }

        {:ok, new_db, entry}
      end
    end
  end

  @spec get_by_slot(t(), non_neg_integer()) ::
          {:ok, binary(), secondary_entry()} | :not_found | {:error, term()}
  def get_by_slot(%__MODULE__{} = db, slot) when is_integer(slot) and slot >= 0 do
    {chunk_no, rel_slot} = slot_to_chunk_rel(slot, db.chunk_size)
    get_by_chunk_rel(db.dir, chunk_no, rel_slot)
  end

  @spec get_by_hash(t(), binary()) ::
          {:ok, binary(), secondary_entry()} | :not_found | {:error, term()}
  def get_by_hash(%__MODULE__{hash_index: idx, engine: engine, dir: dir}, hash)
      when is_binary(hash) and byte_size(hash) == 32 do
    case Map.get(idx, hash) do
      {chunk_no, rel_slot} ->
        get_by_chunk_rel(dir, chunk_no, rel_slot)

      nil ->
        case engine do
          {eng_mod, eng_db} ->
            case eng_mod.get(eng_db, @bh_prefix <> hash) do
              {:ok, <<chunk_no::32-big, rel_slot::32-big>>} ->
                get_by_chunk_rel(dir, chunk_no, rel_slot)

              _ ->
                :not_found
            end

          nil ->
            :not_found
        end
    end
  end

  @spec get_by_chunk_rel(String.t(), non_neg_integer(), non_neg_integer()) ::
          {:ok, binary(), secondary_entry()} | :not_found | {:error, term()}
  def get_by_chunk_rel(dir, chunk_no, rel_slot) do
    prim_file = chunk_path(dir, chunk_no, "primary")
    sec_file = chunk_path(dir, chunk_no, "secondary")
    chunk_file = chunk_path(dir, chunk_no, "chunk")

    with {:ok, prim_bin} <- File.read(prim_file),
         {:ok, sec_offset, next_sec_offset} <- lookup_primary(prim_bin, rel_slot) do
      if sec_offset == next_sec_offset do
        :not_found
      else
        read_entry_and_block(sec_file, chunk_file, chunk_no, rel_slot, sec_offset)
      end
    else
      {:error, :enoent} -> :not_found
      :not_found -> :not_found
      {:error, reason} -> {:error, reason}
    end
  end

  @spec read_chunk_entries(String.t(), non_neg_integer()) ::
          {:ok, [secondary_entry()]} | {:error, term()}
  def read_chunk_entries(dir, chunk_no) do
    prim_file = chunk_path(dir, chunk_no, "primary")
    sec_file = chunk_path(dir, chunk_no, "secondary")
    chunk_file = chunk_path(dir, chunk_no, "chunk")

    with {:ok, prim_bin} <- File.read(prim_file),
         {:ok, sec_bin} <- File.read(sec_file),
         {:ok, %{size: chunk_len}} <- File.stat(chunk_file) do
      parse_chunk_entries(prim_bin, sec_bin, chunk_len, chunk_no)
    end
  end

  @spec verify_chunk(String.t(), non_neg_integer()) ::
          {:ok, %{blocks: non_neg_integer(), bytes: non_neg_integer()}} | {:error, term()}
  def verify_chunk(dir, chunk_no) do
    chunk_file = chunk_path(dir, chunk_no, "chunk")

    with {:ok, entries} <- read_chunk_entries(dir, chunk_no),
         {:ok, fd} <- :file.open(String.to_charlist(chunk_file), [:read, :binary, :raw]) do
      try do
        verify_entries_loop(fd, entries, 0, 0)
      after
        :file.close(fd)
      end
    end
  end

  @spec iter_chunk(
          String.t(),
          non_neg_integer(),
          term(),
          ({binary(), secondary_entry()}, term() -> term())
        ) :: {:ok, term()} | {:error, term()}
  def iter_chunk(dir, chunk_no, acc, fun) when is_function(fun, 2) do
    chunk_file = chunk_path(dir, chunk_no, "chunk")

    with {:ok, entries} <- read_chunk_entries(dir, chunk_no),
         {:ok, fd} <- :file.open(String.to_charlist(chunk_file), [:read, :binary, :raw]) do
      try do
        iter_entries_loop(fd, entries, acc, fun)
      after
        :file.close(fd)
      end
    end
  end

  @spec recover_chunk(String.t(), non_neg_integer()) :: :ok | {:error, term()}
  def recover_chunk(dir, chunk_no) do
    chunk_file = chunk_path(dir, chunk_no, "chunk")
    sec_file = chunk_path(dir, chunk_no, "secondary")
    prim_file = chunk_path(dir, chunk_no, "primary")

    chunk_len = file_size(chunk_file)
    sec_len = file_size(sec_file)
    prim_len = file_size(prim_file)

    cond do
      prim_len < 9 or sec_len < @secondary_entry_size or chunk_len == 0 ->
        remove_chunk_files(dir, chunk_no)
        :ok

      true ->
        aligned_sec_len = div(sec_len, @secondary_entry_size) * @secondary_entry_size
        if aligned_sec_len < sec_len, do: truncate_file(sec_file, aligned_sec_len)

        aligned_prim_len = 1 + div(prim_len - 1, 4) * 4
        if aligned_prim_len < prim_len, do: truncate_file(prim_file, aligned_prim_len)

        with {:ok, prim_bin} <- File.read(prim_file),
             {:ok, sec_bin} <- File.read(sec_file) do
          recover_valid_prefix(dir, chunk_no, prim_bin, sec_bin, chunk_len)
        end
    end
  end

  @spec derive_header_bounds(binary()) :: {non_neg_integer(), non_neg_integer()}
  def derive_header_bounds(bytes) when is_binary(bytes) do
    with {:ok, %Cbor.Annotated{term: {:array, [_era, block_a]}}, <<>>} <-
           Cbor.decode_prefix(bytes),
         %Cbor.Annotated{term: {:array, [header_a | _]}} <- block_a,
         %Cbor.Annotated{raw: header_raw} <- header_a,
         {offset, len} when offset <= 65_535 and len <= 65_535 <- :binary.match(bytes, header_raw) do
      {offset, len}
    else
      _ -> {0, min(byte_size(bytes), 65_535)}
    end
  end

  @spec chunk_path(String.t(), non_neg_integer(), String.t()) :: String.t()
  def chunk_path(dir, chunk_no, ext) do
    name = String.pad_leading(Integer.to_string(chunk_no), 5, "0") <> "." <> ext
    Path.join(dir, name)
  end

  defp recover_orphan_and_tail_chunks(dir, all_chunks) do
    last_chunk = List.last(all_chunks)

    Enum.each(all_chunks, fn chunk_no ->
      prim_exists? = File.exists?(chunk_path(dir, chunk_no, "primary"))

      if not prim_exists? or chunk_no == last_chunk do
        :ok = recover_chunk(dir, chunk_no)
      end
    end)

    _ = sync_dir(dir)
    :ok
  end

  defp remove_chunk_files(dir, chunk_no) do
    File.rm(chunk_path(dir, chunk_no, "chunk"))
    File.rm(chunk_path(dir, chunk_no, "secondary"))
    File.rm(chunk_path(dir, chunk_no, "primary"))
  end

  defp cleanup_tmp_files(dir) do
    case File.ls(dir) do
      {:ok, files} ->
        files
        |> Enum.filter(&String.ends_with?(&1, ".tmp"))
        |> Enum.each(fn f -> File.rm(Path.join(dir, f)) end)

        :ok

      {:error, _} ->
        :ok
    end
  end

  defp recover_valid_prefix(dir, chunk_no, prim_bin, sec_bin, chunk_len) do
    chunk_file = chunk_path(dir, chunk_no, "chunk")
    sec_file = chunk_path(dir, chunk_no, "secondary")

    case parse_chunk_entries(prim_bin, sec_bin, chunk_len, chunk_no) do
      {:ok, entries} ->
        valid_entries = take_valid_crc_prefix(chunk_file, entries)

        if valid_entries == [] do
          remove_chunk_files(dir, chunk_no)
          :ok
        else
          if length(valid_entries) == length(entries) do
            expected_sec = length(valid_entries) * @secondary_entry_size
            last = List.last(valid_entries)
            expected_chunk = last.block_offset + last.block_size

            if byte_size(sec_bin) > expected_sec, do: truncate_file(sec_file, expected_sec)
            if chunk_len > expected_chunk, do: truncate_file(chunk_file, expected_chunk)
            :ok
          else
            rewrite_recovered_chunk(dir, chunk_no, valid_entries)
          end
        end

      {:error, _} ->
        remove_chunk_files(dir, chunk_no)
        :ok
    end
  end

  defp take_valid_crc_prefix(_chunk_file, []), do: []

  defp take_valid_crc_prefix(chunk_file, entries) do
    case :file.open(String.to_charlist(chunk_file), [:read, :binary, :raw]) do
      {:ok, fd} ->
        try do
          do_take_valid_crc(fd, entries, [])
        after
          :file.close(fd)
        end

      {:error, _} ->
        []
    end
  end

  defp do_take_valid_crc(_fd, [], acc), do: Enum.reverse(acc)

  defp do_take_valid_crc(fd, [entry | rest], acc) do
    case :file.pread(fd, entry.block_offset, entry.block_size) do
      {:ok, data} when byte_size(data) == entry.block_size ->
        cond do
          :erlang.crc32(data) == entry.checksum ->
            do_take_valid_crc(fd, rest, [entry | acc])

          rest == [] ->
            case recover_trailing_cbor_block(data, entry.checksum) do
              {:ok, exact_size} ->
                Enum.reverse([%{entry | block_size: exact_size} | acc])

              :error ->
                Enum.reverse(acc)
            end

          true ->
            Enum.reverse(acc)
        end

      _ ->
        Enum.reverse(acc)
    end
  end

  defp recover_trailing_cbor_block(data, expected_crc) do
    case Cbor.decode_prefix(data) do
      {:ok, _term, rest} ->
        exact_size = byte_size(data) - byte_size(rest)
        item = binary_part(data, 0, exact_size)

        if :erlang.crc32(item) == expected_crc do
          {:ok, exact_size}
        else
          :error
        end

      _ ->
        :error
    end
  end

  defp rewrite_recovered_chunk(dir, chunk_no, []) do
    remove_chunk_files(dir, chunk_no)
    :ok
  end

  defp rewrite_recovered_chunk(dir, chunk_no, valid_entries) do
    last = List.last(valid_entries)
    truncate_file(chunk_path(dir, chunk_no, "chunk"), last.block_offset + last.block_size)

    truncate_file(
      chunk_path(dir, chunk_no, "secondary"),
      length(valid_entries) * @secondary_entry_size
    )

    prim_bin = rebuild_primary(valid_entries)
    write_replace_sync(chunk_path(dir, chunk_no, "primary"), prim_bin)
  end

  defp rebuild_primary(entries) do
    {offsets, _cur_slot, _cur_sec} =
      Enum.reduce(entries, {[<<0::32-big>>], 0, 0}, fn entry, {acc, cur_slot, cur_sec} ->
        pad_count = entry.rel_slot - cur_slot
        pads = List.duplicate(<<cur_sec::32-big>>, pad_count)
        next_sec = cur_sec + @secondary_entry_size
        {[<<next_sec::32-big>> | pads ++ acc], entry.rel_slot + 1, next_sec}
      end)

    IO.iodata_to_binary([<<@primary_version::8>>, Enum.reverse(offsets)])
  end

  defp verify_entries_loop(_fd, [], count, bytes), do: {:ok, %{blocks: count, bytes: bytes}}

  defp verify_entries_loop(fd, [entry | rest], count, bytes) do
    case :file.pread(fd, entry.block_offset, entry.block_size) do
      {:ok, data} when byte_size(data) == entry.block_size ->
        if :erlang.crc32(data) == entry.checksum do
          verify_entries_loop(fd, rest, count + 1, bytes + byte_size(data))
        else
          {:error, {:crc_mismatch, entry.chunk_no, entry.rel_slot}}
        end

      _ ->
        {:error, {:truncated_chunk, entry.chunk_no, entry.rel_slot}}
    end
  end

  defp iter_entries_loop(_fd, [], acc, _fun), do: {:ok, acc}

  defp iter_entries_loop(fd, [entry | rest], acc, fun) do
    case :file.pread(fd, entry.block_offset, entry.block_size) do
      {:ok, data} when byte_size(data) == entry.block_size ->
        if :erlang.crc32(data) == entry.checksum do
          iter_entries_loop(fd, rest, fun.({data, entry}, acc), fun)
        else
          {:error, {:crc_mismatch, entry.chunk_no, entry.rel_slot}}
        end

      _ ->
        {:error, {:truncated_chunk, entry.chunk_no, entry.rel_slot}}
    end
  end

  defp validate_monotonic(nil, _chunk_no, _rel_slot), do: :ok

  defp validate_monotonic(%{chunk_no: prev_c, rel_slot: prev_r}, chunk_no, rel_slot) do
    if {chunk_no, rel_slot} > {prev_c, prev_r} do
      :ok
    else
      {:error, :non_monotonic_slot}
    end
  end

  defp lookup_primary(<<@primary_version::8, offsets::binary>>, rel_slot) do
    byte_pos = rel_slot * 4

    if byte_pos + 8 <= byte_size(offsets) do
      <<_::binary-size(byte_pos), cur::32-big, next::32-big, _::binary>> = offsets
      {:ok, cur, next}
    else
      :not_found
    end
  end

  defp lookup_primary(_, _), do: {:error, :invalid_primary_file}

  defp read_entry_and_block(sec_file, chunk_file, chunk_no, rel_slot, sec_offset) do
    with {:ok, sec_fd} <- :file.open(String.to_charlist(sec_file), [:read, :binary, :raw]),
         {:ok, %{size: chunk_len}} <- File.stat(chunk_file) do
      try do
        case :file.pread(sec_fd, sec_offset, @secondary_entry_size * 2) do
          {:ok, <<rec::binary-size(@secondary_entry_size), next_bo::64-big, _::binary>>} ->
            parse_and_read_block(rec, next_bo, chunk_file, chunk_no, rel_slot)

          {:ok, <<rec::binary-size(@secondary_entry_size)>>} ->
            parse_and_read_block(rec, chunk_len, chunk_file, chunk_no, rel_slot)

          _ ->
            {:error, :corrupt_secondary_entry}
        end
      after
        :file.close(sec_fd)
      end
    end
  end

  defp parse_and_read_block(rec, next_offset, chunk_file, chunk_no, rel_slot) do
    <<block_offset::64-big, header_offset::16-big, header_size::16-big, checksum::32-big,
      header_hash::binary-size(32), block_or_ebb::64-big>> = rec

    block_size = next_offset - block_offset

    if block_size < 0 do
      {:error, :invalid_block_size}
    else
      with {:ok, chunk_fd} <- :file.open(String.to_charlist(chunk_file), [:read, :binary, :raw]) do
        try do
          case :file.pread(chunk_fd, block_offset, block_size) do
            {:ok, data} when byte_size(data) == block_size ->
              if :erlang.crc32(data) == checksum do
                entry = %{
                  block_offset: block_offset,
                  block_size: block_size,
                  header_offset: header_offset,
                  header_size: header_size,
                  checksum: checksum,
                  header_hash: header_hash,
                  block_or_ebb: block_or_ebb,
                  chunk_no: chunk_no,
                  rel_slot: rel_slot,
                  is_ebb: rel_slot == 0
                }

                {:ok, data, entry}
              else
                {:error, :crc_mismatch}
              end

            _ ->
              {:error, :truncated_chunk}
          end
        after
          :file.close(chunk_fd)
        end
      end
    end
  end

  defp parse_chunk_entries(<<@primary_version::8, offsets::binary>>, sec_bin, chunk_len, chunk_no)
       when rem(byte_size(offsets), 4) == 0 and byte_size(offsets) >= 8 do
    rel_slots = extract_populated_slots(offsets, 0, [])
    sec_count = div(byte_size(sec_bin), @secondary_entry_size)

    raw_entries =
      Enum.reduce_while(rel_slots, {:ok, []}, fn {rel_slot, sec_offset}, {:ok, acc} ->
        idx = div(sec_offset, @secondary_entry_size)

        if rem(sec_offset, @secondary_entry_size) == 0 and idx < sec_count do
          <<_::binary-size(sec_offset), block_offset::64-big, header_offset::16-big,
            header_size::16-big, checksum::32-big, header_hash::binary-size(32),
            block_or_ebb::64-big, _::binary>> = sec_bin

          entry = %{
            block_offset: block_offset,
            header_offset: header_offset,
            header_size: header_size,
            checksum: checksum,
            header_hash: header_hash,
            block_or_ebb: block_or_ebb,
            chunk_no: chunk_no,
            rel_slot: rel_slot,
            is_ebb: rel_slot == 0
          }

          {:cont, {:ok, [entry | acc]}}
        else
          {:halt, {:error, :primary_secondary_mismatch}}
        end
      end)

    case raw_entries do
      {:ok, rev_entries} ->
        entries = Enum.reverse(rev_entries)
        with_sizes = attach_block_sizes(entries, chunk_len, [])
        {:ok, with_sizes}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp parse_chunk_entries(_, _, _, _), do: {:error, :invalid_primary_file}

  defp extract_populated_slots(<<_last::32-big>>, _rel, acc), do: Enum.reverse(acc)

  defp extract_populated_slots(<<cur::32-big, next::32-big, rest::binary>>, rel, acc) do
    next_acc = if next > cur, do: [{rel, cur} | acc], else: acc
    extract_populated_slots(<<next::32-big, rest::binary>>, rel + 1, next_acc)
  end

  defp attach_block_sizes([], _chunk_len, acc), do: Enum.reverse(acc)

  defp attach_block_sizes([last], chunk_len, acc) do
    size = max(chunk_len - last.block_offset, 0)
    Enum.reverse([Map.put(last, :block_size, size) | acc])
  end

  defp attach_block_sizes([first, second | rest], chunk_len, acc) do
    size = max(second.block_offset - first.block_offset, 0)
    attach_block_sizes([second | rest], chunk_len, [Map.put(first, :block_size, size) | acc])
  end

  defp list_chunks(dir) do
    case File.ls(dir) do
      {:ok, files} ->
        files
        |> Enum.filter(&String.ends_with?(&1, ".primary"))
        |> Enum.flat_map(fn name ->
          case Integer.parse(String.trim_trailing(name, ".primary")) do
            {n, ""} -> [n]
            _ -> []
          end
        end)
        |> Enum.sort()

      {:error, _} ->
        []
    end
  end

  defp list_all_chunk_numbers(dir) do
    case File.ls(dir) do
      {:ok, files} ->
        files
        |> Enum.flat_map(fn name ->
          case Regex.run(~r/^(\d+)\.(chunk|primary|secondary)$/, name) do
            [_, digits, _ext] -> [String.to_integer(digits)]
            _ -> []
          end
        end)
        |> Enum.uniq()
        |> Enum.sort()

      {:error, _} ->
        []
    end
  end

  defp find_tip(_dir, []), do: nil

  defp find_tip(dir, chunks) do
    chunks
    |> Enum.reverse()
    |> Enum.find_value(fn chunk_no ->
      case read_chunk_entries(dir, chunk_no) do
        {:ok, [_ | _] = entries} -> List.last(entries)
        _ -> nil
      end
    end)
  end

  defp build_hash_index(dir, chunks) do
    Enum.reduce(chunks, %{}, fn chunk_no, acc ->
      case read_chunk_entries(dir, chunk_no) do
        {:ok, entries} ->
          Enum.reduce(entries, acc, fn entry, inner ->
            Map.put(inner, entry.header_hash, {entry.chunk_no, entry.rel_slot})
          end)

        {:error, _} ->
          acc
      end
    end)
  end

  defp append_primary_sync(prim_file, rel_slot, sec_offset, next_sec_offset) do
    cur_size = file_size(prim_file)

    if cur_size < 5 do
      pad_count = max(rel_slot, 0)
      pads = :binary.copy(<<0::32-big>>, pad_count)
      data = <<@primary_version::8, 0::32-big, pads::binary, next_sec_offset::32-big>>
      write_replace_sync(prim_file, data)
    else
      existing_slots = div(cur_size - 1, 4) - 1
      pad_count = max(rel_slot - existing_slots, 0)
      pads = :binary.copy(<<sec_offset::32-big>>, pad_count)
      append_sync(prim_file, <<pads::binary, next_sec_offset::32-big>>)
    end
  end

  defp persist_engine_index(nil, _hash, _chunk_no, _rel_slot), do: :ok

  defp persist_engine_index({eng_mod, eng_db}, hash, chunk_no, rel_slot) do
    eng_mod.put(eng_db, @bh_prefix <> hash, <<chunk_no::32-big, rel_slot::32-big>>, sync: true)
  end

  defp write_replace_sync(path, data) do
    tmp = path <> ".tmp"

    with {:ok, fd} <- :file.open(String.to_charlist(tmp), [:write, :binary, :raw]),
         :ok <-
           (try do
              with :ok <- :file.write(fd, data),
                   :ok <- :file.sync(fd) do
                :ok
              end
            after
              :file.close(fd)
            end),
         :ok <- File.rename(tmp, path) do
      sync_dir(Path.dirname(path))
    end
  end

  defp append_sync(path, data) do
    with {:ok, fd} <- :file.open(String.to_charlist(path), [:append, :binary, :raw]) do
      try do
        with :ok <- :file.write(fd, data),
             :ok <- :file.sync(fd) do
          :ok
        end
      after
        :file.close(fd)
      end
    end
  end

  defp truncate_file(path, size) do
    with {:ok, fd} <- :file.open(String.to_charlist(path), [:read, :write, :binary, :raw]) do
      try do
        with {:ok, _} <- :file.position(fd, size),
             :ok <- :file.truncate(fd),
             :ok <- :file.sync(fd) do
          :ok
        end
      after
        :file.close(fd)
      end
    end
  end

  defp sync_dir(dir) do
    Storage.Fs.sync_dir(dir)
  end

  defp file_size(path) do
    case File.stat(path) do
      {:ok, %{size: size}} -> size
      {:error, _} -> 0
    end
  end
end
