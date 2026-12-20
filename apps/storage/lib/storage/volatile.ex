defmodule Storage.Volatile do
  alias Storage.Immutable

  @magic "TNV1"
  @header_size 92
  @default_blocks_per_file 1000
  @genesis_prev_hash <<0::256>>

  defstruct [
    :dir,
    :blocks_per_file,
    :active_file_id,
    :by_hash,
    :by_slot,
    :successors,
    :file_counts,
    :file_max_slot
  ]

  @type block_info :: %{
          slot: non_neg_integer(),
          block_no: non_neg_integer(),
          hash: binary(),
          prev_hash: binary(),
          file_id: non_neg_integer(),
          offset: non_neg_integer(),
          size: non_neg_integer(),
          checksum: non_neg_integer()
        }

  @type t :: %__MODULE__{
          dir: String.t(),
          blocks_per_file: pos_integer(),
          active_file_id: non_neg_integer(),
          by_hash: %{optional(binary()) => block_info()},
          by_slot: %{optional(non_neg_integer()) => MapSet.t(binary())},
          successors: %{optional(binary()) => MapSet.t(binary())},
          file_counts: %{optional(non_neg_integer()) => non_neg_integer()},
          file_max_slot: %{optional(non_neg_integer()) => non_neg_integer()}
        }

  @spec open(String.t(), keyword()) :: {:ok, t()} | {:error, term()}
  def open(dir, opts \\ []) when is_binary(dir) and is_list(opts) do
    blocks_per_file = Keyword.get(opts, :blocks_per_file, @default_blocks_per_file)
    recover_corrupt_files? = Keyword.get(opts, :recover_corrupt_files, false)
    File.mkdir_p!(dir)

    raw_file_ids = list_file_ids(dir)
    file_ids = remove_trailing_empty_files(dir, raw_file_ids)
    last_id = List.last(file_ids)

    initial = %__MODULE__{
      dir: dir,
      blocks_per_file: blocks_per_file,
      active_file_id: last_id || 0,
      by_hash: %{},
      by_slot: %{},
      successors: %{},
      file_counts: %{},
      file_max_slot: %{}
    }

    Enum.reduce_while(file_ids, {:ok, initial}, fn file_id, {:ok, acc} ->
      allow_truncate? = recover_corrupt_files? or file_id == last_id

      case recover_file(acc, file_id, allow_truncate?) do
        {:ok, next_acc} -> {:cont, {:ok, next_acc}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  @spec put_block(t(), map(), keyword()) :: {:ok, t(), block_info()} | {:error, term()}
  def put_block(
        %__MODULE__{} = db,
        %{slot: slot, block_no: block_no, hash: hash, prev_hash: prev_hash, bytes: bytes},
        opts \\ []
      )
      when is_integer(slot) and slot >= 0 and is_integer(block_no) and block_no >= 0 and
             is_binary(hash) and byte_size(hash) == 32 and is_binary(prev_hash) and
             byte_size(prev_hash) == 32 and is_binary(bytes) and is_list(opts) do
    sync? = Keyword.get(opts, :sync, true)

    case Map.get(db.by_hash, hash) do
      %{} = existing ->
        {:ok, db, existing}

      nil ->
        file_id =
          if Map.get(db.file_counts, db.active_file_id, 0) >= db.blocks_per_file do
            db.active_file_id + 1
          else
            db.active_file_id
          end

        path = block_file_path(db.dir, file_id)
        new_file? = not File.exists?(path)
        offset = file_size(path)
        size = byte_size(bytes)

        payload =
          <<slot::64-big, block_no::64-big, hash::binary-size(32), prev_hash::binary-size(32),
            bytes::binary>>

        checksum = :erlang.crc32(payload)
        record = <<@magic, size::32-big, checksum::32-big, payload::binary>>

        with :ok <- append_data(path, record, sync?),
             :ok <- if(new_file? and sync?, do: Storage.Fs.sync_dir(db.dir), else: :ok) do
          info = %{
            slot: slot,
            block_no: block_no,
            hash: hash,
            prev_hash: prev_hash,
            file_id: file_id,
            offset: offset,
            size: size,
            checksum: checksum
          }

          new_db = index_info(%{db | active_file_id: file_id}, info)
          {:ok, new_db, info}
        end
    end
  end

  @spec get_info(t(), binary()) :: {:ok, block_info()} | :not_found
  def get_info(%__MODULE__{by_hash: by_hash}, hash) when is_binary(hash) do
    case Map.get(by_hash, hash) do
      nil -> :not_found
      info -> {:ok, info}
    end
  end

  @spec get_block(t(), binary()) :: {:ok, binary(), block_info()} | :not_found | {:error, term()}
  def get_block(%__MODULE__{by_hash: by_hash, dir: dir}, hash) when is_binary(hash) do
    case Map.get(by_hash, hash) do
      nil -> :not_found
      info -> get_block_by_info(dir, info)
    end
  end

  @spec get_block_by_info(t() | binary(), block_info()) ::
          {:ok, binary(), block_info()} | {:error, term()}
  def get_block_by_info(%__MODULE__{dir: dir}, info), do: get_block_by_info(dir, info)

  def get_block_by_info(dir, info) when is_binary(dir) and is_map(info) do
    path = block_file_path(dir, info.file_id)

    with {:ok, fd} <- :file.open(String.to_charlist(path), [:read, :binary, :raw]) do
      try do
        case :file.pread(fd, info.offset, @header_size + info.size) do
          {:ok, <<@magic, size::32-big, checksum::32-big, payload::binary>>}
          when size == info.size and byte_size(payload) == 80 + info.size ->
            if :erlang.crc32(payload) == checksum do
              <<_slot::64-big, _bno::64-big, h::binary-size(32), _ph::binary-size(32),
                bytes::binary>> = payload

              if h == info.hash do
                {:ok, bytes, info}
              else
                {:error, :stale_volatile_offset}
              end
            else
              {:error, :crc_mismatch}
            end

          _ ->
            {:error, :corrupt_volatile_record}
        end
      after
        :file.close(fd)
      end
    end
  end

  @spec get_by_slot(t(), non_neg_integer()) :: [block_info()]
  def get_by_slot(%__MODULE__{by_slot: by_slot, by_hash: by_hash}, slot)
      when is_integer(slot) and slot >= 0 do
    by_slot
    |> Map.get(slot, MapSet.new())
    |> Enum.map(&Map.fetch!(by_hash, &1))
    |> Enum.sort_by(& &1.hash)
  end

  @spec successors(t(), binary()) :: [block_info()]
  def successors(%__MODULE__{successors: succ, by_hash: by_hash}, prev_hash)
      when is_binary(prev_hash) do
    succ
    |> Map.get(prev_hash, MapSet.new())
    |> Enum.map(&Map.fetch!(by_hash, &1))
    |> Enum.sort_by(&{&1.slot, &1.hash})
  end

  @spec tips(t()) :: [block_info()]
  def tips(%__MODULE__{by_hash: by_hash, successors: succ}) do
    by_hash
    |> Map.values()
    |> Enum.filter(fn info ->
      case Map.get(succ, info.hash) do
        nil -> true
        set -> MapSet.size(set) == 0
      end
    end)
    |> Enum.sort_by(fn info -> {-info.block_no, info.slot, info.hash} end)
  end

  @spec chain_to_tip(t(), binary(), binary() | :origin) ::
          {:ok, [block_info()]} | {:error, term()}
  def chain_to_tip(%__MODULE__{} = db, tip_hash, anchor_hash \\ :origin)
      when is_binary(tip_hash) do
    walk_back(db, tip_hash, anchor_hash, [], MapSet.new())
  end

  @spec promote_to_immutable(t(), Immutable.t(), binary(), pos_integer()) ::
          {:ok, t(), Immutable.t(), non_neg_integer()} | {:error, term()}
  def promote_to_immutable(%__MODULE__{} = vol, %Immutable{} = imm, tip_hash, k \\ 2_160)
      when is_binary(tip_hash) and is_integer(k) and k > 0 do
    anchor =
      case Immutable.tip(imm) do
        nil -> :origin
        %{header_hash: h} -> h
      end

    with {:ok, chain} <- chain_to_tip(vol, tip_hash, anchor) do
      promote_count = max(length(chain) - k, 0)

      if promote_count == 0 do
        {:ok, vol, imm, 0}
      else
        to_promote = Enum.take(chain, promote_count)

        with {:ok, imm2} <- append_promoted_blocks(vol, imm, to_promote),
             last_promoted = List.last(to_promote),
             last_is_ebb? = imm2.tip != nil and imm2.tip.is_ebb,
             gc_slot = if(last_is_ebb?, do: last_promoted.slot, else: last_promoted.slot + 1),
             {:ok, vol2, _removed} <- gc(vol, gc_slot) do
          {:ok, vol2, imm2, promote_count}
        end
      end
    end
  end

  @spec gc(t(), non_neg_integer()) :: {:ok, t(), non_neg_integer()} | {:error, term()}
  def gc(%__MODULE__{} = db, min_slot) when is_integer(min_slot) and min_slot >= 0 do
    removable_files =
      db.file_max_slot
      |> Enum.filter(fn {_file_id, max_slot} -> max_slot < min_slot end)
      |> Enum.map(&elem(&1, 0))
      |> MapSet.new()

    compact_threshold = max(div(db.blocks_per_file, 4), 1)

    {compact_plans, untouched_infos} =
      db.by_hash
      |> Map.values()
      |> Enum.reject(fn info -> MapSet.member?(removable_files, info.file_id) end)
      |> Enum.group_by(& &1.file_id)
      |> Enum.reduce({[], []}, fn {file_id, infos}, {plans_acc, kept_acc} ->
        {expired, live} = Enum.split_with(infos, fn info -> info.slot < min_slot end)

        compact? =
          expired != [] and
            (file_id != db.active_file_id or length(expired) >= compact_threshold)

        if compact? do
          {[{file_id, Enum.sort_by(live, & &1.offset)} | plans_acc], kept_acc}
        else
          {plans_acc, infos ++ kept_acc}
        end
      end)

    if MapSet.size(removable_files) == 0 and compact_plans == [] do
      {:ok, db, 0}
    else
      with {:ok, compacted_infos} <- compact_files(db.dir, compact_plans) do
        Enum.each(removable_files, fn fid ->
          File.rm(block_file_path(db.dir, fid))
        end)

        _ = Storage.Fs.sync_dir(db.dir)

        next_active =
          if MapSet.member?(removable_files, db.active_file_id) do
            db.active_file_id + 1
          else
            db.active_file_id
          end

        rebuilt =
          Enum.reduce(
            compacted_infos ++ untouched_infos,
            %__MODULE__{
              dir: db.dir,
              blocks_per_file: db.blocks_per_file,
              active_file_id: next_active,
              by_hash: %{},
              by_slot: %{},
              successors: %{},
              file_counts: %{},
              file_max_slot: %{}
            },
            fn info, acc -> index_info(acc, info) end
          )

        {:ok, rebuilt, MapSet.size(removable_files) + length(compact_plans)}
      end
    end
  end

  defp compact_files(dir, plans) do
    plans
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.reduce_while({:ok, []}, fn {file_id, sorted_live}, {:ok, acc} ->
      case compact_file(dir, file_id, sorted_live) do
        {:ok, updated_infos} -> {:cont, {:ok, updated_infos ++ acc}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  defp compact_file(dir, file_id, sorted_live) do
    path = block_file_path(dir, file_id)
    tmp_path = path <> ".compact"

    read_res =
      with {:ok, rfd} <- :file.open(String.to_charlist(path), [:read, :binary, :raw]) do
        try do
          Enum.reduce_while(sorted_live, {:ok, {0, [], []}}, fn info,
                                                                {:ok, {offset, raw_acc, info_acc}} ->
            total_len = @header_size + info.size

            case :file.pread(rfd, info.offset, total_len) do
              {:ok, raw} when byte_size(raw) == total_len ->
                updated = %{info | offset: offset}
                {:cont, {:ok, {offset + total_len, [raw | raw_acc], [updated | info_acc]}}}

              {:ok, _partial} ->
                {:halt, {:error, :corrupt_volatile_record}}

              :eof ->
                {:halt, {:error, :corrupt_volatile_record}}

              {:error, reason} ->
                {:halt, {:error, reason}}
            end
          end)
        after
          :file.close(rfd)
        end
      end

    with {:ok, {_total_bytes, raw_rev, info_rev}} <- read_res,
         :ok <- write_sync_file(tmp_path, Enum.reverse(raw_rev)),
         :ok <- File.rename(tmp_path, path) do
      {:ok, Enum.reverse(info_rev)}
    else
      {:error, reason} ->
        _ = File.rm(tmp_path)
        {:error, reason}
    end
  end

  defp write_sync_file(path, data) do
    with {:ok, fd} <- :file.open(String.to_charlist(path), [:write, :binary, :raw]) do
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

  @spec count(t()) :: non_neg_integer()
  def count(%__MODULE__{by_hash: by_hash}), do: map_size(by_hash)

  @spec block_file_path(String.t(), non_neg_integer()) :: String.t()
  def block_file_path(dir, file_id) do
    Path.join(dir, "blocks-#{file_id}.dat")
  end

  @spec read_cardano_blocks(String.t()) :: {:ok, [binary()]} | {:error, term()}
  def read_cardano_blocks(dir) when is_binary(dir) do
    with {:ok, files} <- File.ls(dir) do
      block_files =
        files
        |> Enum.filter(&Regex.match?(~r/^blocks-\d+\.dat$/, &1))
        |> Enum.sort_by(fn name ->
          [_, n] = Regex.run(~r/^blocks-(\d+)\.dat$/, name)
          String.to_integer(n)
        end)

      Enum.reduce_while(block_files, {:ok, []}, fn name, {:ok, acc} ->
        case File.read(Path.join(dir, name)) do
          {:ok, bin} ->
            {:cont, {:ok, decode_cardano_cbor_stream(bin, acc)}}

          {:error, reason} ->
            {:halt, {:error, {:volatile_read_failed, name, reason}}}
        end
      end)
      |> case do
        {:ok, rev} -> {:ok, Enum.reverse(rev)}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp decode_cardano_cbor_stream(<<>>, acc), do: acc

  defp decode_cardano_cbor_stream(bin, acc) do
    case Cbor.decode_prefix(bin) do
      {:ok, %Cbor.Annotated{raw: raw}, rest} ->
        decode_cardano_cbor_stream(rest, [raw | acc])

      {:error, _} ->
        acc
    end
  end

  defp append_promoted_blocks(_vol, imm, []), do: {:ok, imm}

  defp append_promoted_blocks(vol, imm, [info | rest]) do
    with {:ok, bytes, _} <- get_block(vol, info.hash),
         {:ok, imm2, _entry} <-
           Immutable.append(imm, %{
             slot: info.slot,
             hash: info.hash,
             bytes: bytes,
             is_ebb: ebb_wrapped_bytes?(bytes)
           }) do
      append_promoted_blocks(vol, imm2, rest)
    end
  end

  defp ebb_wrapped_bytes?(<<130, 0, _::binary>>), do: true
  defp ebb_wrapped_bytes?(<<159, 0, _::binary>>), do: true
  defp ebb_wrapped_bytes?(_), do: false

  defp walk_back(_db, hash, anchor, acc, _seen) when hash == anchor do
    {:ok, acc}
  end

  defp walk_back(_db, @genesis_prev_hash, :origin, acc, _seen) do
    {:ok, acc}
  end

  defp walk_back(db, hash, anchor, acc, seen) do
    if MapSet.member?(seen, hash) do
      {:error, :cycle_detected}
    else
      case Map.get(db.by_hash, hash) do
        nil ->
          {:error, {:missing_ancestor, hash}}

        info ->
          walk_back(db, info.prev_hash, anchor, [info | acc], MapSet.put(seen, hash))
      end
    end
  end

  defp recover_file(db, file_id, allow_truncate?) do
    path = block_file_path(db.dir, file_id)

    case File.read(path) do
      {:ok, bin} ->
        {infos, valid_bytes} = scan_records(bin, file_id, 0, [])

        cond do
          valid_bytes == byte_size(bin) ->
            {:ok, Enum.reduce(infos, db, fn info, acc -> index_info(acc, info) end)}

          allow_truncate? ->
            with :ok <- truncate_file(path, valid_bytes),
                 :ok <- Storage.Fs.sync_dir(db.dir) do
              {:ok, Enum.reduce(infos, db, fn info, acc -> index_info(acc, info) end)}
            end

          true ->
            {:error, {:corrupt_volatile_file, file_id, valid_bytes}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp scan_records(<<>>, _file_id, offset, acc), do: {Enum.reverse(acc), offset}

  defp scan_records(
         <<@magic, size::32-big, checksum::32-big, slot::64-big, block_no::64-big,
           hash::binary-size(32), prev_hash::binary-size(32), rest::binary>>,
         file_id,
         offset,
         acc
       )
       when byte_size(rest) >= size do
    <<bytes::binary-size(size), tail::binary>> = rest

    payload =
      <<slot::64-big, block_no::64-big, hash::binary-size(32), prev_hash::binary-size(32),
        bytes::binary>>

    if :erlang.crc32(payload) == checksum do
      info = %{
        slot: slot,
        block_no: block_no,
        hash: hash,
        prev_hash: prev_hash,
        file_id: file_id,
        offset: offset,
        size: size,
        checksum: checksum
      }

      scan_records(tail, file_id, offset + @header_size + size, [info | acc])
    else
      {Enum.reverse(acc), offset}
    end
  end

  defp scan_records(_partial_or_corrupt, _file_id, offset, acc) do
    {Enum.reverse(acc), offset}
  end

  defp index_info(db, info) do
    by_hash = Map.put(db.by_hash, info.hash, info)

    by_slot =
      Map.update(db.by_slot, info.slot, MapSet.new([info.hash]), &MapSet.put(&1, info.hash))

    successors =
      Map.update(
        db.successors,
        info.prev_hash,
        MapSet.new([info.hash]),
        &MapSet.put(&1, info.hash)
      )

    file_counts = Map.update(db.file_counts, info.file_id, 1, &(&1 + 1))

    file_max_slot =
      Map.update(db.file_max_slot, info.file_id, info.slot, &max(&1, info.slot))

    %{
      db
      | by_hash: by_hash,
        by_slot: by_slot,
        successors: successors,
        file_counts: file_counts,
        file_max_slot: file_max_slot
    }
  end

  defp list_file_ids(dir) do
    case File.ls(dir) do
      {:ok, files} ->
        files
        |> Enum.flat_map(fn name ->
          case Regex.run(~r/^blocks-(\d+)\.dat$/, name) do
            [_, digits] -> [String.to_integer(digits)]
            _ -> []
          end
        end)
        |> Enum.sort()

      {:error, _} ->
        []
    end
  end

  defp remove_trailing_empty_files(dir, file_ids) do
    {rev_kept, removed?} =
      file_ids
      |> Enum.reverse()
      |> remove_leading_zero_byte_files(dir, false)

    if removed?, do: _ = Storage.Fs.sync_dir(dir)
    Enum.reverse(rev_kept)
  end

  defp remove_leading_zero_byte_files([], _dir, removed?), do: {[], removed?}

  defp remove_leading_zero_byte_files([file_id | rest] = all, dir, removed?) do
    path = block_file_path(dir, file_id)

    case File.stat(path) do
      {:ok, %{size: 0}} ->
        _ = File.rm(path)
        remove_leading_zero_byte_files(rest, dir, true)

      _ ->
        {all, removed?}
    end
  end

  @spec sync(t()) :: :ok | {:error, term()}
  def sync(%__MODULE__{} = db) do
    path = block_file_path(db.dir, db.active_file_id)

    if File.exists?(path) do
      with {:ok, fd} <- :file.open(String.to_charlist(path), [:read, :binary, :raw]) do
        try do
          with :ok <- :file.sync(fd) do
            Storage.Fs.sync_dir(db.dir)
          end
        after
          :file.close(fd)
        end
      end
    else
      :ok
    end
  end

  defp append_data(path, data, sync?) do
    with {:ok, fd} <- :file.open(String.to_charlist(path), [:append, :binary, :raw]) do
      try do
        with :ok <- :file.write(fd, data),
             :ok <- if(sync?, do: :file.sync(fd), else: :ok) do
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

  defp file_size(path) do
    case File.stat(path) do
      {:ok, %{size: size}} -> size
      {:error, _} -> 0
    end
  end
end
