defmodule TonicNode.Forge.Cip0203 do
  import Bitwise

  @tonic_id 66
  @scheme 0
  @layout_version 0
  @max_id 255
  @max_payload 0x3FFFFF
  @max_minor 0xFFFFFFFF

  @crypto_encode %{
    "unspecified" => 0,
    "rust_nif" => 1,
    "pure_elixir" => 2
  }
  @crypto_decode %{0 => "unspecified", 1 => "rust_nif", 2 => "pure_elixir"}

  @storage_encode %{
    "unspecified" => 0,
    "rocksdb" => 1,
    "lmdb" => 2
  }
  @storage_decode %{0 => "unspecified", 1 => "rocksdb", 2 => "lmdb"}

  @spec tonic_id() :: pos_integer()
  def tonic_id, do: @tonic_id

  @spec encode_minor(integer(), integer()) :: {:ok, non_neg_integer()} | {:error, term()}
  def encode_minor(id, payload \\ 0) do
    cond do
      not is_integer(id) or id < 0 or id > @max_id ->
        {:error, {:invalid_cip0203_id, id}}

      id in 1..15 ->
        {:error, {:reserved_cip0203_id, id}}

      not is_integer(payload) or payload < 0 or payload > @max_payload ->
        {:error, {:invalid_cip0203_payload, payload}}

      id in [0, 255] and payload != 0 ->
        {:error, {:non_zero_payload_forbidden_for_id, id}}

      true ->
        {:ok, @scheme <<< 30 ||| payload <<< 8 ||| id}
    end
  end

  @spec decode_minor(integer()) :: {:ok, map()} | {:error, term()}
  def decode_minor(minor) do
    if is_integer(minor) and minor >= 0 and minor <= @max_minor do
      scheme = minor >>> 30

      if scheme != 0 do
        {:ok, %{scheme: scheme, id: nil, payload: nil, decoded_payload: nil}}
      else
        id = minor &&& 0xFF
        payload = minor >>> 8 &&& @max_payload

        decoded_payload =
          if id == @tonic_id and payload != 0 do
            case decode_payload(payload) do
              {:ok, decoded} -> decoded
              {:error, _} -> nil
            end
          else
            nil
          end

        {:ok, %{scheme: scheme, id: id, payload: payload, decoded_payload: decoded_payload}}
      end
    else
      {:error, {:invalid_cip0203_minor, minor}}
    end
  end

  @spec encode_payload(keyword() | map()) :: {:ok, non_neg_integer()} | {:error, term()}
  def encode_payload(opts \\ []) do
    with {:ok, opt_map} <- normalize_opts(opts),
         :ok <- validate_layout_version(Map.get(opt_map, :layout_version, @layout_version)),
         {:ok, {maj, min, patch}} <- parse_version(Map.get(opt_map, :version, default_version())),
         {:ok, crypto_code} <-
           encode_backend(
             Map.get(opt_map, :crypto_backend, "unspecified"),
             @crypto_encode,
             :invalid_crypto_backend
           ),
         {:ok, storage_code} <-
           encode_backend(
             Map.get(opt_map, :storage_backend, "unspecified"),
             @storage_encode,
             :invalid_storage_backend
           ) do
      payload =
        @layout_version <<< 20 |||
          maj <<< 16 |||
          min <<< 10 |||
          patch <<< 4 |||
          crypto_code <<< 2 |||
          storage_code

      {:ok, payload}
    end
  end

  @spec decode_payload(integer()) :: {:ok, map()} | {:error, term()}
  def decode_payload(payload) do
    cond do
      not is_integer(payload) or payload < 0 or payload > @max_payload ->
        {:error, {:invalid_cip0203_payload, payload}}

      true ->
        lv = payload >>> 20 &&& 0x3

        if lv != @layout_version do
          {:error, {:unsupported_layout_version, lv}}
        else
          maj = payload >>> 16 &&& 0xF
          min = payload >>> 10 &&& 0x3F
          patch = payload >>> 4 &&& 0x3F
          crypto_code = payload >>> 2 &&& 0x3
          storage_code = payload &&& 0x3

          with {:ok, crypto_backend} <-
                 decode_backend(crypto_code, @crypto_decode, :invalid_crypto_backend_code),
               {:ok, storage_backend} <-
                 decode_backend(storage_code, @storage_decode, :invalid_storage_backend_code) do
            {:ok,
             %{
               layout_version: lv,
               release_major: maj,
               release_minor: min,
               release_patch: patch,
               version: {maj, min, patch},
               crypto_backend: crypto_backend,
               storage_backend: storage_backend
             }}
          end
        end
    end
  end

  @spec encode_tonic(keyword() | map()) :: {:ok, non_neg_integer()} | {:error, term()}
  def encode_tonic(opts \\ []) do
    with {:ok, opt_map} <- normalize_opts(opts) do
      case Map.get(opt_map, :payload_enabled, false) do
        false ->
          encode_minor(@tonic_id, 0)

        true ->
          payload_opts = %{
            version: Map.get(opt_map, :version, default_version()),
            crypto_backend: Map.get(opt_map, :crypto_backend, "pure_elixir"),
            storage_backend: Map.get(opt_map, :storage_backend, "rocksdb"),
            layout_version: Map.get(opt_map, :layout_version, @layout_version)
          }

          with {:ok, payload} <- encode_payload(payload_opts) do
            encode_minor(@tonic_id, payload)
          end

        other ->
          {:error, {:invalid_cip0203_payload_option, other}}
      end
    end
  end

  @spec resolve_header_minor(keyword() | map()) :: {:ok, non_neg_integer()} | {:error, term()}
  def resolve_header_minor(opts \\ []) do
    with {:ok, opt_map} <- normalize_opts(opts) do
      producer_id = Map.get(opt_map, :producer_id, @tonic_id)
      payload_opt = Map.get(opt_map, :cip0203_payload, false)

      cond do
        payload_opt in [false, nil] ->
          encode_minor(producer_id, 0)

        payload_opt == true and producer_id != @tonic_id ->
          {:error, {:payload_requires_tonic_id, producer_id}}

        payload_opt == true ->
          encode_tonic(payload_enabled: true)

        is_list(payload_opt) or is_map(payload_opt) ->
          if producer_id != @tonic_id do
            {:error, {:payload_requires_tonic_id, producer_id}}
          else
            with {:ok, nested_map} <- normalize_opts(payload_opt) do
              nested_map
              |> Map.put(:payload_enabled, true)
              |> encode_tonic()
            end
          end

        true ->
          {:error, {:invalid_cip0203_payload_option, payload_opt}}
      end
    end
  end

  @spec default_version() :: {non_neg_integer(), non_neg_integer(), non_neg_integer()}
  def default_version do
    vsn_str =
      case Application.spec(:node, :vsn) do
        vsn when is_list(vsn) -> List.to_string(vsn)
        _ -> "0.1.0"
      end

    case parse_version(vsn_str) do
      {:ok, triple} -> triple
      {:error, _} -> {0, 1, 0}
    end
  end

  defp normalize_opts(opts) when is_map(opts), do: {:ok, opts}

  defp normalize_opts(opts) when is_list(opts) do
    if Keyword.keyword?(opts) do
      {:ok, Map.new(opts)}
    else
      {:error, {:invalid_cip0203_options, opts}}
    end
  end

  defp normalize_opts(other), do: {:error, {:invalid_cip0203_options, other}}

  defp validate_layout_version(@layout_version), do: :ok
  defp validate_layout_version(other), do: {:error, {:unsupported_layout_version, other}}

  defp parse_version({maj, min, patch})
       when is_integer(maj) and is_integer(min) and is_integer(patch) do
    if maj in 0..15 and min in 0..63 and patch in 0..63 do
      {:ok, {maj, min, patch}}
    else
      {:error, {:version_out_of_range, {maj, min, patch}}}
    end
  end

  defp parse_version(vsn) when is_binary(vsn) do
    core =
      vsn
      |> String.trim_leading("v")
      |> String.split(["-", "+"], parts: 2)
      |> hd()

    case String.split(core, ".") do
      [maj_s, min_s, patch_s] ->
        with {maj, ""} <- Integer.parse(maj_s),
             {min, ""} <- Integer.parse(min_s),
             {patch, ""} <- Integer.parse(patch_s) do
          parse_version({maj, min, patch})
        else
          _ -> {:error, {:invalid_version, vsn}}
        end

      _ ->
        {:error, {:invalid_version, vsn}}
    end
  end

  defp parse_version(other), do: {:error, {:invalid_version, other}}

  defp encode_backend(val, table, err_tag) do
    case Map.fetch(table, val) do
      {:ok, code} -> {:ok, code}
      :error -> {:error, {err_tag, val}}
    end
  end

  defp decode_backend(code, table, err_tag) do
    case Map.fetch(table, code) do
      {:ok, name} -> {:ok, name}
      :error -> {:error, {err_tag, code}}
    end
  end
end
