defmodule TonicNode.Forge.Credentials do
  alias Cbor.Annotated
  alias Codec.Conway.Block
  alias Consensus.Leios.BlsCert
  alias Consensus.Praos.HeaderValidator
  alias Crypto.Pure.Bls12381.G2

  @bls_envelope_type "BlsSigningKey_bls12-381-BLS-Signature-Minimal-Signature-Size"

  defstruct [
    :pool_id,
    :cold_vkey,
    :vrf_skey,
    :vrf_vkey,
    :vrf_vkey_hash,
    :kes_skey,
    :kes_vkey,
    :kes_period,
    :start_kes_period,
    :ocert_seq_no,
    :ocert_sig,
    :max_kes_evolutions,
    :kes_path,
    :vrf_path,
    :ocert_path,
    :bls_path,
    bls_keys: []
  ]

  @type bls_key :: %{
          skey: non_neg_integer(),
          vkey: <<_::1536>>,
          vkey_compressed: <<_::768>>
        }

  @type t :: %__MODULE__{
          pool_id: <<_::224>>,
          cold_vkey: <<_::256>>,
          vrf_skey: <<_::512>>,
          vrf_vkey: <<_::256>>,
          vrf_vkey_hash: <<_::256>>,
          kes_skey: binary(),
          kes_vkey: <<_::256>>,
          kes_period: non_neg_integer(),
          start_kes_period: non_neg_integer(),
          ocert_seq_no: non_neg_integer(),
          ocert_sig: <<_::512>>,
          max_kes_evolutions: pos_integer(),
          kes_path: String.t() | nil,
          vrf_path: String.t() | nil,
          ocert_path: String.t() | nil,
          bls_path: String.t() | nil,
          bls_keys: [bls_key()]
        }

  @spec load(keyword()) :: {:ok, t()} | {:error, term()}
  def load(opts) when is_list(opts) do
    kes_path = Keyword.fetch!(opts, :kes_path)
    vrf_path = Keyword.fetch!(opts, :vrf_path)
    ocert_path = Keyword.fetch!(opts, :ocert_path)
    bls_path = Keyword.get(opts, :bls_path)
    max_kes = Keyword.fetch!(opts, :max_kes_evolutions)

    with :ok <- check_key_permissions(kes_path),
         :ok <- check_key_permissions(vrf_path),
         {:ok, raw_kes} <- read_envelope_bytes(kes_path, "KesSigningKey_ed25519_kes_2^6"),
         {:ok, raw_vrf} <- read_envelope_bytes(vrf_path, "VrfSigningKey_PraosVRF"),
         {:ok, {ocert, cold_vk}} <- read_ocert_envelope(ocert_path),
         {:ok, bls_keys} <- maybe_load_bls_keys(bls_path) do
      from_raw(
        %{
          kes_skey: raw_kes,
          vrf_skey: raw_vrf,
          operational_cert: ocert,
          cold_vkey: cold_vk,
          kes_path: kes_path,
          vrf_path: vrf_path,
          ocert_path: ocert_path,
          bls_path: bls_path,
          bls_keys: bls_keys
        },
        max_kes_evolutions: max_kes
      )
    end
  end

  @spec from_raw(map(), keyword()) :: {:ok, t()} | {:error, term()}
  def from_raw(attrs, opts) when is_map(attrs) and is_list(opts) do
    max_kes = Keyword.fetch!(opts, :max_kes_evolutions)

    with {:ok, raw_kes} <- fetch_cred_field(attrs, :kes_skey),
         {:ok, kes_skey, kes_period} <- normalize_kes_skey(raw_kes),
         {:ok, <<vrf_seed::binary-size(32), vrf_vk::binary-size(32)>>} <- fetch_cred_field(attrs, :vrf_skey),
         {:ok, {<<hot_vk::binary-size(32)>>, seq_no, start_kes_period, <<ocert_sig::binary-size(64)>>}} <-
           fetch_cred_field(attrs, :operational_cert),
         {:ok, <<cold_vk::binary-size(32)>>} <- fetch_cred_field(attrs, :cold_vkey),
         :ok <- verify_ocert(cold_vk, hot_vk, seq_no, start_kes_period, ocert_sig),
         :ok <- verify_vrf_seed(vrf_seed, vrf_vk),
         :ok <- verify_kes_pair(kes_skey, kes_period, hot_vk) do
      {:ok,
       %__MODULE__{
         pool_id: Crypto.blake2b_224(cold_vk),
         cold_vkey: cold_vk,
         vrf_skey: vrf_seed <> vrf_vk,
         vrf_vkey: vrf_vk,
         vrf_vkey_hash: Crypto.blake2b_256(vrf_vk),
         kes_skey: kes_skey,
         kes_vkey: hot_vk,
         kes_period: kes_period,
         start_kes_period: start_kes_period,
         ocert_seq_no: seq_no,
         ocert_sig: ocert_sig,
         max_kes_evolutions: max_kes,
         kes_path: Map.get(attrs, :kes_path),
         vrf_path: Map.get(attrs, :vrf_path),
         ocert_path: Map.get(attrs, :ocert_path),
         bls_path: Map.get(attrs, :bls_path),
         bls_keys: Map.get(attrs, :bls_keys, [])
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_credentials}
    end
  end

  defp fetch_cred_field(attrs, key) do
    case Map.fetch(attrs, key) do
      {:ok, val} -> {:ok, val}
      :error -> {:error, {:missing_credential_field, key}}
    end
  end

  @spec operational_cert(t()) :: {<<_::256>>, non_neg_integer(), non_neg_integer(), <<_::512>>}
  def operational_cert(%__MODULE__{} = c) do
    {c.kes_vkey, c.ocert_seq_no, c.start_kes_period, c.ocert_sig}
  end

  @spec remaining_kes_periods(t(), non_neg_integer()) :: integer()
  def remaining_kes_periods(%__MODULE__{} = c, abs_kes_period)
      when is_integer(abs_kes_period) and abs_kes_period >= 0 do
    rel = abs_kes_period - c.start_kes_period
    c.max_kes_evolutions - rel
  end

  @spec evolve_to(t(), non_neg_integer()) :: {:ok, t()} | {:error, term()}
  def evolve_to(%__MODULE__{} = c, abs_kes_period)
      when is_integer(abs_kes_period) and abs_kes_period >= 0 do
    rel = abs_kes_period - c.start_kes_period

    cond do
      rel < 0 ->
        {:error, {:kes_before_start, abs_kes_period, c.start_kes_period}}

      rel >= c.max_kes_evolutions ->
        {:error, {:kes_expired, rel, c.max_kes_evolutions}}

      rel < c.kes_period ->
        {:error, {:kes_already_evolved, c.kes_period, rel}}

      rel == c.kes_period ->
        {:ok, c}

      true ->
        step_evolve(c, rel)
    end
  end

  @spec sign_header_body(t(), binary(), non_neg_integer()) ::
          {:ok, <<_::3584>>, t()} | {:error, term()}
  def sign_header_body(%__MODULE__{} = c, header_body_raw, abs_kes_period)
      when is_binary(header_body_raw) and is_integer(abs_kes_period) and abs_kes_period >= 0 do
    with {:ok, evolved} <- evolve_to(c, abs_kes_period),
         {:ok, sig} <- Crypto.kes_sign(evolved.kes_skey, header_body_raw) do
      {:ok, sig, evolved}
    end
  end

  @spec reload(t()) :: {:ok, t()} | {:error, term()}
  def reload(%__MODULE__{
        kes_path: kp,
        vrf_path: vp,
        ocert_path: op,
        bls_path: bp,
        max_kes_evolutions: max_k
      })
      when is_binary(kp) and is_binary(vp) and is_binary(op) do
    load(kes_path: kp, vrf_path: vp, ocert_path: op, bls_path: bp, max_kes_evolutions: max_k)
  end

  def reload(%__MODULE__{}), do: {:error, :no_credential_paths}

  defp step_evolve(%__MODULE__{kes_period: target} = c, target) do
    {:ok, c}
  end

  defp step_evolve(%__MODULE__{kes_skey: sk, kes_period: cur} = c, target) do
    case Crypto.kes_update(sk) do
      {:ok, next_sk} ->
        step_evolve(%{c | kes_skey: next_sk, kes_period: cur + 1}, target)

      :expired ->
        {:error, {:kes_expired, cur + 1, c.max_kes_evolutions}}

      {:error, _} = err ->
        err
    end
  end

  defp normalize_kes_skey(<<raw::binary-size(608)>>) do
    {:ok, raw <> <<0::32-big>>, 0}
  end

  defp normalize_kes_skey(<<_raw::binary-size(608), period::32-big>> = sk) do
    {:ok, sk, period}
  end

  defp normalize_kes_skey(_), do: {:error, :invalid_kes_skey}

  defp verify_ocert(cold_vk, hot_vk, seq_no, start_kes_period, ocert_sig) do
    msg = HeaderValidator.ocert_signable(hot_vk, seq_no, start_kes_period)

    if Crypto.ed25519_verify(cold_vk, msg, ocert_sig) do
      :ok
    else
      {:error, :invalid_ocert_signature}
    end
  end

  defp verify_vrf_seed(vrf_seed, vrf_vk) do
    case Crypto.vrf_keypair_from_seed(vrf_seed) do
      {:ok, {^vrf_vk, _}} -> :ok
      {:ok, _} -> {:error, :vrf_key_mismatch}
      {:error, _} = err -> err
    end
  end

  defp verify_kes_pair(kes_skey, period, hot_vk) do
    case Crypto.kes_sign(kes_skey, "tonic_kes_probe") do
      {:ok, sig} ->
        if Crypto.kes_verify(hot_vk, period, "tonic_kes_probe", sig) do
          :ok
        else
          {:error, :kes_key_mismatch}
        end

      {:error, _} = err ->
        err
    end
  end

  defp read_envelope_bytes(path, expected_type) do
    with {:ok, %{"type" => type, "cborHex" => hex}} <- read_json_envelope(path),
         :ok <- check_envelope_type(type, expected_type),
         {:ok, bin} <- decode_hex(hex),
         {:ok, %Annotated{term: {:bytes, bytes}}} <- Cbor.decode(bin) do
      {:ok, bytes}
    else
      {:error, _} = err -> err
      _ -> {:error, {:invalid_envelope, path}}
    end
  end

  defp read_ocert_envelope(path) do
    with {:ok, %{"type" => type, "cborHex" => hex}} <- read_json_envelope(path),
         :ok <- check_envelope_type(type, "NodeOperationalCertificate"),
         {:ok, bin} <- decode_hex(hex),
         {:ok, %Annotated{term: {:array, [oc_ann, %Annotated{term: {:bytes, cold_vk}}]}}} <-
           Cbor.decode(bin),
         {:ok, ocert} <- Block.decode_operational_cert(oc_ann) do
      {:ok, {ocert, cold_vk}}
    else
      {:error, _} = err -> err
      _ -> {:error, {:invalid_ocert_envelope, path}}
    end
  end

  defp maybe_load_bls_keys(nil), do: {:ok, []}

  defp maybe_load_bls_keys(path) when is_binary(path) do
    with :ok <- check_key_permissions(path),
         {:ok, decoded} <- read_json_envelope(path) do
      envelopes =
        cond do
          is_map(decoded) -> [decoded]
          is_list(decoded) and decoded != [] -> decoded
          true -> :invalid
        end

      if envelopes == :invalid do
        {:error, {:invalid_envelope, path}}
      else
        Enum.reduce_while(envelopes, {:ok, []}, fn env, {:ok, acc} ->
          case decode_bls_envelope(env, path) do
            {:ok, key} -> {:cont, {:ok, [key | acc]}}
            {:error, _} = err -> {:halt, err}
          end
        end)
        |> case do
          {:ok, rev} -> {:ok, Enum.reverse(rev)}
          {:error, _} = err -> err
        end
      end
    end
  end

  defp decode_bls_envelope(%{"type" => type, "cborHex" => hex}, path) do
    with :ok <- check_envelope_type(type, @bls_envelope_type),
         {:ok, bin} <- decode_hex(hex),
         {:ok, %Annotated{term: {:bytes, <<sk_bytes::binary-size(32)>>}}} <- Cbor.decode(bin),
         sk = :binary.decode_unsigned(sk_bytes, :big),
         {:ok, vkey} <- BlsCert.derive_vkey(sk),
         {:ok, vkey_compressed} <- G2.compress_bytes(vkey) do
      {:ok, %{skey: sk, vkey: vkey, vkey_compressed: vkey_compressed}}
    else
      {:error, _} = err -> err
      _ -> {:error, {:invalid_envelope, path}}
    end
  end

  defp decode_bls_envelope(_env, path), do: {:error, {:invalid_envelope, path}}

  defp read_json_envelope(path) do
    with {:ok, raw} <- File.read(path) do
      {:ok, JSON.decode!(raw)}
    end
  rescue
    e -> {:error, {:invalid_json, Exception.message(e)}}
  end

  defp check_key_permissions(path) do
    case File.stat(path) do
      {:ok, %File.Stat{mode: mode}} ->
        if Bitwise.band(mode, 0o077) == 0 do
          :ok
        else
          {:error, {:insecure_key_permissions, path, Integer.to_string(Bitwise.band(mode, 0o777), 8)}}
        end

      {:error, reason} ->
        {:error, {:key_stat_failed, path, reason}}
    end
  end

  defp check_envelope_type(actual, expected) when actual == expected, do: :ok
  defp check_envelope_type(actual, expected), do: {:error, {:unexpected_key_type, actual, expected}}

  defp decode_hex(hex) when is_binary(hex) do
    case Base.decode16(String.trim(hex), case: :mixed) do
      {:ok, bin} -> {:ok, bin}
      :error -> {:error, :invalid_hex}
    end
  end

  defimpl Inspect do
    def inspect(creds, opts) do
      redacted = %{
        creds
        | vrf_skey: "REDACTED",
          kes_skey: "REDACTED",
          bls_keys: Enum.map(creds.bls_keys, &Map.put(&1, :skey, "REDACTED"))
      }

      Inspect.Any.inspect(redacted, opts)
    end
  end
end
