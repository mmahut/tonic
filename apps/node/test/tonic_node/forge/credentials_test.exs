defmodule TonicNode.Forge.CredentialsTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Block
  alias Consensus.Praos.HeaderValidator
  alias TonicNode.Forge.Credentials

  defp generate_material(opts \\ []) do
    cold_seed = Keyword.get(opts, :cold_seed, :binary.copy(<<1>>, 32))
    vrf_seed = Keyword.get(opts, :vrf_seed, :binary.copy(<<2>>, 32))
    kes_seed = Keyword.get(opts, :kes_seed, :binary.copy(<<3>>, 32))
    seq_no = Keyword.get(opts, :seq_no, 0)
    start_kes_period = Keyword.get(opts, :start_kes_period, 0)

    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    msg = HeaderValidator.ocert_signable(hot_vk, seq_no, start_kes_period)
    {:ok, ocert_sig} = Crypto.ed25519_sign(cold_seed, msg)

    %{
      cold_seed: cold_seed,
      cold_vk: cold_vk,
      vrf_sk: vrf_sk,
      vrf_vk: vrf_vk,
      kes_sk_612: kes_sk_612,
      kes_sk_608: kes_sk_608,
      hot_vk: hot_vk,
      ocert: {hot_vk, seq_no, start_kes_period, ocert_sig}
    }
  end

  defp write_envelopes(dir, mat) do
    File.mkdir_p!(dir)
    kes_path = Path.join(dir, "kes.skey")
    vrf_path = Path.join(dir, "vrf.skey")
    ocert_path = Path.join(dir, "opcert.cert")

    kes_hex = Cbor.encode({:bytes, mat.kes_sk_608}) |> Base.encode16(case: :lower)
    vrf_hex = Cbor.encode({:bytes, mat.vrf_sk}) |> Base.encode16(case: :lower)

    ocert_hex =
      {:array, [Block.encode_operational_cert(mat.ocert), {:bytes, mat.cold_vk}]}
      |> Cbor.encode()
      |> Base.encode16(case: :lower)

    File.write!(
      kes_path,
      JSON.encode!(%{"type" => "KesSigningKey_ed25519_kes_2^6", "description" => "KES", "cborHex" => kes_hex})
    )

    File.write!(
      vrf_path,
      JSON.encode!(%{"type" => "VrfSigningKey_PraosVRF", "description" => "VRF", "cborHex" => vrf_hex})
    )

    File.write!(
      ocert_path,
      JSON.encode!(%{"type" => "NodeOperationalCertificate", "description" => "OCert", "cborHex" => ocert_hex})
    )

    File.chmod!(kes_path, 0o600)
    File.chmod!(vrf_path, 0o600)
    File.chmod!(ocert_path, 0o600)

    [kes_path: kes_path, vrf_path: vrf_path, ocert_path: ocert_path]
  end

  test "loads TextEnvelope files, signs across KES periods, and redacts inspect" do
    tmp = Path.join(System.tmp_dir!(), "tonic_creds_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    mat = generate_material(start_kes_period: 2, seq_no: 1)
    paths = write_envelopes(tmp, mat)

    {:ok, creds} = Credentials.load(paths ++ [max_kes_evolutions: 8])
    assert creds.pool_id == Crypto.blake2b_224(mat.cold_vk)
    assert creds.vrf_vkey == mat.vrf_vk
    assert creds.vrf_vkey_hash == Crypto.blake2b_256(mat.vrf_vk)
    assert creds.ocert_seq_no == 1
    assert creds.start_kes_period == 2
    assert creds.kes_period == 0
    assert Credentials.remaining_kes_periods(creds, 4) == 6

    inspected = inspect(creds)
    assert inspected =~ "REDACTED"
    refute inspected =~ Base.encode16(mat.vrf_sk, case: :lower)
    refute inspected =~ Base.encode16(mat.kes_sk_608, case: :lower)

    msg = "header_body_bytes"
    assert {:error, {:kes_before_start, 1, 2}} = Credentials.sign_header_body(creds, msg, 1)

    assert {:ok, sig2, creds2} = Credentials.sign_header_body(creds, msg, 2)
    assert Crypto.kes_verify(creds2.kes_vkey, 0, msg, sig2)

    assert {:ok, sig5, creds5} = Credentials.sign_header_body(creds2, msg, 5)
    assert creds5.kes_period == 3
    assert Crypto.kes_verify(creds5.kes_vkey, 3, msg, sig5)

    assert {:error, {:kes_already_evolved, 3, 2}} = Credentials.sign_header_body(creds5, msg, 4)
    assert {:error, {:kes_expired, 8, 8}} = Credentials.sign_header_body(creds5, msg, 10)
  end

  test "reload picks up rotated operational certificate and new KES key" do
    tmp = Path.join(System.tmp_dir!(), "tonic_creds_reload_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    mat1 = generate_material(seq_no: 0, kes_seed: :binary.copy(<<11>>, 32))
    paths = write_envelopes(tmp, mat1)
    {:ok, creds1} = Credentials.load(paths ++ [max_kes_evolutions: 64])
    assert creds1.ocert_seq_no == 0

    mat2 = generate_material(seq_no: 1, start_kes_period: 3, kes_seed: :binary.copy(<<12>>, 32))
    write_envelopes(tmp, mat2)

    {:ok, creds2} = Credentials.reload(creds1)
    assert creds2.ocert_seq_no == 1
    assert creds2.start_kes_period == 3
    assert creds2.kes_vkey == mat2.hot_vk
  end

  test "rejects invalid OCert signature, VRF key mismatch, KES mismatch, and missing fields" do
    mat = generate_material()
    {hot, seq, start_p, sig} = mat.ocert
    bad_sig = :binary.copy(<<0>>, 64)

    assert {:error, {:missing_credential_field, :kes_skey}} =
             Credentials.from_raw(%{}, max_kes_evolutions: 62)

    assert {:error, :invalid_ocert_signature} =
             Credentials.from_raw(
               %{
                 kes_skey: mat.kes_sk_612,
                 vrf_skey: mat.vrf_sk,
                 operational_cert: {hot, seq, start_p, bad_sig},
                 cold_vkey: mat.cold_vk
               },
               max_kes_evolutions: 62
             )

    <<vrf_seed::binary-size(32), _::binary-size(32)>> = mat.vrf_sk

    assert {:error, :vrf_key_mismatch} =
             Credentials.from_raw(
               %{
                 kes_skey: mat.kes_sk_612,
                 vrf_skey: vrf_seed <> :binary.copy(<<9>>, 32),
                 operational_cert: {hot, seq, start_p, sig},
                 cold_vkey: mat.cold_vk
               },
               max_kes_evolutions: 62
             )

    {:ok, {other_kes, _}} = Crypto.kes_keygen(:binary.copy(<<99>>, 32))

    assert {:error, :kes_key_mismatch} =
             Credentials.from_raw(
               %{
                 kes_skey: other_kes,
                 vrf_skey: mat.vrf_sk,
                 operational_cert: {hot, seq, start_p, sig},
                 cold_vkey: mat.cold_vk
               },
               max_kes_evolutions: 62
             )
  end

  test "rejects key files readable by group or others" do
    tmp = Path.join(System.tmp_dir!(), "tonic_creds_perm_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    mat = generate_material(start_kes_period: 2, seq_no: 1)
    paths = write_envelopes(tmp, mat)
    File.chmod!(paths[:kes_path], 0o644)

    assert {:error, {:insecure_key_permissions, _, "644"}} =
             Credentials.load(paths ++ [max_kes_evolutions: 8])
  end
end
