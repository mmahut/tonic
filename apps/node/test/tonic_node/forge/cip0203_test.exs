defmodule TonicNode.Forge.Cip0203Test do
  use ExUnit.Case, async: true

  import Bitwise

  alias TonicNode.Forge.Cip0203

  test "tonic_id is 66 and CIP-0203 test vectors encode and decode accurately" do
    assert Cip0203.tonic_id() == 66

    assert {:ok, 0} = Cip0203.encode_minor(0)
    assert {:ok, 65} = Cip0203.encode_minor(65)
    assert {:ok, 66} = Cip0203.encode_minor(66)
    assert {:ok, 67} = Cip0203.encode_minor(67)
    assert {:ok, 69} = Cip0203.encode_minor(69)
    assert {:ok, 255} = Cip0203.encode_minor(255)
    assert {:ok, 315_973} = Cip0203.encode_minor(69, 1234)
    assert {:ok, 1_073_741_637} = Cip0203.encode_minor(69, 4_194_303)
    assert {:ok, 1_073_741_822} = Cip0203.encode_minor(254, 4_194_303)

    assert {:ok, %{scheme: 0, id: 0, payload: 0, decoded_payload: nil}} = Cip0203.decode_minor(0)

    assert {:ok, %{scheme: 0, id: 66, payload: 0, decoded_payload: nil}} =
             Cip0203.decode_minor(66)

    assert {:ok, %{scheme: 0, id: 69, payload: 1234, decoded_payload: nil}} =
             Cip0203.decode_minor(315_973)

    assert {:ok, %{scheme: 0, id: 69, payload: 4_194_303, decoded_payload: nil}} =
             Cip0203.decode_minor(1_073_741_637)

    assert {:ok, %{scheme: 0, id: 254, payload: 4_194_303, decoded_payload: nil}} =
             Cip0203.decode_minor(1_073_741_822)

    assert {:ok, %{scheme: 0, id: 255, payload: 4_194_303, decoded_payload: nil}} =
             Cip0203.decode_minor(1_073_741_823)

    assert {:ok, %{scheme: 1, id: nil, payload: nil, decoded_payload: nil}} =
             Cip0203.decode_minor(1_073_741_893)
  end

  test "rejects reserved IDs, out-of-range IDs, non-zero payloads for 0/255, and invalid options" do
    for reserved <- 1..15 do
      assert {:error, {:reserved_cip0203_id, ^reserved}} = Cip0203.encode_minor(reserved)
    end

    assert {:error, {:invalid_cip0203_id, -1}} = Cip0203.encode_minor(-1)
    assert {:error, {:invalid_cip0203_id, 256}} = Cip0203.encode_minor(256)
    assert {:error, {:invalid_cip0203_id, 420}} = Cip0203.encode_minor(420)
    assert {:error, {:invalid_cip0203_id, "66"}} = Cip0203.encode_minor("66")

    assert {:error, {:non_zero_payload_forbidden_for_id, 0}} = Cip0203.encode_minor(0, 1)
    assert {:error, {:non_zero_payload_forbidden_for_id, 255}} = Cip0203.encode_minor(255, 1)
    assert {:error, {:invalid_cip0203_payload, -1}} = Cip0203.encode_minor(66, -1)
    assert {:error, {:invalid_cip0203_payload, 4_194_304}} = Cip0203.encode_minor(66, 4_194_304)

    assert {:error, {:invalid_cip0203_minor, -1}} = Cip0203.decode_minor(-1)
    assert {:error, {:invalid_cip0203_minor, 4_294_967_296}} = Cip0203.decode_minor(4_294_967_296)

    assert {:ok, 66} = Cip0203.resolve_header_minor([])
    assert {:ok, 0} = Cip0203.resolve_header_minor(producer_id: 0)

    assert {:error, {:payload_requires_tonic_id, 0}} =
             Cip0203.resolve_header_minor(producer_id: 0, cip0203_payload: true)

    assert {:error, {:payload_requires_tonic_id, 69}} =
             Cip0203.resolve_header_minor(producer_id: 69, cip0203_payload: [version: {0, 1, 0}])

    assert {:error, {:invalid_cip0203_payload_option, :bad}} =
             Cip0203.resolve_header_minor(producer_id: 66, cip0203_payload: :bad)
  end

  test "encodes and decodes Tonic payload versions and backends matching test vectors" do
    assert {:ok, 66} = Cip0203.encode_tonic()
    assert {:ok, 66} = Cip0203.encode_tonic(payload_enabled: false)

    assert {:ok, 263_490} =
             Cip0203.encode_tonic(
               payload_enabled: true,
               version: {0, 1, 0},
               crypto_backend: "rust_nif",
               storage_backend: "rocksdb"
             )

    assert {:ok, decoded_default} = Cip0203.decode_minor(263_490)
    assert decoded_default.id == 66
    assert decoded_default.payload == 0x000405

    assert decoded_default.decoded_payload == %{
             layout_version: 0,
             release_major: 0,
             release_minor: 1,
             release_patch: 0,
             version: {0, 1, 0},
             crypto_backend: "rust_nif",
             storage_backend: "rocksdb"
           }

    assert {:ok, 264_514} = Cip0203.encode_tonic(payload_enabled: true)
    assert {:ok, 264_514} = Cip0203.resolve_header_minor(producer_id: 66, cip0203_payload: true)
    assert {:ok, decoded_pure} = Cip0203.decode_minor(264_514)
    assert decoded_pure.id == 66
    assert decoded_pure.payload == 0x000409

    assert decoded_pure.decoded_payload == %{
             layout_version: 0,
             release_major: 0,
             release_minor: 1,
             release_patch: 0,
             version: {0, 1, 0},
             crypto_backend: "pure_elixir",
             storage_backend: "rocksdb"
           }

    assert {:ok, 2_099_778} =
             Cip0203.resolve_header_minor(
               producer_id: 66,
               cip0203_payload: [
                 version: "v0.8.0-rc.1+abc",
                 crypto_backend: "pure_elixir",
                 storage_backend: "lmdb"
               ]
             )

    assert {:ok, decoded_future} = Cip0203.decode_minor(2_099_778)
    assert decoded_future.id == 66
    assert decoded_future.payload == 0x00200A

    assert decoded_future.decoded_payload == %{
             layout_version: 0,
             release_major: 0,
             release_minor: 8,
             release_patch: 0,
             version: {0, 8, 0},
             crypto_backend: "pure_elixir",
             storage_backend: "lmdb"
           }

    assert {:error, {:version_out_of_range, {16, 0, 0}}} =
             Cip0203.encode_payload(version: {16, 0, 0})

    assert {:error, {:invalid_crypto_backend, "openssl"}} =
             Cip0203.encode_payload(crypto_backend: "openssl")

    assert {:error, {:invalid_storage_backend, "sqlite"}} =
             Cip0203.encode_payload(storage_backend: "sqlite")

    assert {:error, {:unsupported_layout_version, 1}} =
             Cip0203.decode_payload(1 <<< 20)
  end

  test "payload definition JSON matches Cip0203 bit layout and enums" do
    def_path = Path.expand("../../../../../docs/cip-0203-payload-definition.json", __DIR__)
    doc = JSON.decode!(File.read!(def_path))

    assert doc["definition_format"] == 0
    assert doc["layout_version"]["bits"] == [20, 21]
    fields = doc["layout_version"]["layouts"]["0"]["fields"]

    by_name = Map.new(fields, fn f -> {f["name"], f} end)
    assert by_name["release_major"]["bits"] == [16, 19]
    assert by_name["release_minor"]["bits"] == [10, 15]
    assert by_name["release_patch"]["bits"] == [4, 9]

    assert by_name["crypto_backend"]["bits"] == [2, 3]

    assert by_name["crypto_backend"]["values"] == %{
             "0" => "unspecified",
             "1" => "rust_nif",
             "2" => "pure_elixir"
           }

    assert by_name["storage_backend"]["bits"] == [0, 1]

    assert by_name["storage_backend"]["values"] == %{
             "0" => "unspecified",
             "1" => "rocksdb",
             "2" => "lmdb"
           }

    {:ok, payload} =
      Cip0203.encode_payload(
        version: {1, 2, 3},
        crypto_backend: "pure_elixir",
        storage_backend: "lmdb"
      )

    extract = fn [low, high] ->
      width = high - low + 1
      mask = (1 <<< width) - 1
      Bitwise.band(Bitwise.bsr(payload, low), mask)
    end

    assert extract.(by_name["release_major"]["bits"]) == 1
    assert extract.(by_name["release_minor"]["bits"]) == 2
    assert extract.(by_name["release_patch"]["bits"]) == 3

    assert by_name["crypto_backend"]["values"][
             Integer.to_string(extract.(by_name["crypto_backend"]["bits"]))
           ] ==
             "pure_elixir"

    assert by_name["storage_backend"]["values"][
             Integer.to_string(extract.(by_name["storage_backend"]["bits"]))
           ] ==
             "lmdb"
  end
end
