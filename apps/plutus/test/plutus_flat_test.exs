defmodule Plutus.FlatTest do
  use ExUnit.Case, async: true

  alias Plutus.{Data, Flat, Value}

  test "encodes and decodes all term forms and constant types round-trip" do
    {:ok, val} = Value.from_entries([{<<1, 2>>, [{<<"tok">>, 42}, {<<"z">>, -5}]}])

    term =
      {:constr, 2,
       [
         {:lam, {:var, 1}},
         {:delay, {:force, {:builtin, :add_integer}}},
         {:apply, {:con, :integer, -123_456_789_012_345_678_901},
          {:con, :bytestring, <<0, 255, 17>>}},
         {:con, :string, "hello λ"},
         {:con, :unit, :unit},
         {:con, :bool, true},
         {:con, :bool, false},
         {:con, {:list, :integer}, [1, -2, 3]},
         {:con, {:array, :bool}, {true, false}},
         {:con, {:pair, :integer, :bytestring}, {7, <<9, 8>>}},
         {:con, :data, {:constr, 128, [{:i, 0}, {:b, :binary.copy(<<7>>, 80)}]}},
         {:con, :value, val},
         {:con, {:list, :bls12_381_g1_element}, []},
         {:case, {:constr, 0, []}, {{:con, :integer, 1}, :error}}
       ]}

    program = {:program, {1, 1, 0}, term}
    {:ok, flat} = Flat.encode(program)
    assert {:ok, ^program} = Flat.decode(flat, plutus_version: :v3, protocol_version: 11)
  end

  test "enforces PV11 constr field limit and type header tag limit" do
    fields_1024 = List.duplicate(:error, 1024)
    fields_1025 = List.duplicate(:error, 1025)

    {:ok, flat_1024} = Flat.encode({:program, {1, 1, 0}, {:constr, 0, fields_1024}})
    {:ok, flat_1025} = Flat.encode({:program, {1, 1, 0}, {:constr, 0, fields_1025}})

    assert {:ok, _} = Flat.decode(flat_1024, plutus_version: :v3, protocol_version: 11)

    assert {:error, :constructor_too_wide} =
             Flat.decode(flat_1025, plutus_version: :v3, protocol_version: 11)

    assert {:ok, _} = Flat.decode(flat_1025, plutus_version: :v3, protocol_version: 10)

    nested_ok = Enum.reduce(1..15, :integer, fn _, acc -> {:list, acc} end)
    nested_too_deep = Enum.reduce(1..16, :integer, fn _, acc -> {:list, acc} end)

    {:ok, flat_type_ok} = Flat.encode({:program, {1, 1, 0}, {:con, nested_ok, []}})
    {:ok, flat_type_bad} = Flat.encode({:program, {1, 1, 0}, {:con, nested_too_deep, []}})

    assert {:ok, _} = Flat.decode(flat_type_ok, plutus_version: :v3, protocol_version: 11)

    assert {:error, :type_header_too_long} =
             Flat.decode(flat_type_bad, plutus_version: :v3, protocol_version: 11)
  end

  test "rejects inner Flat trailing bytes for all versions, outer CBOR trailing bytes for V3 only, BLS values, and non-canonical values" do
    {:ok, flat} = Flat.encode({:program, {1, 1, 0}, {:con, :integer, 1}})

    assert {:error, {:trailing_bytes, 1}} =
             Flat.decode(flat <> <<0>>, plutus_version: :v3, protocol_version: 11)

    assert {:error, {:trailing_bytes, 1}} =
             Flat.decode(flat <> <<0>>, plutus_version: :v2, protocol_version: 11)

    assert {:error, {:trailing_bytes, 1}} =
             Flat.decode(flat <> <<0>>, plutus_version: :v1, protocol_version: 11)

    {:ok, bls_empty_list} =
      Flat.encode({:program, {1, 1, 0}, {:con, {:list, :bls12_381_g1_element}, []}})

    assert {:ok, _} = Flat.decode(bls_empty_list, plutus_version: :v3, protocol_version: 11)

    assert {:error, :bls_value_not_supported} =
             Flat.encode({:program, {1, 1, 0}, {:con, :bls12_381_g1_element, <<>>}})

    cbor_wrapped = Cbor.encode({:bytes, flat})
    assert {:ok, ^flat} = Flat.unwrap_cbor(cbor_wrapped)
    assert {:ok, ^flat} = Flat.unwrap_cbor(cbor_wrapped <> <<0x00>>, plutus_version: :v1)
    assert {:ok, ^flat} = Flat.unwrap_cbor(cbor_wrapped <> <<0x00>>, plutus_version: :v2)
    assert {:error, _} = Flat.unwrap_cbor(cbor_wrapped <> <<0x00>>, plutus_version: :v3)
    assert {:ok, {:program, {1, 1, 0}, {:con, :integer, 1}}} = Flat.decode_turbo(cbor_wrapped)
  end

  test "Plutus.Data enforces 64-byte chunks and encodes canonical Constr tags and bignums" do
    long_bytes = :binary.copy(<<0xAB>>, 130)
    big_pos = Bitwise.bsl(1, 64)
    big_neg = -Bitwise.bsl(1, 64) - 1

    data =
      {:constr, 128,
       [
         {:b, long_bytes},
         {:i, big_pos},
         {:i, big_neg},
         {:constr, 0, []},
         {:constr, 7, [{:list, [{:i, 1}]}]},
         {:map, [{{:b, <<1>>}, {:i, -1}}]}
       ]}

    cbor = Data.to_cbor(data)
    assert {:ok, ^data} = Data.from_cbor(cbor)

    over_limit_bytes = Cbor.encode({:bytes, :binary.copy(<<0>>, 65)})
    assert {:error, :bytestring_chunk_too_long} = Data.from_cbor(over_limit_bytes)

    {:ok, flat} = Flat.encode({:program, {1, 1, 0}, {:con, :integer, 1}})
    indef_wrapper = <<0x5F>> <> Cbor.encode({:bytes, flat}) <> <<0xFF>>
    assert {:error, :expected_cbor_bytestring} = Flat.unwrap_cbor(indef_wrapper)

    non_minimal_pos_bignum = <<0xD8, 0x02, 0x41, 0x01>>
    non_minimal_neg_bignum = <<0xD8, 0x03, 0x41, 0x01>>
    assert {:error, :non_minimal_bignum_tag} = Data.from_cbor(non_minimal_pos_bignum)
    assert {:error, :non_minimal_bignum_tag} = Data.from_cbor(non_minimal_neg_bignum)

    minimal_pos_bignum = <<0xC2, 0x41, 0x01>>
    minimal_neg_bignum = <<0xC3, 0x41, 0x01>>
    assert {:ok, {:i, 1}} = Data.from_cbor(minimal_pos_bignum)
    assert {:ok, {:i, -2}} = Data.from_cbor(minimal_neg_bignum)
  end

  test "Finding #4: rejects unbound De Bruijn variables in unevaluated UPLC code during Flat decode" do
    {:ok, open_in_delay} = Flat.encode({:program, {1, 0, 0}, {:delay, {:var, 1}}})
    assert {:error, {:free_variable, 1, 0}} = Flat.decode(open_in_delay)

    {:ok, zero_var} = Flat.encode({:program, {1, 0, 0}, {:lam, {:var, 0}}})
    assert {:error, {:free_variable, 0, 1}} = Flat.decode(zero_var)

    {:ok, out_of_scope_branch} =
      Flat.encode({:program, {1, 1, 0}, {:lam, {:constr, 0, [{:var, 1}, {:var, 2}]}}})

    assert {:error, {:free_variable, 2, 1}} = Flat.decode(out_of_scope_branch)
  end

  test "Flat.decode rejects overlong >10-byte Word64 varints for var/constr, accepts Natural versions, and Syntax checks bounds" do
    overlong_var_body =
      <<2::4, 0::4, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x01>>

    {:ok, hdr} = Flat.encode({:program, {1, 0, 0}, {:lam, {:var, 1}}})
    <<maj::8, min::8, pat::8, _::binary>> = hdr
    overlong_prog = <<maj, min, pat, overlong_var_body::binary>>
    assert {:error, :word64_overflow} = Flat.decode(overlong_prog)

    {:ok, constr_hdr} = Flat.encode({:program, {1, 1, 0}, {:constr, 0, []}})
    <<cmaj::8, cmin::8, cpat::8, _::binary>> = constr_hdr

    overlong_constr_body =
      <<8::4, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x01::4>>

    assert {:error, :word64_overflow} =
             Flat.decode(<<cmaj, cmin, cpat, overlong_constr_body::binary>>)

    two_pow_64 = 18_446_744_073_709_551_616
    {:ok, encoded_ver} = Flat.encode({:program, {two_pow_64, 0, 0}, :error})
    assert {:ok, {:program, {^two_pow_64, 0, 0}, :error}} = Flat.decode(encoded_ver)

    assert {:error, :unsupported_program_version} =
             Plutus.Syntax.check_supported_version({two_pow_64, 0, 0}, :v3, 10)

    big = Bitwise.bsl(1, 200)
    {:ok, big_bytes} = Flat.encode({:program, {1, 0, 0}, {:con, :integer, big}})
    assert {:ok, {:program, {1, 0, 0}, {:con, :integer, ^big}}} = Flat.decode(big_bytes)
  end
end
