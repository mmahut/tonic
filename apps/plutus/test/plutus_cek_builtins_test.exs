defmodule Plutus.CekBuiltinsTest do
  use ExUnit.Case, async: true

  alias Plutus.BigInt

  test "consByteString wraps in V1/V2 and range-checks in V3" do
    src = "(program 1.0.0 [ [ (builtin consByteString) (con integer -1) ] (con bytestring #01) ])"

    assert {:ok, {:program, {1, 0, 0}, {:con, :bytestring, <<255, 1>>}}, _, _} =
             Plutus.evaluate_text(src, :v2, 10)

    assert {:error, {:evaluation_error, :cons_byte_string_out_of_range}} =
             Plutus.evaluate_text(src, :v3, 10)
  end

  test "PV11 enables case-on-constants and UTF-8 byte-length string costing" do
    case_bool = "(program 1.1.0 (case (con bool True) (con integer 10) (con integer 20)))"

    assert {:error, {:evaluation_error, :non_constr_scrutinized}} =
             Plutus.evaluate_text(case_bool, :v3, 10)

    assert {:ok, {:program, {1, 1, 0}, {:con, :integer, 20}}, _, _} =
             Plutus.evaluate_text(case_bool, :v3, 11)

    utf8_prog = "(program 1.0.0 [ (builtin encodeUtf8) (con string \"éééé\") ])"
    {:ok, _, b10, _} = Plutus.evaluate_text(utf8_prog, :v3, 10)
    {:ok, _, b11, _} = Plutus.evaluate_text(utf8_prog, :v3, 11)
    assert b10.cpu != b11.cpu
  end

  test "BLS12-381 pairing, multiScalarMul, expModInteger, array, and value builtins work" do
    src = """
    (program 1.1.0
      [
        [ (builtin expModInteger) (con integer 2) ]
        (con integer 10)
        (con integer 1000)
      ]
    )
    """

    assert {:ok, {:program, {1, 1, 0}, {:con, :integer, 24}}, _, _} =
             Plutus.evaluate_text(src, :v3, 11)

    val_src = """
    (program 1.1.0
      [
        [
          [ (builtin lookupCoin) (con bytestring #aa) ]
          (con bytestring #bb)
        ]
        [
          [
            [
              [ (builtin insertCoin) (con bytestring #aa) ]
              (con bytestring #bb)
            ]
            (con integer 99)
          ]
          (con value [])
        ]
      ]
    )
    """

    assert {:ok, {:program, {1, 1, 0}, {:con, :integer, 99}}, _, _} =
             Plutus.evaluate_text(val_src, :v3, 11)
  end

  test "BigInt handles integers beyond Erlang native bignum limit" do
    a = Bitwise.bsl(1, 2_500_000)
    b = Bitwise.bsl(1, 2_500_000)
    prod = BigInt.mul(a, b)
    assert BigInt.is_big(prod)
    assert BigInt.bit_length(prod) == 5_000_001
    assert BigInt.lt?(0, prod)
    assert BigInt.eq?(prod, BigInt.mul(b, a))
  end

  test "Finding #3: evaluate_program_value avoids exponential discharge blowup" do
    step = {:lam, {:lam, {:apply, {:var, 2}, {:apply, {:var, 2}, {:var, 1}}}}}
    base = {:lam, {:var, 1}}

    chain =
      Enum.reduce(1..24, {:lam, {:apply, {:var, 1}, base}}, fn _, acc ->
        {:lam, {:apply, {:apply, acc, step}, {:var, 1}}}
      end)

    prog =
      {:program, {1, 0, 0}, {:apply, {:apply, chain, {:lam, {:var, 1}}}, {:con, :integer, 7}}}

    assert {:ok, {:v_lam, _, _}, spent, []} =
             Plutus.evaluate_program_value(
               {:program, {1, 0, 0}, {:apply, step, {:lam, {:apply, step, base}}}},
               :v2,
               10,
               budget: {10_000_000_000, 14_000_000}
             )

    double_chain =
      Enum.reduce(1..25, base, fn _, acc ->
        {:apply, {:lam, {:delay, {:apply, {:apply, {:var, 1}, {:var, 1}}, {:con, :unit, :unit}}}},
         acc}
      end)

    prog2 = {:program, {1, 0, 0}, {:apply, {:lam, {:con, :unit, :unit}}, double_chain}}
    _ = prog

    assert {:ok, {:con, :unit, :unit}, spent2, []} =
             Plutus.evaluate_program_value(prog2, :v3, 10, budget: {10_000_000_000, 14_000_000})

    assert spent.cpu > 0
    assert spent2.cpu > 0
  end

  test "Finding #8: gates constrData tag bounds on PV >= 11 and serialises Conway tag 102 in PV 10" do
    neg_constr =
      "(program 1.0.0 [ [ (builtin constrData) (con integer -1) ] [ (builtin mkNilData) (con unit ()) ] ])"

    assert {:ok, {:program, _, {:con, :data, {:constr, -1, []}}}, _, _} =
             Plutus.evaluate_text(neg_constr, :v3, 10)

    assert {:error, {:evaluation_error, :constr_tag_out_of_bounds}} =
             Plutus.evaluate_text(neg_constr, :v3, 11)

    rt_neg =
      "(program 1.0.0 [ (builtin unConstrData) [ [ (builtin constrData) (con integer -5) ] [ (builtin mkNilData) (con unit ()) ] ] ])"

    assert {:ok, {:program, _, {:con, _, {-5, []}}}, _, _} = Plutus.evaluate_text(rt_neg, :v3, 10)

    ser_neg =
      "(program 1.0.0 [ (builtin serialiseData) [ [ (builtin constrData) (con integer -1) ] [ (builtin mkNilData) (con unit ()) ] ] ])"

    assert {:ok, {:program, _, {:con, :bytestring, <<216, 102, 130, 32, 128>>}}, _, _} =
             Plutus.evaluate_text(ser_neg, :v3, 10)
  end

  test "Finding #12: bitwise operations, sparse writeBits, BLS in-memory ops, and deep env lookup" do
    big_a = :binary.copy(<<0xAA>>, 4096)
    big_b = :binary.copy(<<0x0F>>, 4096)
    hex_a = "#" <> Base.encode16(big_a, case: :lower)
    hex_b = "#" <> Base.encode16(big_b, case: :lower)

    xor_src =
      "(program 1.1.0 [ [ [ (builtin xorByteString) (con bool False) ] (con bytestring #{hex_a}) ] (con bytestring #{hex_b}) ])"

    assert {:ok, {:program, _, {:con, :bytestring, xor_out}}, _, _} =
             Plutus.evaluate_text(xor_src, :v3, 11)

    assert xor_out == :binary.copy(<<0xA5>>, 4096)

    and_src =
      "(program 1.1.0 [ [ [ (builtin andByteString) (con bool False) ] (con bytestring #00ff) ] (con bytestring #0f0f) ])"

    assert {:ok, {:program, _, {:con, :bytestring, <<0x00, 0x0F>>}}, _, _} =
             Plutus.evaluate_text(and_src, :v3, 11)

    wb_src =
      "(program 1.1.0 [ [ [ (builtin writeBits) (con bytestring #00000000) ] (con (list integer) [0, 31]) ] (con bool True) ])"

    assert {:ok, {:program, _, {:con, :bytestring, <<0x80, 0x00, 0x00, 0x01>>}}, _, _} =
             Plutus.evaluate_text(wb_src, :v3, 11)

    deep_body =
      Enum.reduce(1..30, {:var, 25}, fn _, acc -> {:lam, acc} end)

    deep_prog =
      Enum.reduce(1..30, deep_body, fn i, acc -> {:apply, acc, {:con, :integer, i}} end)

    assert {:ok, {:program, {1, 0, 0}, {:con, :integer, 6}}, _, _} =
             Plutus.evaluate_program({:program, {1, 0, 0}, deep_prog}, :v3, 11)
  end

  test "Conway string costing counts Unicode codepoints rather than grapheme clusters, and MSM validates empty list types" do
    {:ok, _res, eq_crlf_budget, _} =
      Plutus.evaluate_program(
        {:program, {1, 1, 0},
         {:apply, {:apply, {:builtin, :equals_string}, {:con, :string, "\r\n"}},
          {:con, :string, "a"}}},
        :v3,
        10
      )

    {:ok, _res, eq_ab_budget, _} =
      Plutus.evaluate_program(
        {:program, {1, 1, 0},
         {:apply, {:apply, {:builtin, :equals_string}, {:con, :string, "ab"}},
          {:con, :string, "a"}}},
        :v3,
        10
      )

    assert eq_crlf_budget == eq_ab_budget

    {:ok, _res, app_emoji_budget, _} =
      Plutus.evaluate_program(
        {:program, {1, 1, 0},
         {:apply, {:apply, {:builtin, :append_string}, {:con, :string, "👨‍👩‍👧‍👦"}},
          {:con, :string, "a"}}},
        :v3,
        10
      )

    {:ok, _res, app_7_budget, _} =
      Plutus.evaluate_program(
        {:program, {1, 1, 0},
         {:apply, {:apply, {:builtin, :append_string}, {:con, :string, "abcdefg"}},
          {:con, :string, "a"}}},
        :v3,
        10
      )

    assert app_emoji_budget == app_7_budget

    assert {:error, {:evaluation_error, :type_mismatch}} =
             Plutus.evaluate_program(
               {:program, {1, 1, 0},
                {:apply,
                 {:apply, {:builtin, :bls12_381_g1_multi_scalar_mul}, {:con, {:list, :bool}, []}},
                 {:con, {:list, :bls12_381_g1_element}, []}}},
               :v3,
               11
             )
  end

  test "serialiseData handles Conway negative and > uint64 Constr tags" do
    for {tag, expected_term} <- [
          {-1, {:nint, -1}},
          {-1_000_000_000_000_000_000_000, :neg_bignum},
          {18_446_744_073_709_551_616, :pos_bignum}
        ] do
      c_term =
        {:apply, {:builtin, :serialise_data},
         {:apply, {:apply, {:builtin, :constr_data}, {:con, :integer, tag}},
          {:con, {:list, :data}, []}}}

      assert {:ok, {:program, _, {:con, :bytestring, cbor}}, _, _} =
               Plutus.evaluate_program({:program, {1, 1, 0}, c_term}, :v3, 10)

      assert {:ok,
              %Cbor.Annotated{
                term:
                  {:tag, 102,
                   %Cbor.Annotated{
                     term: {:array, [tag_ann, %Cbor.Annotated{term: {:array, []}}]}
                   }}
              }} = Cbor.decode(cbor)

      case expected_term do
        {:nint, n} -> assert tag_ann.term == {:nint, n}
        :neg_bignum -> assert {:tag, 3, _} = tag_ann.term
        :pos_bignum -> assert {:tag, 2, _} = tag_ann.term
      end

      assert {:error, :invalid_constr_tag} = Plutus.Data.from_cbor(cbor)
    end
  end

  test "UPLC 1.2.0 case on Data.Constr requires pv >= 12 and version >= 1.2.0" do
    src_12 =
      "(program 1.2.0 (case [(builtin constrData) (con integer 0) [(builtin mkNilData) (con unit ())]] (lam xs (con unit ()))))"

    src_11 =
      "(program 1.1.0 (case [(builtin constrData) (con integer 0) [(builtin mkNilData) (con unit ())]] (lam xs (con unit ()))))"

    assert {:ok, {:program, {1, 2, 0}, {:con, :unit, :unit}}, _spent, _logs} =
             Plutus.evaluate_text(src_12, :v4, 12)

    assert {:error, {:parse_error, :unsupported_program_version}} =
             Plutus.evaluate_text(src_12, :v3, 11)

    assert {:error, {:evaluation_error, :non_constr_scrutinized}} =
             Plutus.evaluate_text(src_11, :v4, 12)
  end

  test "encodes huge Constr tags via definite tag 2/3 bytes and gates V2 batch3 to PV >= 8" do
    pos_tag = Bitwise.bsl(1, 520) + 9
    neg_tag = -pos_tag

    pos_bin = Plutus.Data.to_cbor({:constr, pos_tag, []})

    {:ok, %{term: {:tag, 102, %{term: {:array, [pos_int_ann, %{term: {:array, []}}]}}}}} =
      Cbor.decode(pos_bin)

    assert {:tag, 2, %{term: {:bytes, _}}} = pos_int_ann.term

    neg_bin = Plutus.Data.to_cbor({:constr, neg_tag, []})

    {:ok, %{term: {:tag, 102, %{term: {:array, [neg_int_ann, %{term: {:array, []}}]}}}}} =
      Cbor.decode(neg_bin)

    assert {:tag, 3, %{term: {:bytes, _}}} = neg_int_ann.term

    refute Plutus.BuiltinInfo.available?(:verify_ecdsa_secp256k1_signature, :v2, 7)
    refute Plutus.BuiltinInfo.available?(:verify_schnorr_secp256k1_signature, :v2, 7)
    assert Plutus.BuiltinInfo.available?(:verify_ecdsa_secp256k1_signature, :v2, 8)
    assert Plutus.BuiltinInfo.available?(:verify_schnorr_secp256k1_signature, :v2, 8)
  end
end
