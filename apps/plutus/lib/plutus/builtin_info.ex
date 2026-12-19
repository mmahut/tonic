defmodule Plutus.BuiltinInfo do
  @builtins [
    {0, :add_integer, "addInteger", 0, 2, :batch1},
    {1, :subtract_integer, "subtractInteger", 0, 2, :batch1},
    {2, :multiply_integer, "multiplyInteger", 0, 2, :batch1},
    {3, :divide_integer, "divideInteger", 0, 2, :batch1},
    {4, :quotient_integer, "quotientInteger", 0, 2, :batch1},
    {5, :remainder_integer, "remainderInteger", 0, 2, :batch1},
    {6, :mod_integer, "modInteger", 0, 2, :batch1},
    {7, :equals_integer, "equalsInteger", 0, 2, :batch1},
    {8, :less_than_integer, "lessThanInteger", 0, 2, :batch1},
    {9, :less_than_equals_integer, "lessThanEqualsInteger", 0, 2, :batch1},
    {10, :append_byte_string, "appendByteString", 0, 2, :batch1},
    {11, :cons_byte_string, "consByteString", 0, 2, :batch1},
    {12, :slice_byte_string, "sliceByteString", 0, 3, :batch1},
    {13, :length_of_byte_string, "lengthOfByteString", 0, 1, :batch1},
    {14, :index_byte_string, "indexByteString", 0, 2, :batch1},
    {15, :equals_byte_string, "equalsByteString", 0, 2, :batch1},
    {16, :less_than_byte_string, "lessThanByteString", 0, 2, :batch1},
    {17, :less_than_equals_byte_string, "lessThanEqualsByteString", 0, 2, :batch1},
    {18, :sha2_256, "sha2_256", 0, 1, :batch1},
    {19, :sha3_256, "sha3_256", 0, 1, :batch1},
    {20, :blake2b_256, "blake2b_256", 0, 1, :batch1},
    {21, :verify_ed25519_signature, "verifyEd25519Signature", 0, 3, :batch1},
    {22, :append_string, "appendString", 0, 2, :batch1},
    {23, :equals_string, "equalsString", 0, 2, :batch1},
    {24, :encode_utf8, "encodeUtf8", 0, 1, :batch1},
    {25, :decode_utf8, "decodeUtf8", 0, 1, :batch1},
    {26, :if_then_else, "ifThenElse", 1, 3, :batch1},
    {27, :choose_unit, "chooseUnit", 1, 2, :batch1},
    {28, :trace, "trace", 1, 2, :batch1},
    {29, :fst_pair, "fstPair", 2, 1, :batch1},
    {30, :snd_pair, "sndPair", 2, 1, :batch1},
    {31, :choose_list, "chooseList", 2, 3, :batch1},
    {32, :mk_cons, "mkCons", 1, 2, :batch1},
    {33, :head_list, "headList", 1, 1, :batch1},
    {34, :tail_list, "tailList", 1, 1, :batch1},
    {35, :null_list, "nullList", 1, 1, :batch1},
    {36, :choose_data, "chooseData", 1, 6, :batch1},
    {37, :constr_data, "constrData", 0, 2, :batch1},
    {38, :map_data, "mapData", 0, 1, :batch1},
    {39, :list_data, "listData", 0, 1, :batch1},
    {40, :i_data, "iData", 0, 1, :batch1},
    {41, :b_data, "bData", 0, 1, :batch1},
    {42, :un_constr_data, "unConstrData", 0, 1, :batch1},
    {43, :un_map_data, "unMapData", 0, 1, :batch1},
    {44, :un_list_data, "unListData", 0, 1, :batch1},
    {45, :un_i_data, "unIData", 0, 1, :batch1},
    {46, :un_b_data, "unBData", 0, 1, :batch1},
    {47, :equals_data, "equalsData", 0, 2, :batch1},
    {48, :mk_pair_data, "mkPairData", 0, 2, :batch1},
    {49, :mk_nil_data, "mkNilData", 0, 1, :batch1},
    {50, :mk_nil_pair_data, "mkNilPairData", 0, 1, :batch1},
    {51, :serialise_data, "serialiseData", 0, 1, :batch2},
    {52, :verify_ecdsa_secp256k1_signature, "verifyEcdsaSecp256k1Signature", 0, 3, :batch3},
    {53, :verify_schnorr_secp256k1_signature, "verifySchnorrSecp256k1Signature", 0, 3, :batch3},
    {54, :bls12_381_g1_add, "bls12_381_G1_add", 0, 2, :batch4a},
    {55, :bls12_381_g1_neg, "bls12_381_G1_neg", 0, 1, :batch4a},
    {56, :bls12_381_g1_scalar_mul, "bls12_381_G1_scalarMul", 0, 2, :batch4a},
    {57, :bls12_381_g1_equal, "bls12_381_G1_equal", 0, 2, :batch4a},
    {58, :bls12_381_g1_compress, "bls12_381_G1_compress", 0, 1, :batch4a},
    {59, :bls12_381_g1_uncompress, "bls12_381_G1_uncompress", 0, 1, :batch4a},
    {60, :bls12_381_g1_hash_to_group, "bls12_381_G1_hashToGroup", 0, 2, :batch4a},
    {61, :bls12_381_g2_add, "bls12_381_G2_add", 0, 2, :batch4a},
    {62, :bls12_381_g2_neg, "bls12_381_G2_neg", 0, 1, :batch4a},
    {63, :bls12_381_g2_scalar_mul, "bls12_381_G2_scalarMul", 0, 2, :batch4a},
    {64, :bls12_381_g2_equal, "bls12_381_G2_equal", 0, 2, :batch4a},
    {65, :bls12_381_g2_compress, "bls12_381_G2_compress", 0, 1, :batch4a},
    {66, :bls12_381_g2_uncompress, "bls12_381_G2_uncompress", 0, 1, :batch4a},
    {67, :bls12_381_g2_hash_to_group, "bls12_381_G2_hashToGroup", 0, 2, :batch4a},
    {68, :bls12_381_miller_loop, "bls12_381_millerLoop", 0, 2, :batch4a},
    {69, :bls12_381_mul_ml_result, "bls12_381_mulMlResult", 0, 2, :batch4a},
    {70, :bls12_381_final_verify, "bls12_381_finalVerify", 0, 2, :batch4a},
    {71, :keccak_256, "keccak_256", 0, 1, :batch4a},
    {72, :blake2b_224, "blake2b_224", 0, 1, :batch4a},
    {73, :integer_to_byte_string, "integerToByteString", 0, 3, :batch4b},
    {74, :byte_string_to_integer, "byteStringToInteger", 0, 2, :batch4b},
    {75, :and_byte_string, "andByteString", 0, 3, :batch5},
    {76, :or_byte_string, "orByteString", 0, 3, :batch5},
    {77, :xor_byte_string, "xorByteString", 0, 3, :batch5},
    {78, :complement_byte_string, "complementByteString", 0, 1, :batch5},
    {79, :read_bit, "readBit", 0, 2, :batch5},
    {80, :write_bits, "writeBits", 0, 3, :batch5},
    {81, :replicate_byte, "replicateByte", 0, 2, :batch5},
    {82, :shift_byte_string, "shiftByteString", 0, 2, :batch5},
    {83, :rotate_byte_string, "rotateByteString", 0, 2, :batch5},
    {84, :count_set_bits, "countSetBits", 0, 1, :batch5},
    {85, :find_first_set_bit, "findFirstSetBit", 0, 1, :batch5},
    {86, :ripemd_160, "ripemd_160", 0, 1, :batch5},
    {87, :exp_mod_integer, "expModInteger", 0, 3, :batch6},
    {88, :drop_list, "dropList", 1, 2, :batch6},
    {89, :length_of_array, "lengthOfArray", 1, 1, :batch6},
    {90, :list_to_array, "listToArray", 1, 1, :batch6},
    {91, :index_array, "indexArray", 1, 2, :batch6},
    {92, :bls12_381_g1_multi_scalar_mul, "bls12_381_G1_multiScalarMul", 0, 2, :batch6},
    {93, :bls12_381_g2_multi_scalar_mul, "bls12_381_G2_multiScalarMul", 0, 2, :batch6},
    {94, :insert_coin, "insertCoin", 0, 4, :batch6},
    {95, :lookup_coin, "lookupCoin", 0, 3, :batch6},
    {96, :union_value, "unionValue", 0, 2, :batch6},
    {97, :value_contains, "valueContains", 0, 2, :batch6},
    {98, :value_data, "valueData", 0, 1, :batch6},
    {99, :un_value_data, "unValueData", 0, 1, :batch6},
    {100, :scale_value, "scaleValue", 0, 2, :batch6}
  ]

  for {id, atom, text, forces, arity, batch} <- @builtins do
    def from_id(unquote(id)), do: {:ok, unquote(atom)}
    def to_id(unquote(atom)), do: unquote(id)
    def from_name(unquote(text)), do: {:ok, unquote(atom)}
    def to_name(unquote(atom)), do: unquote(text)
    def force_count(unquote(atom)), do: unquote(forces)
    def arity(unquote(atom)), do: unquote(arity)
    def batch(unquote(atom)), do: unquote(batch)
  end

  def from_id(_), do: {:error, :unknown_builtin_id}
  def from_name("verifySignature"), do: {:ok, :verify_ed25519_signature}
  def from_name(_), do: {:error, :unknown_builtin_name}

  def available?(builtin, plutus_version, protocol_version) do
    case batch(builtin) do
      :batch1 ->
        true

      batch ->
        case plutus_version do
          :v1 ->
            protocol_version >= 11

          :v2 ->
            case batch do
              :batch2 -> true
              :batch3 -> protocol_version >= 8
              :batch4b -> protocol_version >= 10
              _ -> protocol_version >= 11
            end

          :v3 ->
            case batch do
              :batch2 -> true
              :batch3 -> true
              :batch4a -> true
              :batch4b -> true
              :batch5 -> protocol_version >= 10
              :batch6 -> protocol_version >= 11
            end

          :v4 ->
            true
        end
    end
  end
end
