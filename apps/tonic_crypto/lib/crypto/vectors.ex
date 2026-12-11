defmodule Crypto.Vectors do
  @blake2b_vectors [
    {"blake2b-224-empty", :b224, "", "836cc68931c2e4e3e838602eca1902591d216837bafddfe6f0c8cb07"},
    {"blake2b-224-abc", :b224, "abc", "9bd237b02a29e43bdd6738afa5b53ff0eee178d6210b618e4511aec8"},
    {"blake2b-224-fox", :b224, "The quick brown fox jumps over the lazy dog",
     "477c3985751dd4d1b8c93827ea5310b33bb02a26463a050dffd3e857"},
    {"blake2b-256-empty", :b256, "",
     "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"},
    {"blake2b-256-abc", :b256, "abc",
     "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"},
    {"blake2b-256-fox", :b256, "The quick brown fox jumps over the lazy dog",
     "01718cec35cd3d796dd00020e0bfecb473ad23457d063b75eff29c0ffa2e58a9"}
  ]

  @ed25519_vectors [
    {
      "rfc8032-test-1",
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "",
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    },
    {
      "rfc8032-test-2",
      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      "72",
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    },
    {
      "rfc8032-test-3",
      "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
      "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      "af82",
      "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    }
  ]

  @vrf13_vectors [
    {
      "ietf-vrf13-1",
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "",
      "7d9c633ffeee27349264cf5c667579fc583b4bda63ab71d001f89c10003ab46f14adf9a3cd8b8412d9038531e865c341cafa73589b023d14311c331a9ad15ff2fb37831e00f0acaa6d73bc9997b06501",
      "9d574bf9b8302ec0fc1e21c3ec5368269527b87b462ce36dab2d14ccf80c53cccf6758f058c5b1c856b116388152bbe509ee3b9ecfe63d93c3b4346c1fbc6c54"
    },
    {
      "ietf-vrf13-2",
      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      "72",
      "47b327393ff2dd81336f8a2ef10339112401253b3c714eeda879f12c509072ef055b48372bb82efbdce8e10c8cb9a2f9d60e93908f93df1623ad78a86a028d6bc064dbfc75a6a57379ef855dc6733801",
      "38561d6b77b71d30eb97a062168ae12b667ce5c28caccdf76bc88e093e4635987cd96814ce55b4689b3dd2947f80e59aac7b7675f8083865b46c89b2ce9cc735"
    },
    {
      "ietf-vrf13-3",
      "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
      "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      "af82",
      "926e895d308f5e328e7aa159c06eddbe56d06846abf5d98c2512235eaa57fdce35b46edfc655bc828d44ad09d1150f31374e7ef73027e14760d42e77341fe05467bb286cc2c9d7fde29120a0b2320d04",
      "121b7f9b9aaaa29099fc04a94ba52784d44eac976dd1a3cca458733be5cd090a7b5fbd148444f17f8daf1fb55cb04b1ae85a626e30a54b4b0f8abf4a43314a58"
    }
  ]

  def verify(root_dir \\ default_root()) do
    suites = [
      run_blake2b_suite(),
      run_ed25519_suite(),
      run_vrf03_suite(root_dir),
      run_vrf13_suite(),
      run_kes_suite(root_dir)
    ]

    passed = Enum.reduce(suites, 0, fn s, acc -> acc + s.passed end)
    total = Enum.reduce(suites, 0, fn s, acc -> acc + s.total end)
    all_ok = total > 0 and passed == total and Enum.all?(suites, & &1.ok)

    %{
      passed: all_ok,
      vectors_passed: passed,
      vectors_total: total,
      suites: suites
    }
  end

  defp run_blake2b_suite do
    results =
      Enum.map(@blake2b_vectors, fn {name, kind, input, expected_hex} ->
        expected = Base.decode16!(expected_hex, case: :lower)

        actual =
          case kind do
            :b224 -> Crypto.blake2b_224(input)
            :b256 -> Crypto.blake2b_256(input)
          end

        {name, actual == expected}
      end)

    summarize("blake2b", results)
  end

  @ed25519_order 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED

  @ed25519_small_order_points [
    {"identity", "0100000000000000000000000000000000000000000000000000000000000000"},
    {"order2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
    {"order4-a", "0000000000000000000000000000000000000000000000000000000000000000"},
    {"order4-b", "0000000000000000000000000000000000000000000000000000000000000080"},
    {"order8-a", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
    {"order8-b", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"},
    {"order8-c", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"},
    {"order8-d", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"}
  ]

  @ed25519_non_canonical_pks [
    {"noncanon-pk-p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
    {"noncanon-pk-p-sign", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    {"noncanon-pk-p-plus-1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"}
  ]

  defp run_ed25519_suite do
    rfc_results =
      Enum.flat_map(@ed25519_vectors, fn {name, sk_hex, pk_hex, msg_hex, sig_hex} ->
        sk = Base.decode16!(sk_hex, case: :lower)
        pk = Base.decode16!(pk_hex, case: :lower)
        msg = Base.decode16!(msg_hex, case: :lower)
        sig = Base.decode16!(sig_hex, case: :lower)

        derive_ok = Crypto.ed25519_derive_public(sk) == {:ok, pk}
        sign_ok = Crypto.ed25519_sign(sk, msg) == {:ok, sig}
        verify_ok = Crypto.ed25519_verify(pk, msg, sig) == true

        <<first, rest::binary>> = sig
        tampered_sig = <<Bitwise.bxor(first, 1), rest::binary>>
        reject_ok = Crypto.ed25519_verify(pk, msg, tampered_sig) == false

        <<r_bytes::binary-size(32), s_bytes::binary-size(32)>> = sig
        s_plus_l = :binary.decode_unsigned(s_bytes, :little) + @ed25519_order
        noncanon_s_sig = r_bytes <> <<s_plus_l::little-unsigned-size(256)>>
        noncanon_s_reject = Crypto.ed25519_verify(pk, msg, noncanon_s_sig) == false

        [
          {name <> "-derive", derive_ok},
          {name <> "-sign", sign_ok},
          {name <> "-verify", verify_ok},
          {name <> "-tamper-reject", reject_ok},
          {name <> "-noncanon-s-reject", noncanon_s_reject}
        ]
      end)

    zero_s = :binary.copy(<<0>>, 32)
    {_, _, valid_pk_hex, valid_msg_hex, valid_sig_hex} = hd(@ed25519_vectors)
    valid_pk = Base.decode16!(valid_pk_hex, case: :lower)
    valid_msg = Base.decode16!(valid_msg_hex, case: :lower)

    <<valid_r::binary-size(32), valid_s::binary-size(32)>> =
      Base.decode16!(valid_sig_hex, case: :lower)

    small_order_results =
      Enum.flat_map(@ed25519_small_order_points, fn {label, pt_hex} ->
        pt = Base.decode16!(pt_hex, case: :lower)
        forged_sig = pt <> zero_s

        [
          {"ed25519-reject-small-order-pair-" <> label <> "-empty",
           Crypto.ed25519_verify(pt, "", forged_sig) == false},
          {"ed25519-reject-small-order-pair-" <> label <> "-msg",
           Crypto.ed25519_verify(pt, "hello", forged_sig) == false},
          {"ed25519-reject-small-order-r-" <> label,
           Crypto.ed25519_verify(valid_pk, valid_msg, pt <> valid_s) == false}
        ]
      end)

    non_canonical_pk_results =
      Enum.map(@ed25519_non_canonical_pks, fn {label, pk_hex} ->
        pk = Base.decode16!(pk_hex, case: :lower)
        {"ed25519-reject-" <> label, Crypto.ed25519_verify(pk, "", valid_r <> valid_s) == false}
      end)

    non_canonical_s_results = [
      {"ed25519-reject-s-eq-order",
       Crypto.ed25519_verify(
         valid_pk,
         valid_msg,
         valid_r <> <<@ed25519_order::little-unsigned-size(256)>>
       ) == false},
      {"ed25519-reject-s-high-bit",
       Crypto.ed25519_verify(valid_pk, valid_msg, valid_r <> :binary.copy(<<0xFF>>, 32)) == false}
    ]

    summarize(
      "ed25519",
      rfc_results ++ small_order_results ++ non_canonical_pk_results ++ non_canonical_s_results
    )
  end

  defp run_vrf03_suite(root_dir) do
    path =
      Path.join([
        root_dir,
        "vendor",
        "reference",
        "gouroboros",
        "internal",
        "test",
        "conformance",
        "vrf_vectors.json"
      ])

    case File.read(path) do
      {:ok, raw} ->
        vectors = raw |> JSON.decode!() |> Map.get("vectors", [])

        results =
          vectors
          |> Enum.with_index(1)
          |> Enum.flat_map(fn {vec, idx} ->
            seed = Base.decode16!(vec["sk"], case: :lower)
            expected_pk = Base.decode16!(vec["pk"], case: :lower)
            expected_pi = Base.decode16!(vec["pi"], case: :lower)
            expected_beta = Base.decode16!(vec["beta"], case: :lower)
            alpha = Base.decode16!(vec["alpha"], case: :lower)

            kp_res = Crypto.vrf_keypair_from_seed(seed)

            {pk_ok, prove_ok} =
              case kp_res do
                {:ok, {^expected_pk, sk}} ->
                  {true, Crypto.vrf_prove(sk, alpha, :vrf03) == {:ok, expected_pi}}

                _ ->
                  {false, false}
              end

            verify_ok =
              Crypto.vrf_verify(expected_pk, alpha, expected_pi, :vrf03) == {:ok, expected_beta}

            hash_ok = Crypto.vrf_proof_to_hash(expected_pi, :vrf03) == {:ok, expected_beta}

            <<first, rest::binary>> = expected_pi
            bad_pi = <<Bitwise.bxor(first, 1), rest::binary>>
            reject_ok = match?({:error, _}, Crypto.vrf_verify(expected_pk, alpha, bad_pi, :vrf03))

            prefix = "vrf03-#{idx}"

            [
              {prefix <> "-pk", pk_ok},
              {prefix <> "-prove", prove_ok},
              {prefix <> "-verify", verify_ok},
              {prefix <> "-proof-to-hash", hash_ok},
              {prefix <> "-tamper-reject", reject_ok}
            ]
          end)

        summarize("vrf03", results)

      {:error, reason} ->
        %{name: "vrf03", ok: false, passed: 0, total: 1, error: inspect(reason)}
    end
  end

  defp run_vrf13_suite do
    results =
      Enum.flat_map(@vrf13_vectors, fn {name, seed_hex, pk_hex, msg_hex, pi_hex, beta_hex} ->
        seed = Base.decode16!(seed_hex, case: :lower)
        expected_pk = Base.decode16!(pk_hex, case: :lower)
        msg = Base.decode16!(msg_hex, case: :lower)
        expected_pi = Base.decode16!(pi_hex, case: :lower)
        expected_beta = Base.decode16!(beta_hex, case: :lower)

        {pk_ok, prove_ok} =
          case Crypto.vrf_keypair_from_seed(seed) do
            {:ok, {^expected_pk, sk}} ->
              {true, Crypto.vrf_prove(sk, msg, :vrf13) == {:ok, expected_pi}}

            _ ->
              {false, false}
          end

        verify_ok =
          Crypto.vrf_verify(expected_pk, msg, expected_pi, :vrf13) == {:ok, expected_beta}

        hash_ok = Crypto.vrf_proof_to_hash(expected_pi, :vrf13) == {:ok, expected_beta}

        <<first, rest::binary>> = expected_pi
        bad_pi = <<Bitwise.bxor(first, 1), rest::binary>>
        reject_ok = match?({:error, _}, Crypto.vrf_verify(expected_pk, msg, bad_pi, :vrf13))

        [
          {name <> "-pk", pk_ok},
          {name <> "-prove", prove_ok},
          {name <> "-verify", verify_ok},
          {name <> "-proof-to-hash", hash_ok},
          {name <> "-tamper-reject", reject_ok}
        ]
      end)

    summarize("vrf13", results)
  end

  defp run_kes_suite(root_dir) do
    data_dir =
      Path.join([
        root_dir,
        "vendor",
        "reference",
        "amaru",
        "crates",
        "vendor",
        "amaru-kes-summed-ed25519",
        "tests",
        "data"
      ])

    with {:ok, h_key0} <- File.read(Path.join(data_dir, "key6.bin")),
         {:ok, h_key1} <- File.read(Path.join(data_dir, "key6update1.bin")),
         {:ok, h_key5} <- File.read(Path.join(data_dir, "key6update5.bin")),
         {:ok, h_sig0} <- File.read(Path.join(data_dir, "key6Sig.bin")),
         {:ok, h_sig5} <- File.read(Path.join(data_dir, "key6Sig5.bin")) do
      seed = "test string of 32 byte of lenght"
      msg = "test message"

      {:ok, {sk0, pk}} = Crypto.kes_keygen(seed)
      {:ok, sig0} = Crypto.kes_sign(sk0, msg)
      {:ok, sk1} = Crypto.kes_update(sk0)
      {:ok, sk2} = Crypto.kes_update(sk1)
      {:ok, sk3} = Crypto.kes_update(sk2)
      {:ok, sk4} = Crypto.kes_update(sk3)
      {:ok, sk5} = Crypto.kes_update(sk4)
      {:ok, sig5} = Crypto.kes_sign(sk5, msg)

      final_sk =
        Enum.reduce(5..62, sk5, fn _p, acc ->
          {:ok, next} = Crypto.kes_update(acc)
          next
        end)

      {:ok, sig63} = Crypto.kes_sign(final_sk, msg)
      expired_ok = Crypto.kes_update(final_sk) == :expired

      results = [
        {"kes-key0-haskell-parity", binary_part(sk0, 0, byte_size(h_key0)) == h_key0},
        {"kes-key1-haskell-parity", binary_part(sk1, 0, byte_size(h_key1)) == h_key1},
        {"kes-key5-haskell-parity", binary_part(sk5, 0, byte_size(h_key5)) == h_key5},
        {"kes-sig0-haskell-parity", sig0 == h_sig0},
        {"kes-sig5-haskell-parity", sig5 == h_sig5},
        {"kes-verify-period-0", Crypto.kes_verify(pk, 0, msg, sig0) == true},
        {"kes-verify-period-5", Crypto.kes_verify(pk, 5, msg, sig5) == true},
        {"kes-verify-period-63", Crypto.kes_verify(pk, 63, msg, sig63) == true},
        {"kes-reject-wrong-period", Crypto.kes_verify(pk, 1, msg, sig0) == false},
        {"kes-reject-wrong-msg", Crypto.kes_verify(pk, 0, "wrong", sig0) == false},
        {"kes-expires-after-63", expired_ok}
      ]

      summarize("sum6kes", results)
    else
      {:error, reason} ->
        %{name: "sum6kes", ok: false, passed: 0, total: 1, error: inspect(reason)}
    end
  end

  defp summarize(name, results) do
    total = length(results)
    passed = Enum.count(results, fn {_label, ok} -> ok end)
    failed = for {label, false} <- results, do: label

    %{
      name: name,
      ok: total > 0 and passed == total,
      passed: passed,
      total: total,
      failed: failed
    }
  end

  defp default_root do
    find_root(File.cwd!())
  end

  defp find_root(dir) do
    cond do
      File.regular?(Path.join(dir, "sources.lock")) -> dir
      dir == Path.dirname(dir) -> Path.expand("../../../..", __DIR__)
      true -> find_root(Path.dirname(dir))
    end
  end
end
