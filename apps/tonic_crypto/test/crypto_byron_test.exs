defmodule Crypto.ByronTest do
  use ExUnit.Case, async: true

  test "sha3_256 computes known digest" do
    assert Base.encode16(Crypto.sha3_256(""), case: :lower) ==
             "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
  end

  test "ed25519_verify_byron accepts valid 32-byte and 64-byte xpub signatures and rejects bad ones" do
    seed = :crypto.strong_rand_bytes(32)
    {:ok, pk} = Crypto.ed25519_derive_public(seed)
    msg = "byron-test-payload"
    {:ok, sig} = Crypto.ed25519_sign(seed, msg)

    assert Crypto.ed25519_verify_byron(pk, msg, sig)
    xpub = pk <> :crypto.strong_rand_bytes(32)
    assert Crypto.ed25519_verify_byron(xpub, msg, sig)

    refute Crypto.ed25519_verify_byron(pk, "wrong", sig)
    <<first, rest::binary>> = sig
    refute Crypto.ed25519_verify_byron(pk, msg, <<Bitwise.bxor(first, 1), rest::binary>>)
    refute Crypto.ed25519_verify_byron(<<0::256>>, msg, <<0::512>>)
  end

  test "ed25519_verify_byron verifies Preprod heavyDelegation certificate signature" do
    issuer_pk =
      Base.decode64!(
        "UFsjehyxQAIMxEL25RxqD0itM0RCdzWprVt1W+zopM5b7U9ru9AMr/zf9lAjWaFlNOpRgrrbz7r5tRbt8wUmSg=="
      )

    delegate_pk =
      Base.decode64!(
        "iwlg0jS9pn1SQyxdGiasor+1uaCflm2Vkqe/DHKKHs2EDqxcP+in7doCSnQDttN3BZkIKLNUgzKj+FAiHCCYvw=="
      )

    cert =
      Base.decode16!(
        "633fc347138ee155d038b9d1040ee1e45cea5b1e8627046c95f7fe4ba949b0569437962568eadef9d49e22becbf30192425c008d10e03004612633dbc307340b",
        case: :lower
      )

    pm_raw = <<1>>
    omega_raw = <<0>>
    payload = "00" <> delegate_pk <> omega_raw
    msg = <<0x0A>> <> pm_raw <> <<0x58, byte_size(payload)>> <> payload

    assert Crypto.ed25519_verify_byron(issuer_pk, msg, cert)
    refute Crypto.ed25519_verify_byron(delegate_pk, msg, cert)
  end
end
