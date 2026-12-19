defmodule Crypto.Pure.Ripemd160 do
  import Bitwise

  @m32 0xFFFFFFFF

  @rl {
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    7,
    4,
    13,
    1,
    10,
    6,
    15,
    3,
    12,
    0,
    9,
    5,
    2,
    14,
    11,
    8,
    3,
    10,
    14,
    4,
    9,
    15,
    8,
    1,
    2,
    7,
    0,
    6,
    13,
    11,
    5,
    12,
    1,
    9,
    11,
    10,
    0,
    8,
    12,
    4,
    13,
    3,
    7,
    15,
    14,
    5,
    6,
    2,
    4,
    0,
    5,
    9,
    7,
    12,
    2,
    10,
    14,
    1,
    3,
    8,
    11,
    6,
    15,
    13
  }

  @rr {
    5,
    14,
    7,
    0,
    9,
    2,
    11,
    4,
    13,
    6,
    15,
    8,
    1,
    10,
    3,
    12,
    6,
    11,
    3,
    7,
    0,
    13,
    5,
    10,
    14,
    15,
    8,
    12,
    4,
    9,
    1,
    2,
    15,
    5,
    1,
    3,
    7,
    14,
    6,
    9,
    11,
    8,
    12,
    2,
    10,
    0,
    4,
    13,
    8,
    6,
    4,
    1,
    3,
    11,
    15,
    0,
    5,
    12,
    2,
    13,
    9,
    7,
    10,
    14,
    12,
    15,
    10,
    4,
    1,
    5,
    8,
    7,
    6,
    2,
    13,
    14,
    0,
    3,
    9,
    11
  }

  @sl {
    11,
    14,
    15,
    12,
    5,
    8,
    7,
    9,
    11,
    13,
    14,
    15,
    6,
    7,
    9,
    8,
    7,
    6,
    8,
    13,
    11,
    9,
    7,
    15,
    7,
    12,
    15,
    9,
    11,
    7,
    13,
    12,
    11,
    13,
    6,
    7,
    14,
    9,
    13,
    15,
    14,
    8,
    13,
    6,
    5,
    12,
    7,
    5,
    11,
    12,
    14,
    15,
    14,
    15,
    9,
    8,
    9,
    14,
    5,
    6,
    8,
    6,
    5,
    12,
    9,
    15,
    5,
    11,
    6,
    8,
    13,
    12,
    5,
    12,
    13,
    14,
    11,
    8,
    5,
    6
  }

  @sr {
    8,
    9,
    9,
    11,
    13,
    15,
    15,
    5,
    7,
    7,
    8,
    11,
    14,
    14,
    12,
    6,
    9,
    13,
    15,
    7,
    12,
    8,
    9,
    11,
    7,
    7,
    12,
    7,
    6,
    15,
    13,
    11,
    9,
    7,
    15,
    11,
    8,
    6,
    6,
    14,
    12,
    13,
    5,
    14,
    13,
    13,
    7,
    5,
    15,
    5,
    8,
    11,
    14,
    14,
    6,
    14,
    6,
    9,
    12,
    9,
    12,
    5,
    15,
    8,
    8,
    5,
    12,
    9,
    12,
    5,
    14,
    6,
    8,
    13,
    6,
    5,
    15,
    13,
    11,
    11
  }

  @kl {0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E}
  @kr {0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000}

  def hash(data) when is_binary(data) do
    bit_len = byte_size(data) * 8
    pad_zeros = Integer.mod(55 - byte_size(data), 64)
    padded = <<data::binary, 0x80, 0::size(pad_zeros * 8), bit_len::64-little>>
    init = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
    {h0, h1, h2, h3, h4} = process_blocks(padded, init)
    <<h0::32-little, h1::32-little, h2::32-little, h3::32-little, h4::32-little>>
  end

  defp process_blocks(<<>>, state), do: state

  defp process_blocks(<<block::binary-size(64), rest::binary>>, state) do
    words =
      for <<w::32-little <- block>> do
        w
      end
      |> List.to_tuple()

    next_state = compress(words, state)
    process_blocks(rest, next_state)
  end

  defp compress(words, {h0, h1, h2, h3, h4}) do
    left_init = {h0, h1, h2, h3, h4}
    right_init = {h0, h1, h2, h3, h4}

    {al, bl, cl, dl, el} =
      Enum.reduce(0..79, left_init, fn j, {a, b, c, d, e} ->
        round_idx = div(j, 16)
        k = elem(@kl, round_idx)
        s = elem(@sl, j)
        x = elem(words, elem(@rl, j))
        f = f_round(round_idx, b, c, d)
        t = rotl(a + f + x + k &&& @m32, s)
        t = t + e &&& @m32
        {e, t, b, rotl(c, 10), d}
      end)

    {ar, br, cr, dr, er} =
      Enum.reduce(0..79, right_init, fn j, {a, b, c, d, e} ->
        round_idx = div(j, 16)
        k = elem(@kr, round_idx)
        s = elem(@sr, j)
        x = elem(words, elem(@rr, j))
        f = f_round(4 - round_idx, b, c, d)
        t = rotl(a + f + x + k &&& @m32, s)
        t = t + e &&& @m32
        {e, t, b, rotl(c, 10), d}
      end)

    t = h1 + cl + dr &&& @m32
    nh1 = h2 + dl + er &&& @m32
    nh2 = h3 + el + ar &&& @m32
    nh3 = h4 + al + br &&& @m32
    nh4 = h0 + bl + cr &&& @m32
    {t, nh1, nh2, nh3, nh4}
  end

  defp f_round(0, x, y, z), do: bxor(bxor(x, y), z)
  defp f_round(1, x, y, z), do: (x &&& y) ||| (band(bnot(x), @m32) &&& z)
  defp f_round(2, x, y, z), do: bxor(x ||| band(bnot(y), @m32), z)
  defp f_round(3, x, y, z), do: (x &&& z) ||| (y &&& band(bnot(z), @m32))
  defp f_round(4, x, y, z), do: bxor(x, y ||| band(bnot(z), @m32))

  defp rotl(val, s) do
    v = val &&& @m32
    (v <<< s ||| v >>> (32 - s)) &&& @m32
  end
end
