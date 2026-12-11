defmodule Crypto.Pure.Keccak.Macros do
  @m32 0xFFFFFFFF

  defmacro unroll_one_round(rc_h, rc_l) do
    round_ast(rc_h, rc_l)
  end

  defp a_vars(x, y), do: {Macro.var(:"a#{x}#{y}h", nil), Macro.var(:"a#{x}#{y}l", nil)}
  defp b_vars(x, y), do: {Macro.var(:"b#{x}#{y}h", nil), Macro.var(:"b#{x}#{y}l", nil)}
  defp c_vars(x), do: {Macro.var(:"c#{x}h", nil), Macro.var(:"c#{x}l", nil)}
  defp d_vars(x), do: {Macro.var(:"d#{x}h", nil), Macro.var(:"d#{x}l", nil)}

  defp round_ast(rc_h, rc_l) do
    theta_c =
      for x <- 0..4 do
        {ch, cl} = c_vars(x)

        {xh_terms, xl_terms} =
          0..4 |> Enum.map(&a_vars(x, &1)) |> Enum.unzip()

        quote do
          unquote(ch) = unquote(xor_chain(xh_terms))
          unquote(cl) = unquote(xor_chain(xl_terms))
        end
      end

    theta_d =
      for x <- 0..4 do
        {dh, dl} = d_vars(x)
        {cph, cpl} = c_vars(rem(x + 4, 5))
        {cnh, cnl} = c_vars(rem(x + 1, 5))

        quote do
          r1h =
            Bitwise.bor(
              Bitwise.band(Bitwise.bsl(unquote(cnh), 1), unquote(@m32)),
              Bitwise.bsr(unquote(cnl), 31)
            )

          r1l =
            Bitwise.bor(
              Bitwise.band(Bitwise.bsl(unquote(cnl), 1), unquote(@m32)),
              Bitwise.bsr(unquote(cnh), 31)
            )

          unquote(dh) = Bitwise.bxor(unquote(cph), r1h)
          unquote(dl) = Bitwise.bxor(unquote(cpl), r1l)
        end
      end

    rho_specs = [
      {0, 0, 0, 0, 0},
      {0, 1, 1, 3, 36},
      {0, 2, 2, 1, 3},
      {0, 3, 3, 4, 41},
      {0, 4, 4, 2, 18},
      {1, 0, 0, 2, 1},
      {1, 1, 1, 0, 44},
      {1, 2, 2, 3, 10},
      {1, 3, 3, 1, 45},
      {1, 4, 4, 4, 2},
      {2, 0, 0, 4, 62},
      {2, 1, 1, 2, 6},
      {2, 2, 2, 0, 43},
      {2, 3, 3, 3, 15},
      {2, 4, 4, 1, 61},
      {3, 0, 0, 1, 28},
      {3, 1, 1, 4, 55},
      {3, 2, 2, 2, 25},
      {3, 3, 3, 0, 21},
      {3, 4, 4, 3, 56},
      {4, 0, 0, 3, 27},
      {4, 1, 1, 1, 20},
      {4, 2, 2, 4, 39},
      {4, 3, 3, 2, 8},
      {4, 4, 4, 0, 14}
    ]

    rho_pi =
      for {x, y, bx, by, rot} <- rho_specs do
        {ah, al} = a_vars(x, y)
        {bh, bl} = b_vars(bx, by)
        {dh, dl} = d_vars(x)
        rot_ast(ah, al, dh, dl, bh, bl, rot)
      end

    chi_iota =
      for y <- 0..4, x <- 0..4 do
        {ah, al} = a_vars(x, y)
        {b0h, b0l} = b_vars(x, y)
        {b1h, b1l} = b_vars(rem(x + 1, 5), y)
        {b2h, b2l} = b_vars(rem(x + 2, 5), y)

        if x == 0 and y == 0 do
          quote do
            unquote(ah) =
              Bitwise.bxor(
                Bitwise.bxor(
                  unquote(b0h),
                  Bitwise.band(Bitwise.bnot(unquote(b1h)), unquote(b2h))
                ),
                unquote(rc_h)
              )

            unquote(al) =
              Bitwise.bxor(
                Bitwise.bxor(
                  unquote(b0l),
                  Bitwise.band(Bitwise.bnot(unquote(b1l)), unquote(b2l))
                ),
                unquote(rc_l)
              )
          end
        else
          quote do
            unquote(ah) =
              Bitwise.bxor(unquote(b0h), Bitwise.band(Bitwise.bnot(unquote(b1h)), unquote(b2h)))

            unquote(al) =
              Bitwise.bxor(unquote(b0l), Bitwise.band(Bitwise.bnot(unquote(b1l)), unquote(b2l)))
          end
        end
      end

    quote do
      (unquote_splicing(theta_c ++ theta_d ++ rho_pi ++ chi_iota))
    end
  end

  defp xor_chain([single]), do: single

  defp xor_chain([head | rest]) do
    quote do: Bitwise.bxor(unquote(head), unquote(xor_chain(rest)))
  end

  defp rot_ast(ah, al, dh, dl, bh, bl, 0) do
    quote do
      unquote(bh) = Bitwise.bxor(unquote(ah), unquote(dh))
      unquote(bl) = Bitwise.bxor(unquote(al), unquote(dl))
    end
  end

  defp rot_ast(ah, al, dh, dl, bh, bl, rot) when rot < 32 do
    comp = 32 - rot
    m32 = @m32

    quote do
      th = Bitwise.bxor(unquote(ah), unquote(dh))
      tl = Bitwise.bxor(unquote(al), unquote(dl))

      unquote(bh) =
        Bitwise.bor(
          Bitwise.band(Bitwise.bsl(th, unquote(rot)), unquote(m32)),
          Bitwise.bsr(tl, unquote(comp))
        )

      unquote(bl) =
        Bitwise.bor(
          Bitwise.band(Bitwise.bsl(tl, unquote(rot)), unquote(m32)),
          Bitwise.bsr(th, unquote(comp))
        )
    end
  end

  defp rot_ast(ah, al, dh, dl, bh, bl, rot) when rot > 32 do
    k = rot - 32
    comp = 32 - k
    m32 = @m32

    quote do
      th = Bitwise.bxor(unquote(ah), unquote(dh))
      tl = Bitwise.bxor(unquote(al), unquote(dl))

      unquote(bh) =
        Bitwise.bor(
          Bitwise.band(Bitwise.bsl(tl, unquote(k)), unquote(m32)),
          Bitwise.bsr(th, unquote(comp))
        )

      unquote(bl) =
        Bitwise.bor(
          Bitwise.band(Bitwise.bsl(th, unquote(k)), unquote(m32)),
          Bitwise.bsr(tl, unquote(comp))
        )
    end
  end
end

defmodule Crypto.Pure.Keccak do
  import Bitwise
  require Crypto.Pure.Keccak.Macros

  @rate_bytes 136

  @rc_pairs [
    {0x00000000, 0x00000001},
    {0x00000000, 0x00008082},
    {0x80000000, 0x0000808A},
    {0x80000000, 0x80008000},
    {0x00000000, 0x0000808B},
    {0x00000000, 0x80000001},
    {0x80000000, 0x80008081},
    {0x80000000, 0x00008009},
    {0x00000000, 0x0000008A},
    {0x00000000, 0x00000088},
    {0x00000000, 0x80008009},
    {0x00000000, 0x8000000A},
    {0x00000000, 0x8000808B},
    {0x80000000, 0x0000008B},
    {0x80000000, 0x00008089},
    {0x80000000, 0x00008003},
    {0x80000000, 0x00008002},
    {0x80000000, 0x00000080},
    {0x00000000, 0x0000800A},
    {0x80000000, 0x8000000A},
    {0x80000000, 0x80008081},
    {0x80000000, 0x00008080},
    {0x00000000, 0x80000001},
    {0x80000000, 0x80008008}
  ]

  def keccak_256(data) when is_binary(data) do
    {a00h, a00l, a10h, a10l, a20h, a20l, a30h, a30l} =
      absorb(
        data,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0
      )

    <<a00l::little-32, a00h::little-32, a10l::little-32, a10h::little-32, a20l::little-32,
      a20h::little-32, a30l::little-32, a30h::little-32>>
  end

  defp absorb(
         <<block::binary-size(136), rest::binary>>,
         a00h,
         a00l,
         a10h,
         a10l,
         a20h,
         a20l,
         a30h,
         a30l,
         a40h,
         a40l,
         a01h,
         a01l,
         a11h,
         a11l,
         a21h,
         a21l,
         a31h,
         a31l,
         a41h,
         a41l,
         a02h,
         a02l,
         a12h,
         a12l,
         a22h,
         a22l,
         a32h,
         a32l,
         a42h,
         a42l,
         a03h,
         a03l,
         a13h,
         a13l,
         a23h,
         a23l,
         a33h,
         a33l,
         a43h,
         a43l,
         a04h,
         a04l,
         a14h,
         a14l,
         a24h,
         a24l,
         a34h,
         a34l,
         a44h,
         a44l
       ) do
    <<
      w0l::little-32,
      w0h::little-32,
      w1l::little-32,
      w1h::little-32,
      w2l::little-32,
      w2h::little-32,
      w3l::little-32,
      w3h::little-32,
      w4l::little-32,
      w4h::little-32,
      w5l::little-32,
      w5h::little-32,
      w6l::little-32,
      w6h::little-32,
      w7l::little-32,
      w7h::little-32,
      w8l::little-32,
      w8h::little-32,
      w9l::little-32,
      w9h::little-32,
      w10l::little-32,
      w10h::little-32,
      w11l::little-32,
      w11h::little-32,
      w12l::little-32,
      w12h::little-32,
      w13l::little-32,
      w13h::little-32,
      w14l::little-32,
      w14h::little-32,
      w15l::little-32,
      w15h::little-32,
      w16l::little-32,
      w16h::little-32
    >> = block

    {a00h, a00l, a10h, a10l, a20h, a20l, a30h, a30l, a40h, a40l, a01h, a01l, a11h, a11l, a21h,
     a21l, a31h, a31l, a41h, a41l, a02h, a02l, a12h, a12l, a22h, a22l, a32h, a32l, a42h, a42l,
     a03h, a03l, a13h, a13l, a23h, a23l, a33h, a33l, a43h, a43l, a04h, a04l, a14h, a14l, a24h,
     a24l, a34h, a34l, a44h,
     a44l} =
      keccak_f1600(
        @rc_pairs,
        bxor(a00h, w0h),
        bxor(a00l, w0l),
        bxor(a10h, w1h),
        bxor(a10l, w1l),
        bxor(a20h, w2h),
        bxor(a20l, w2l),
        bxor(a30h, w3h),
        bxor(a30l, w3l),
        bxor(a40h, w4h),
        bxor(a40l, w4l),
        bxor(a01h, w5h),
        bxor(a01l, w5l),
        bxor(a11h, w6h),
        bxor(a11l, w6l),
        bxor(a21h, w7h),
        bxor(a21l, w7l),
        bxor(a31h, w8h),
        bxor(a31l, w8l),
        bxor(a41h, w9h),
        bxor(a41l, w9l),
        bxor(a02h, w10h),
        bxor(a02l, w10l),
        bxor(a12h, w11h),
        bxor(a12l, w11l),
        bxor(a22h, w12h),
        bxor(a22l, w12l),
        bxor(a32h, w13h),
        bxor(a32l, w13l),
        bxor(a42h, w14h),
        bxor(a42l, w14l),
        bxor(a03h, w15h),
        bxor(a03l, w15l),
        bxor(a13h, w16h),
        bxor(a13l, w16l),
        a23h,
        a23l,
        a33h,
        a33l,
        a43h,
        a43l,
        a04h,
        a04l,
        a14h,
        a14l,
        a24h,
        a24l,
        a34h,
        a34l,
        a44h,
        a44l
      )

    absorb(
      rest,
      a00h,
      a00l,
      a10h,
      a10l,
      a20h,
      a20l,
      a30h,
      a30l,
      a40h,
      a40l,
      a01h,
      a01l,
      a11h,
      a11l,
      a21h,
      a21l,
      a31h,
      a31l,
      a41h,
      a41l,
      a02h,
      a02l,
      a12h,
      a12l,
      a22h,
      a22l,
      a32h,
      a32l,
      a42h,
      a42l,
      a03h,
      a03l,
      a13h,
      a13l,
      a23h,
      a23l,
      a33h,
      a33l,
      a43h,
      a43l,
      a04h,
      a04l,
      a14h,
      a14l,
      a24h,
      a24l,
      a34h,
      a34l,
      a44h,
      a44l
    )
  end

  defp absorb(
         tail,
         a00h,
         a00l,
         a10h,
         a10l,
         a20h,
         a20l,
         a30h,
         a30l,
         a40h,
         a40l,
         a01h,
         a01l,
         a11h,
         a11l,
         a21h,
         a21l,
         a31h,
         a31l,
         a41h,
         a41l,
         a02h,
         a02l,
         a12h,
         a12l,
         a22h,
         a22l,
         a32h,
         a32l,
         a42h,
         a42l,
         a03h,
         a03l,
         a13h,
         a13l,
         a23h,
         a23l,
         a33h,
         a33l,
         a43h,
         a43l,
         a04h,
         a04l,
         a14h,
         a14l,
         a24h,
         a24l,
         a34h,
         a34l,
         a44h,
         a44l
       ) do
    <<
      w0l::little-32,
      w0h::little-32,
      w1l::little-32,
      w1h::little-32,
      w2l::little-32,
      w2h::little-32,
      w3l::little-32,
      w3h::little-32,
      w4l::little-32,
      w4h::little-32,
      w5l::little-32,
      w5h::little-32,
      w6l::little-32,
      w6h::little-32,
      w7l::little-32,
      w7h::little-32,
      w8l::little-32,
      w8h::little-32,
      w9l::little-32,
      w9h::little-32,
      w10l::little-32,
      w10h::little-32,
      w11l::little-32,
      w11h::little-32,
      w12l::little-32,
      w12h::little-32,
      w13l::little-32,
      w13h::little-32,
      w14l::little-32,
      w14h::little-32,
      w15l::little-32,
      w15h::little-32,
      w16l::little-32,
      w16h::little-32
    >> = pad_block(tail, byte_size(tail))

    {r00h, r00l, r10h, r10l, r20h, r20l, r30h, r30l, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
     _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _,
     _} =
      keccak_f1600(
        @rc_pairs,
        bxor(a00h, w0h),
        bxor(a00l, w0l),
        bxor(a10h, w1h),
        bxor(a10l, w1l),
        bxor(a20h, w2h),
        bxor(a20l, w2l),
        bxor(a30h, w3h),
        bxor(a30l, w3l),
        bxor(a40h, w4h),
        bxor(a40l, w4l),
        bxor(a01h, w5h),
        bxor(a01l, w5l),
        bxor(a11h, w6h),
        bxor(a11l, w6l),
        bxor(a21h, w7h),
        bxor(a21l, w7l),
        bxor(a31h, w8h),
        bxor(a31l, w8l),
        bxor(a41h, w9h),
        bxor(a41l, w9l),
        bxor(a02h, w10h),
        bxor(a02l, w10l),
        bxor(a12h, w11h),
        bxor(a12l, w11l),
        bxor(a22h, w12h),
        bxor(a22l, w12l),
        bxor(a32h, w13h),
        bxor(a32l, w13l),
        bxor(a42h, w14h),
        bxor(a42l, w14l),
        bxor(a03h, w15h),
        bxor(a03l, w15l),
        bxor(a13h, w16h),
        bxor(a13l, w16l),
        a23h,
        a23l,
        a33h,
        a33l,
        a43h,
        a43l,
        a04h,
        a04l,
        a14h,
        a14l,
        a24h,
        a24l,
        a34h,
        a34l,
        a44h,
        a44l
      )

    {r00h, r00l, r10h, r10l, r20h, r20l, r30h, r30l}
  end

  defp keccak_f1600(
         [],
         a00h,
         a00l,
         a10h,
         a10l,
         a20h,
         a20l,
         a30h,
         a30l,
         a40h,
         a40l,
         a01h,
         a01l,
         a11h,
         a11l,
         a21h,
         a21l,
         a31h,
         a31l,
         a41h,
         a41l,
         a02h,
         a02l,
         a12h,
         a12l,
         a22h,
         a22l,
         a32h,
         a32l,
         a42h,
         a42l,
         a03h,
         a03l,
         a13h,
         a13l,
         a23h,
         a23l,
         a33h,
         a33l,
         a43h,
         a43l,
         a04h,
         a04l,
         a14h,
         a14l,
         a24h,
         a24l,
         a34h,
         a34l,
         a44h,
         a44l
       ) do
    {a00h, a00l, a10h, a10l, a20h, a20l, a30h, a30l, a40h, a40l, a01h, a01l, a11h, a11l, a21h,
     a21l, a31h, a31l, a41h, a41l, a02h, a02l, a12h, a12l, a22h, a22l, a32h, a32l, a42h, a42l,
     a03h, a03l, a13h, a13l, a23h, a23l, a33h, a33l, a43h, a43l, a04h, a04l, a14h, a14l, a24h,
     a24l, a34h, a34l, a44h, a44l}
  end

  defp keccak_f1600(
         [{rc_h, rc_l} | rest],
         a00h,
         a00l,
         a10h,
         a10l,
         a20h,
         a20l,
         a30h,
         a30l,
         a40h,
         a40l,
         a01h,
         a01l,
         a11h,
         a11l,
         a21h,
         a21l,
         a31h,
         a31l,
         a41h,
         a41l,
         a02h,
         a02l,
         a12h,
         a12l,
         a22h,
         a22l,
         a32h,
         a32l,
         a42h,
         a42l,
         a03h,
         a03l,
         a13h,
         a13l,
         a23h,
         a23l,
         a33h,
         a33l,
         a43h,
         a43l,
         a04h,
         a04l,
         a14h,
         a14l,
         a24h,
         a24l,
         a34h,
         a34l,
         a44h,
         a44l
       ) do
    Crypto.Pure.Keccak.Macros.unroll_one_round(rc_h, rc_l)

    keccak_f1600(
      rest,
      a00h,
      a00l,
      a10h,
      a10l,
      a20h,
      a20l,
      a30h,
      a30l,
      a40h,
      a40l,
      a01h,
      a01l,
      a11h,
      a11l,
      a21h,
      a21l,
      a31h,
      a31l,
      a41h,
      a41l,
      a02h,
      a02l,
      a12h,
      a12l,
      a22h,
      a22l,
      a32h,
      a32l,
      a42h,
      a42l,
      a03h,
      a03l,
      a13h,
      a13l,
      a23h,
      a23l,
      a33h,
      a33l,
      a43h,
      a43l,
      a04h,
      a04l,
      a14h,
      a14l,
      a24h,
      a24l,
      a34h,
      a34l,
      a44h,
      a44l
    )
  end

  defp pad_block(tail, tail_len) when tail_len == @rate_bytes - 1 do
    <<tail::binary, 0x81>>
  end

  defp pad_block(tail, tail_len) do
    zero_bits = (@rate_bytes - tail_len - 2) * 8
    <<tail::binary, 0x01, 0::size(zero_bits), 0x80>>
  end
end
