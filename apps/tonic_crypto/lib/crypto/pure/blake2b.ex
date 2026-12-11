defmodule Crypto.Pure.Blake2b.Macros do
  @m32 0xFFFFFFFF

  @sigma [
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}
  ]

  defmacro unroll_rounds do
    pairs = [
      {0, 4, 8, 12, 0, 1},
      {1, 5, 9, 13, 2, 3},
      {2, 6, 10, 14, 4, 5},
      {3, 7, 11, 15, 6, 7},
      {0, 5, 10, 15, 8, 9},
      {1, 6, 11, 12, 10, 11},
      {2, 7, 8, 13, 12, 13},
      {3, 4, 9, 14, 14, 15}
    ]

    stmts =
      for s <- @sigma, {ia, ib, ic, id, sx, sy} <- pairs do
        g_ast(ia, ib, ic, id, elem(s, sx), elem(s, sy))
      end

    quote do
      (unquote_splicing(stmts))
    end
  end

  defp v_vars(i), do: {Macro.var(:"v#{i}h", nil), Macro.var(:"v#{i}l", nil)}
  defp m_vars(i), do: {Macro.var(:"m#{i}h", nil), Macro.var(:"m#{i}l", nil)}

  defp g_ast(ia, ib, ic, id, mx, my) do
    {ah, al} = v_vars(ia)
    {bh, bl} = v_vars(ib)
    {ch, cl} = v_vars(ic)
    {dh, dl} = v_vars(id)
    {xh, xl} = m_vars(mx)
    {yh, yl} = m_vars(my)
    m32 = @m32

    quote do
      s_sum = unquote(al) + unquote(bl) + unquote(xl)
      unquote(al) = Bitwise.band(s_sum, unquote(m32))

      unquote(ah) =
        Bitwise.band(
          unquote(ah) + unquote(bh) + unquote(xh) + Bitwise.bsr(s_sum, 32),
          unquote(m32)
        )

      t_dh = Bitwise.bxor(unquote(dh), unquote(ah))
      t_dl = Bitwise.bxor(unquote(dl), unquote(al))
      unquote(dh) = t_dl
      unquote(dl) = t_dh

      s_sum = unquote(cl) + unquote(dl)
      unquote(cl) = Bitwise.band(s_sum, unquote(m32))
      unquote(ch) = Bitwise.band(unquote(ch) + unquote(dh) + Bitwise.bsr(s_sum, 32), unquote(m32))
      t_bh = Bitwise.bxor(unquote(bh), unquote(ch))
      t_bl = Bitwise.bxor(unquote(bl), unquote(cl))

      unquote(bh) =
        Bitwise.bor(Bitwise.bsr(t_bh, 24), Bitwise.band(Bitwise.bsl(t_bl, 8), unquote(m32)))

      unquote(bl) =
        Bitwise.bor(Bitwise.bsr(t_bl, 24), Bitwise.band(Bitwise.bsl(t_bh, 8), unquote(m32)))

      s_sum = unquote(al) + unquote(bl) + unquote(yl)
      unquote(al) = Bitwise.band(s_sum, unquote(m32))

      unquote(ah) =
        Bitwise.band(
          unquote(ah) + unquote(bh) + unquote(yh) + Bitwise.bsr(s_sum, 32),
          unquote(m32)
        )

      t_dh = Bitwise.bxor(unquote(dh), unquote(ah))
      t_dl = Bitwise.bxor(unquote(dl), unquote(al))

      unquote(dh) =
        Bitwise.bor(Bitwise.bsr(t_dh, 16), Bitwise.band(Bitwise.bsl(t_dl, 16), unquote(m32)))

      unquote(dl) =
        Bitwise.bor(Bitwise.bsr(t_dl, 16), Bitwise.band(Bitwise.bsl(t_dh, 16), unquote(m32)))

      s_sum = unquote(cl) + unquote(dl)
      unquote(cl) = Bitwise.band(s_sum, unquote(m32))
      unquote(ch) = Bitwise.band(unquote(ch) + unquote(dh) + Bitwise.bsr(s_sum, 32), unquote(m32))
      t_bh = Bitwise.bxor(unquote(bh), unquote(ch))
      t_bl = Bitwise.bxor(unquote(bl), unquote(cl))

      unquote(bh) =
        Bitwise.bor(Bitwise.band(Bitwise.bsl(t_bh, 1), unquote(m32)), Bitwise.bsr(t_bl, 31))

      unquote(bl) =
        Bitwise.bor(Bitwise.band(Bitwise.bsl(t_bl, 1), unquote(m32)), Bitwise.bsr(t_bh, 31))
    end
  end
end

defmodule Crypto.Pure.Blake2b do
  import Bitwise
  require Crypto.Pure.Blake2b.Macros

  @m32 0xFFFFFFFF

  @iv0h 0x6A09E667
  @iv0l 0xF3BCC908
  @iv1h 0xBB67AE85
  @iv1l 0x84CAA73B
  @iv2h 0x3C6EF372
  @iv2l 0xFE94F82B
  @iv3h 0xA54FF53A
  @iv3l 0x5F1D36F1
  @iv4h 0x510E527F
  @iv4l 0xADE682D1
  @iv5h 0x9B05688C
  @iv5l 0x2B3E6C1F
  @iv6h 0x1F83D9AB
  @iv6l 0xFB41BD6B
  @iv7h 0x5BE0CD19
  @iv7l 0x137E2179

  def blake2b_224(data) when is_binary(data), do: hash(data, 28)
  def blake2b_256(data) when is_binary(data), do: hash(data, 32)

  def hash(data, 28) when is_binary(data) do
    {h0h, h0l, h1h, h1l, h2h, h2l, _h3h, h3l, _, _, _, _, _, _, _, _} =
      process_blocks(
        data,
        0,
        @iv0h,
        bxor(@iv0l, 0x0101001C),
        @iv1h,
        @iv1l,
        @iv2h,
        @iv2l,
        @iv3h,
        @iv3l,
        @iv4h,
        @iv4l,
        @iv5h,
        @iv5l,
        @iv6h,
        @iv6l,
        @iv7h,
        @iv7l
      )

    <<h0l::little-32, h0h::little-32, h1l::little-32, h1h::little-32, h2l::little-32,
      h2h::little-32, h3l::little-32>>
  end

  def hash(data, 32) when is_binary(data) do
    {h0h, h0l, h1h, h1l, h2h, h2l, h3h, h3l, _, _, _, _, _, _, _, _} =
      process_blocks(
        data,
        0,
        @iv0h,
        bxor(@iv0l, 0x01010020),
        @iv1h,
        @iv1l,
        @iv2h,
        @iv2l,
        @iv3h,
        @iv3l,
        @iv4h,
        @iv4l,
        @iv5h,
        @iv5l,
        @iv6h,
        @iv6l,
        @iv7h,
        @iv7l
      )

    <<h0l::little-32, h0h::little-32, h1l::little-32, h1h::little-32, h2l::little-32,
      h2h::little-32, h3l::little-32, h3h::little-32>>
  end

  defp process_blocks(
         <<>>,
         0,
         h0h,
         h0l,
         h1h,
         h1l,
         h2h,
         h2l,
         h3h,
         h3l,
         h4h,
         h4l,
         h5h,
         h5l,
         h6h,
         h6l,
         h7h,
         h7l
       ) do
    compress(
      <<0::1024>>,
      0,
      @m32,
      h0h,
      h0l,
      h1h,
      h1l,
      h2h,
      h2l,
      h3h,
      h3l,
      h4h,
      h4l,
      h5h,
      h5l,
      h6h,
      h6l,
      h7h,
      h7l
    )
  end

  defp process_blocks(
         <<block::binary-size(128)>>,
         offset,
         h0h,
         h0l,
         h1h,
         h1l,
         h2h,
         h2l,
         h3h,
         h3l,
         h4h,
         h4l,
         h5h,
         h5l,
         h6h,
         h6l,
         h7h,
         h7l
       ) do
    compress(
      block,
      offset + 128,
      @m32,
      h0h,
      h0l,
      h1h,
      h1l,
      h2h,
      h2l,
      h3h,
      h3l,
      h4h,
      h4l,
      h5h,
      h5l,
      h6h,
      h6l,
      h7h,
      h7l
    )
  end

  defp process_blocks(
         <<block::binary-size(128), rest::binary>>,
         offset,
         h0h,
         h0l,
         h1h,
         h1l,
         h2h,
         h2l,
         h3h,
         h3l,
         h4h,
         h4l,
         h5h,
         h5l,
         h6h,
         h6l,
         h7h,
         h7l
       ) do
    t = offset + 128

    {nh0h, nh0l, nh1h, nh1l, nh2h, nh2l, nh3h, nh3l, nh4h, nh4l, nh5h, nh5l, nh6h, nh6l, nh7h,
     nh7l} =
      compress(
        block,
        t,
        0,
        h0h,
        h0l,
        h1h,
        h1l,
        h2h,
        h2l,
        h3h,
        h3l,
        h4h,
        h4l,
        h5h,
        h5l,
        h6h,
        h6l,
        h7h,
        h7l
      )

    process_blocks(
      rest,
      t,
      nh0h,
      nh0l,
      nh1h,
      nh1l,
      nh2h,
      nh2l,
      nh3h,
      nh3l,
      nh4h,
      nh4l,
      nh5h,
      nh5l,
      nh6h,
      nh6l,
      nh7h,
      nh7l
    )
  end

  defp process_blocks(
         tail,
         offset,
         h0h,
         h0l,
         h1h,
         h1l,
         h2h,
         h2l,
         h3h,
         h3l,
         h4h,
         h4l,
         h5h,
         h5l,
         h6h,
         h6l,
         h7h,
         h7l
       ) do
    rem_len = byte_size(tail)
    pad_bits = (128 - rem_len) * 8
    padded = <<tail::binary, 0::size(pad_bits)>>

    compress(
      padded,
      offset + rem_len,
      @m32,
      h0h,
      h0l,
      h1h,
      h1l,
      h2h,
      h2l,
      h3h,
      h3l,
      h4h,
      h4l,
      h5h,
      h5l,
      h6h,
      h6l,
      h7h,
      h7l
    )
  end

  defp compress(
         block,
         t,
         f0,
         h0h,
         h0l,
         h1h,
         h1l,
         h2h,
         h2l,
         h3h,
         h3l,
         h4h,
         h4l,
         h5h,
         h5l,
         h6h,
         h6l,
         h7h,
         h7l
       ) do
    <<
      m0l::little-32,
      m0h::little-32,
      m1l::little-32,
      m1h::little-32,
      m2l::little-32,
      m2h::little-32,
      m3l::little-32,
      m3h::little-32,
      m4l::little-32,
      m4h::little-32,
      m5l::little-32,
      m5h::little-32,
      m6l::little-32,
      m6h::little-32,
      m7l::little-32,
      m7h::little-32,
      m8l::little-32,
      m8h::little-32,
      m9l::little-32,
      m9h::little-32,
      m10l::little-32,
      m10h::little-32,
      m11l::little-32,
      m11h::little-32,
      m12l::little-32,
      m12h::little-32,
      m13l::little-32,
      m13h::little-32,
      m14l::little-32,
      m14h::little-32,
      m15l::little-32,
      m15h::little-32
    >> = block

    v0h = h0h
    v0l = h0l
    v1h = h1h
    v1l = h1l
    v2h = h2h
    v2l = h2l
    v3h = h3h
    v3l = h3l
    v4h = h4h
    v4l = h4l
    v5h = h5h
    v5l = h5l
    v6h = h6h
    v6l = h6l
    v7h = h7h
    v7l = h7l
    v8h = @iv0h
    v8l = @iv0l
    v9h = @iv1h
    v9l = @iv1l
    v10h = @iv2h
    v10l = @iv2l
    v11h = @iv3h
    v11l = @iv3l
    v12h = bxor(@iv4h, band(bsr(t, 32), @m32))
    v12l = bxor(@iv4l, band(t, @m32))
    v13h = bxor(@iv5h, band(bsr(t, 96), @m32))
    v13l = bxor(@iv5l, band(bsr(t, 64), @m32))
    v14h = bxor(@iv6h, f0)
    v14l = bxor(@iv6l, f0)
    v15h = @iv7h
    v15l = @iv7l

    Crypto.Pure.Blake2b.Macros.unroll_rounds()

    {
      bxor(h0h, bxor(v0h, v8h)),
      bxor(h0l, bxor(v0l, v8l)),
      bxor(h1h, bxor(v1h, v9h)),
      bxor(h1l, bxor(v1l, v9l)),
      bxor(h2h, bxor(v2h, v10h)),
      bxor(h2l, bxor(v2l, v10l)),
      bxor(h3h, bxor(v3h, v11h)),
      bxor(h3l, bxor(v3l, v11l)),
      bxor(h4h, bxor(v4h, v12h)),
      bxor(h4l, bxor(v4l, v12l)),
      bxor(h5h, bxor(v5h, v13h)),
      bxor(h5l, bxor(v5l, v13l)),
      bxor(h6h, bxor(v6h, v14h)),
      bxor(h6l, bxor(v6l, v14l)),
      bxor(h7h, bxor(v7h, v15h)),
      bxor(h7l, bxor(v7l, v15l))
    }
  end
end
