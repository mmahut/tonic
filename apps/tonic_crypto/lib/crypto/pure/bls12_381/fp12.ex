defmodule Crypto.Pure.Bls12381.Fp12 do
  alias Crypto.Pure.Bls12381.{Fp, Fp2, Fp6}

  @cw_p {385_075_437_003_716_901_195_214_707_605_136_405_715_880_742_097_068_243_867_605_052_261_362_842_321_963_772_507_218_269_711_306_277_789_158_950_642_476_0,
         151_655_185_184_498_381_465_642_749_684_540_099_398_075_398_968_325_446_656_007_613_510_403_227_271_200_139_370_504_932_015_952_886_146_304_766_135_027}
  @cw_p2 79_347_939_072_921_551_262_137_970_163_342_144_706_088_674_028_106_049_301_045_648_742_728_164_907_547_630_562_075_873_162_035_1
  @cw_p3 {297_367_740_898_656_104_344_246_534_652_010_887_917_204_288_300_924_998_917_641_501_809_142_080_719_218_263_856_711_631_857_647_264_934_701_591_769_053_0,
          102_873_214_623_510_634_997_532_447_921_579_527_738_483_993_692_975_789_615_564_311_803_261_084_329_865_522_587_557_131_055_254_301_469_087_835_486_925_7}

  def one, do: {Fp6.one(), Fp6.zero()}

  def add({a0, a1}, {b0, b1}), do: {Fp6.add(a0, b0), Fp6.add(a1, b1)}
  def sub({a0, a1}, {b0, b1}), do: {Fp6.sub(a0, b0), Fp6.sub(a1, b1)}
  def neg({a0, a1}), do: {Fp6.neg(a0), Fp6.neg(a1)}
  def conj({a0, a1}), do: {a0, Fp6.neg(a1)}

  def mul({a0, a1}, {b0, b1}) do
    a0b0 = Fp6.mul(a0, b0)
    a1b1 = Fp6.mul(a1, b1)
    c0 = Fp6.add(a0b0, Fp6.mul_by_nonresidue(a1b1))
    c1 = Fp6.sub(Fp6.mul(Fp6.add(a0, a1), Fp6.add(b0, b1)), Fp6.add(a0b0, a1b1))
    {c0, c1}
  end

  def sq({a0, a1}) do
    ab = Fp6.mul(a0, a1)
    c0 = Fp6.sub(Fp6.mul(Fp6.add(a0, a1), Fp6.add(a0, Fp6.mul_by_nonresidue(a1))), ab)
    c0 = Fp6.sub(c0, Fp6.mul_by_nonresidue(ab))
    c1 = Fp6.add(ab, ab)
    {c0, c1}
  end

  def cyclotomic_sq({{a0, a1, a2}, {b0, b1, b2}}) do
    {t00, t01} = fp4_sq(a0, b1)
    t10 = Fp2.sub(t00, a0)
    z00 = Fp2.add(Fp2.add(t10, t10), t00)
    t11 = Fp2.add(t01, b1)
    z11 = Fp2.add(Fp2.add(t11, t11), t01)

    {t20, t21} = fp4_sq(b0, a2)
    {t30, t31} = fp4_sq(a1, b2)

    t40 = Fp2.mul_by_nonresidue(t31)
    t41 = t30

    z10 = Fp2.add(Fp2.add(t40, t40), t40) |> Fp2.add(Fp2.add(b0, b0))
    z02 = Fp2.sub(Fp2.add(t41, t41), a2) |> Fp2.add(Fp2.sub(t41, a2))

    z01 = Fp2.add(Fp2.add(t20, t20), t20) |> Fp2.sub(a1) |> Fp2.sub(a1)
    z12 = Fp2.add(Fp2.add(t21, t21), t21) |> Fp2.add(Fp2.add(b2, b2))

    {{z00, z01, z02}, {z10, z11, z12}}
  end

  defp fp4_sq(a, b) do
    t0 = Fp2.sq(a)
    t1 = Fp2.sq(b)
    c0 = Fp2.add(t0, Fp2.mul_by_nonresidue(t1))
    ab = Fp2.mul(a, b)
    c1 = Fp2.add(ab, ab)
    {c0, c1}
  end

  def mul_by_014({a0, a1}, c0, c1, c4) do
    aa = Fp6.mul_by_01(a0, c0, c1)
    {a10, a11, a12} = a1
    bb = {Fp2.mul_by_nonresidue(Fp2.mul(a12, c4)), Fp2.mul(a10, c4), Fp2.mul(a11, c4)}
    o = Fp2.add(c1, c4)
    z1 = Fp6.mul_by_01(Fp6.add(a0, a1), c0, o) |> Fp6.sub(aa) |> Fp6.sub(bb)
    z0 = Fp6.add(Fp6.mul_by_nonresidue(bb), aa)
    {z0, z1}
  end

  def inv({a0, a1}) do
    t = Fp6.sub(Fp6.sq(a0), Fp6.mul_by_nonresidue(Fp6.sq(a1))) |> Fp6.inv()
    {Fp6.mul(a0, t), Fp6.mul(Fp6.neg(a1), t)}
  end

  def frobenius_p({c0, c1}) do
    {Fp6.frobenius_p(c0), Fp6.scale_fp2(Fp6.frobenius_p(c1), @cw_p)}
  end

  def frobenius_p2({c0, c1}) do
    {Fp6.frobenius_p2(c0), Fp6.scale_fp(Fp6.frobenius_p2(c1), @cw_p2)}
  end

  def frobenius_p3({c0, c1}) do
    {Fp6.frobenius_p3(c0), Fp6.scale_fp2(Fp6.frobenius_p3(c1), @cw_p3)}
  end

  def serialize({{a00, a01, a02}, {a10, a11, a12}}) do
    [a00, a01, a02, a10, a11, a12]
    |> Enum.flat_map(fn {c0, c1} -> [Fp.to_mont_le48(c0), Fp.to_mont_le48(c1)] end)
    |> IO.iodata_to_binary()
  end

  def deserialize(bytes) when byte_size(bytes) != 576, do: {:error, :invalid_length}

  def deserialize(<<
        b0::binary-size(48),
        b1::binary-size(48),
        b2::binary-size(48),
        b3::binary-size(48),
        b4::binary-size(48),
        b5::binary-size(48),
        b6::binary-size(48),
        b7::binary-size(48),
        b8::binary-size(48),
        b9::binary-size(48),
        b10::binary-size(48),
        b11::binary-size(48)
      >>) do
    with {:ok, f0} <- Fp.from_mont_le48(b0),
         {:ok, f1} <- Fp.from_mont_le48(b1),
         {:ok, f2} <- Fp.from_mont_le48(b2),
         {:ok, f3} <- Fp.from_mont_le48(b3),
         {:ok, f4} <- Fp.from_mont_le48(b4),
         {:ok, f5} <- Fp.from_mont_le48(b5),
         {:ok, f6} <- Fp.from_mont_le48(b6),
         {:ok, f7} <- Fp.from_mont_le48(b7),
         {:ok, f8} <- Fp.from_mont_le48(b8),
         {:ok, f9} <- Fp.from_mont_le48(b9),
         {:ok, f10} <- Fp.from_mont_le48(b10),
         {:ok, f11} <- Fp.from_mont_le48(b11) do
      {:ok, {{{f0, f1}, {f2, f3}, {f4, f5}}, {{f6, f7}, {f8, f9}, {f10, f11}}}}
    end
  end
end
