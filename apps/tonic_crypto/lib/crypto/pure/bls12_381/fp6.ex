defmodule Crypto.Pure.Bls12381.Fp6 do
  alias Crypto.Pure.Bls12381.Fp2

  @c1_p {0,
         400_240_955_522_166_739_262_431_043_500_668_864_393_550_311_830_558_643_827_117_139_584_297_115_748_038_137_701_540_598_005_353_935_841_713_554_093_943_6}
  @c2_p {400_240_955_522_166_739_262_431_043_500_668_864_393_550_311_830_558_643_827_117_139_584_297_115_748_038_137_701_540_598_005_353_935_841_713_554_093_943_7,
         0}
  @c1_p2 79_347_939_072_921_551_262_137_970_163_342_144_706_088_674_028_106_049_301_045_648_742_728_164_907_547_630_562_075_873_162_035_0
  @c2_p2 400_240_955_522_166_739_262_431_043_500_668_864_393_550_311_830_558_643_827_117_139_584_297_115_748_038_137_701_540_598_005_353_935_841_713_554_093_943_6
  @c1_p3 {0, 1}
  @c2_p3 {400_240_955_522_166_739_341_778_982_573_590_415_655_688_281_993_900_788_533_205_813_612_403_165_049_083_786_444_268_762_912_901_566_403_789_427_255_978_6,
          0}

  def zero, do: {Fp2.zero(), Fp2.zero(), Fp2.zero()}
  def one, do: {Fp2.one(), Fp2.zero(), Fp2.zero()}

  def add({a0, a1, a2}, {b0, b1, b2}), do: {Fp2.add(a0, b0), Fp2.add(a1, b1), Fp2.add(a2, b2)}
  def sub({a0, a1, a2}, {b0, b1, b2}), do: {Fp2.sub(a0, b0), Fp2.sub(a1, b1), Fp2.sub(a2, b2)}
  def neg({a0, a1, a2}), do: {Fp2.neg(a0), Fp2.neg(a1), Fp2.neg(a2)}

  def mul_by_nonresidue({a0, a1, a2}), do: {Fp2.mul_by_nonresidue(a2), a0, a1}

  def mul({a0, a1, a2}, {b0, b1, b2}) do
    a0b0 = Fp2.mul(a0, b0)
    a1b1 = Fp2.mul(a1, b1)
    a2b2 = Fp2.mul(a2, b2)

    t0 =
      Fp2.sub(Fp2.mul(Fp2.add(a1, a2), Fp2.add(b1, b2)), Fp2.add(a1b1, a2b2))
      |> Fp2.mul_by_nonresidue()
      |> Fp2.add(a0b0)

    t1 =
      Fp2.sub(Fp2.mul(Fp2.add(a0, a1), Fp2.add(b0, b1)), Fp2.add(a0b0, a1b1))
      |> Fp2.add(Fp2.mul_by_nonresidue(a2b2))

    t2 =
      Fp2.sub(Fp2.mul(Fp2.add(a0, a2), Fp2.add(b0, b2)), Fp2.add(a0b0, a2b2))
      |> Fp2.add(a1b1)

    {t0, t1, t2}
  end

  def sq({a0, a1, a2}) do
    s0 = Fp2.sq(a0)
    ab = Fp2.mul(a0, a1)
    s1 = Fp2.add(ab, ab)
    s2 = Fp2.sq(Fp2.sub(Fp2.add(a0, a2), a1))
    bc = Fp2.mul(a1, a2)
    s3 = Fp2.add(bc, bc)
    s4 = Fp2.sq(a2)

    c0 = Fp2.add(s0, Fp2.mul_by_nonresidue(s3))
    c1 = Fp2.add(s1, Fp2.mul_by_nonresidue(s4))
    c2 = Fp2.sub(Fp2.add(Fp2.add(s1, s2), s3), Fp2.add(s0, s4))
    {c0, c1, c2}
  end

  def mul_by_01({a0, a1, a2}, b0, b1) do
    a_a = Fp2.mul(a0, b0)
    b_b = Fp2.mul(a1, b1)
    t1 = Fp2.mul(Fp2.add(a1, a2), b1) |> Fp2.sub(b_b) |> Fp2.mul_by_nonresidue() |> Fp2.add(a_a)

    t2 =
      Fp2.mul(Fp2.add(a0, a1), Fp2.add(b0, b1))
      |> Fp2.sub(a_a)
      |> Fp2.sub(b_b)

    t3 = Fp2.mul(a2, b0) |> Fp2.add(b_b)
    {t1, t2, t3}
  end

  def inv({a0, a1, a2}) do
    c0 = Fp2.sub(Fp2.sq(a0), Fp2.mul_by_nonresidue(Fp2.mul(a1, a2)))
    c1 = Fp2.sub(Fp2.mul_by_nonresidue(Fp2.sq(a2)), Fp2.mul(a0, a1))
    c2 = Fp2.sub(Fp2.sq(a1), Fp2.mul(a0, a2))

    t =
      Fp2.mul(a0, c0)
      |> Fp2.add(Fp2.mul_by_nonresidue(Fp2.add(Fp2.mul(a2, c1), Fp2.mul(a1, c2))))
      |> Fp2.inv()

    {Fp2.mul(t, c0), Fp2.mul(t, c1), Fp2.mul(t, c2)}
  end

  def frobenius_p({c0, c1, c2}) do
    {Fp2.conj(c0), Fp2.mul(Fp2.conj(c1), @c1_p), Fp2.mul(Fp2.conj(c2), @c2_p)}
  end

  def frobenius_p2({c0, c1, c2}) do
    {c0, Fp2.scale(c1, @c1_p2), Fp2.scale(c2, @c2_p2)}
  end

  def frobenius_p3({c0, c1, c2}) do
    {Fp2.conj(c0), Fp2.mul(Fp2.conj(c1), @c1_p3), Fp2.mul(Fp2.conj(c2), @c2_p3)}
  end

  def scale_fp2({c0, c1, c2}, s) do
    {Fp2.mul(c0, s), Fp2.mul(c1, s), Fp2.mul(c2, s)}
  end

  def scale_fp({c0, c1, c2}, k) do
    {Fp2.scale(c0, k), Fp2.scale(c1, k), Fp2.scale(c2, k)}
  end
end
