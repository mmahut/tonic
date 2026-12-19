defmodule Conformance.DiffFuzz.PlutusFuzzTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.PlutusFuzzer

  test "every deterministic corpus UPLC program parses and encodes cleanly" do
    corpus = PlutusFuzzer.deterministic_corpus()
    assert length(corpus) >= 60

    Enum.each(corpus, fn spec ->
      assert {:ok, %{script_bytes: script_bytes}} = PlutusFuzzer.compile_spec(spec),
             "Failed to compile spec #{spec.name}: #{spec.src}"

      assert is_binary(script_bytes) and byte_size(script_bytes) > 0
    end)
  end

  test "PRNG UPLC generator produces valid parseable programs across 50 seeds" do
    rng0 = :rand.seed(:exsss, {20_261_219, 12_345, 67_890})

    {_, final_specs} =
      Enum.reduce(1..50, {rng0, []}, fn idx, {rng, acc} ->
        {spec, next_rng} = PlutusFuzzer.random_uplc_case(idx, rng)
        {next_rng, [spec | acc]}
      end)

    Enum.each(final_specs, fn spec ->
      assert {:ok, %{script_bytes: bytes}} = PlutusFuzzer.compile_spec(spec),
             "Failed to compile PRNG spec #{spec.name}: #{spec.src}"

      assert is_binary(bytes) and byte_size(bytes) > 0
    end)
  end
end
