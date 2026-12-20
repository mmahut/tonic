defmodule Plutus.SyntaxTest do
  use ExUnit.Case, async: true

  alias Plutus.Syntax

  test "parses comments, DeBruijn binders, free variables, escapes, and legacy alias" do
    src = """
    -- leading comment
    (program 1.1.0
      [ (lam x (lam y [ x y ]))
        (builtin verifySignature)
        free_var
      ]
    )
    """

    assert {:ok, {:program, {1, 1, 0}, term}} = Syntax.parse(src)

    assert term ==
             {:apply,
              {:apply, {:lam, {:lam, {:apply, {:var, 2}, {:var, 1}}}},
               {:builtin, :verify_ed25519_signature}}, {:var, 0}}

    assert {:ok, {:program, {1, 0, 0}, {:con, :string, "\t\"hi\"\n\x7F"}}} =
             Syntax.parse("(program 1.0.0 (con string \"\\t\\\"hi\\\"\\n\\DEL\"))")
  end

  test "rejects unsupported program versions and unavailable builtins" do
    assert {:error, :unsupported_program_version} =
             Syntax.parse("(program 1.1.0 (con integer 1))",
               plutus_version: :v1,
               protocol_version: 10
             )

    assert {:ok, _} =
             Syntax.parse("(program 1.1.0 (con integer 1))",
               plutus_version: :v1,
               protocol_version: 11
             )

    assert {:error, {:builtin_not_available, :exp_mod_integer}} =
             Syntax.parse("(program 1.1.0 (builtin expModInteger))",
               plutus_version: :v3,
               protocol_version: 10
             )

    assert {:ok, _} =
             Syntax.parse("(program 1.1.0 (builtin expModInteger))",
               plutus_version: :v3,
               protocol_version: 11
             )
  end

  test "formats canonical UPLC programs" do
    prog = {:program, {1, 0, 0}, {:lam, {:lam, {:var, 2}}}}
    assert Syntax.format_program(prog) == "(program 1.0.0 (lam i-0 (lam i-1 i-0)))"
  end

  test "rejects unbound free variables when check_scope is enabled and in evaluate_text" do
    for src <- [
          "(program 1.0.0 x)",
          "(program 1.0.0 (lam x y))",
          "(program 1.1.0 (constr 0 x))"
        ] do
      assert {:error, {:free_variable, _}} = Syntax.parse(src, check_scope: true)
      assert {:error, {:parse_error, {:free_variable, _}}} = Plutus.evaluate_text(src, :v3, 11)
    end
  end
end
