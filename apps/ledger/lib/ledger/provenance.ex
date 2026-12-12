defmodule Ledger.Provenance do
  @code_paths [
    "apps/ledger",
    "apps/plutus",
    "apps/codec",
    "apps/cbor",
    "apps/storage",
    "apps/tonic_crypto",
    "mix.exs",
    "mix.lock"
  ]

  @spec code_paths() :: [String.t()]
  def code_paths, do: @code_paths

  @spec repo_root() :: String.t()
  def repo_root do
    case System.cmd("git", ["rev-parse", "--show-toplevel"], stderr_to_stdout: true) do
      {out, 0} -> String.trim(out)
      _ -> File.cwd!()
    end
  end

  @spec tree_digest(String.t()) :: {:ok, String.t()} | {:error, String.t()}
  def tree_digest(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "ls-tree", "HEAD", "--" | @code_paths],
           stderr_to_stdout: true
         ) do
      {out, 0} -> {:ok, out |> Crypto.blake2b_256() |> Base.encode16(case: :lower)}
      {out, _} -> {:error, "git ls-tree failed: #{String.trim(out)}"}
    end
  end

  @spec code_commit(String.t()) :: String.t() | nil
  def code_commit(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "rev-list", "-1", "HEAD", "--" | @code_paths],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        trimmed = String.trim(out)
        if byte_size(trimmed) == 40, do: trimmed, else: head(repo_dir)

      _ ->
        nil
    end
  end

  @spec head(String.t()) :: String.t() | nil
  def head(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "rev-parse", "HEAD"], stderr_to_stdout: true) do
      {out, 0} -> String.trim(out)
      _ -> nil
    end
  end

  @spec shallow?(String.t()) :: boolean()
  def shallow?(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "rev-parse", "--is-shallow-repository"],
           stderr_to_stdout: true
         ) do
      {"true" <> _, 0} -> true
      _ -> false
    end
  end

  @spec worktree_clean?(String.t()) :: boolean()
  def worktree_clean?(repo_dir) do
    case System.cmd("git", ["-C", repo_dir, "status", "--porcelain"], stderr_to_stdout: true) do
      {"", 0} -> true
      _ -> false
    end
  end
end
