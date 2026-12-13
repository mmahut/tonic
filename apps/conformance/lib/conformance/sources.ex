defmodule Conformance.Sources do
  def load(path \\ Conformance.sources_lock_path()) do
    with {:ok, raw} <- File.read(path),
         {:ok, decoded} <- decode_json(raw) do
      {:ok, decoded}
    end
  end

  def load!(path \\ Conformance.sources_lock_path()) do
    case load(path) do
      {:ok, data} -> data
      {:error, reason} -> raise "failed to load #{path}: #{inspect(reason)}"
    end
  end

  def repo(sources, name) do
    Enum.find(Map.get(sources, "repositories", []), fn entry ->
      entry["name"] == name
    end)
  end

  def repo_path(sources, name) do
    case repo(sources, name) do
      %{"path" => rel} -> Path.expand(rel, Conformance.root_dir())
      _ -> nil
    end
  end

  def repo_commit(sources, name) do
    case repo(sources, name) do
      %{"commit" => commit} -> commit
      _ -> nil
    end
  end

  def implementation_commit do
    case System.cmd("git", ["rev-parse", "HEAD"],
           cd: Conformance.root_dir(),
           stderr_to_stdout: true
         ) do
      {output, 0} ->
        trimmed = String.trim(output)
        if Regex.match?(~r/^[0-9a-f]{40}$/, trimmed), do: trimmed, else: zero_commit()

      _ ->
        zero_commit()
    end
  end

  def validate_lock(sources) when is_map(sources) do
    repos = Map.get(sources, "repositories", [])
    corpora = Map.get(sources, "corpora", [])

    repo_errors =
      Enum.flat_map(repos, fn entry ->
        cond do
          not is_binary(entry["name"]) ->
            ["repository missing name"]

          not is_binary(entry["commit"]) or not Regex.match?(~r/^[0-9a-f]{40}$/, entry["commit"]) ->
            ["repository #{entry["name"]} has invalid commit"]

          not is_binary(entry["license"]) ->
            ["repository #{entry["name"]} missing license"]

          true ->
            []
        end
      end)

    corpus_errors =
      Enum.flat_map(corpora, fn entry ->
        cond do
          not is_binary(entry["name"]) ->
            ["corpus missing name"]

          not is_binary(entry["sha256"]) or not Regex.match?(~r/^[0-9a-f]{64}$/, entry["sha256"]) ->
            ["corpus #{entry["name"]} has invalid sha256"]

          true ->
            []
        end
      end)

    errors =
      if repos == [] do
        ["no repositories in sources.lock"]
      else
        repo_errors ++ corpus_errors
      end

    case errors do
      [] -> :ok
      list -> {:error, list}
    end
  end

  def validate_lock(_), do: {:error, ["sources.lock root must be a JSON object"]}

  def verify_worktree_clean(dir \\ Conformance.root_dir()) do
    case System.cmd("git", ["status", "--porcelain"], cd: dir, stderr_to_stdout: true) do
      {"", 0} ->
        :ok

      {out, 0} ->
        paths =
          out
          |> String.trim()
          |> String.split("\n", trim: true)

        {:error, "dirty worktree (#{length(paths)} uncommitted path(s))"}

      {out, _} ->
        {:error, "git status failed: #{String.trim(out)}"}
    end
  end

  def verify_vendor(sources) when is_map(sources) do
    root = Conformance.root_dir()

    repo_errors =
      sources
      |> Map.get("repositories", [])
      |> Enum.flat_map(&verify_repo(&1, root))

    corpus_errors =
      sources
      |> Map.get("corpora", [])
      |> Enum.flat_map(&verify_corpus(&1, root))

    case repo_errors ++ corpus_errors do
      [] -> :ok
      errors -> {:error, errors}
    end
  end

  def verify_vendor(_), do: {:error, ["sources.lock must be loaded before vendor verification"]}

  defp verify_repo(entry, root) do
    name = entry["name"]
    path = Path.expand(entry["path"], root)
    expected_commit = entry["commit"]
    expected_url = entry["url"]

    cond do
      not File.dir?(Path.join(path, ".git")) ->
        ["#{name}: missing git checkout at #{entry["path"]}"]

      true ->
        []
        |> check_git_head(name, path, expected_commit)
        |> check_git_remote(name, path, expected_url)
        |> check_git_clean(name, path)
    end
  end

  defp check_git_head(errors, name, path, expected) do
    case System.cmd("git", ["rev-parse", "HEAD"], cd: path, stderr_to_stdout: true) do
      {out, 0} ->
        actual = String.trim(out)

        if actual == expected,
          do: errors,
          else: errors ++ ["#{name}: HEAD #{actual} != #{expected}"]

      {out, _} ->
        errors ++ ["#{name}: git rev-parse failed: #{String.trim(out)}"]
    end
  end

  defp check_git_remote(errors, name, path, expected) do
    case System.cmd("git", ["remote", "get-url", "origin"], cd: path, stderr_to_stdout: true) do
      {out, 0} ->
        actual = String.trim(out)

        if actual == expected,
          do: errors,
          else: errors ++ ["#{name}: remote #{actual} != #{expected}"]

      {out, _} ->
        errors ++ ["#{name}: git remote failed: #{String.trim(out)}"]
    end
  end

  defp check_git_clean(errors, name, path) do
    case System.cmd("git", ["status", "--porcelain"], cd: path, stderr_to_stdout: true) do
      {"", 0} ->
        errors

      {out, 0} ->
        errors ++
          [
            "#{name}: dirty worktree (#{length(String.split(String.trim(out), "\n"))} modified paths)"
          ]

      {out, _} ->
        errors ++ ["#{name}: git status failed: #{String.trim(out)}"]
    end
  end

  defp verify_corpus(entry, root) do
    name = entry["name"]
    path = Path.expand(entry["path"], root)
    expected = entry["sha256"]

    case File.read(path) do
      {:ok, bytes} ->
        actual = :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
        if actual == expected, do: [], else: ["#{name}: sha256 #{actual} != #{expected}"]

      {:error, reason} ->
        ["#{name}: missing corpus file (#{inspect(reason)})"]
    end
  end

  defp zero_commit, do: String.duplicate("0", 40)

  defp decode_json(raw) do
    {:ok, JSON.decode!(raw)}
  rescue
    e -> {:error, Exception.message(e)}
  end
end
