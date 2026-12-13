defmodule Conformance.SourcesTest do
  use ExUnit.Case, async: true

  alias Conformance.Sources

  test "loads and validates sources.lock" do
    assert {:ok, sources} = Sources.load()
    assert :ok = Sources.validate_lock(sources)
    assert length(sources["repositories"]) == 14
    assert length(sources["corpora"]) == 2
  end

  test "rejects malformed lockfile entries" do
    bad = %{
      "repositories" => [%{"name" => "foo", "commit" => "not-a-sha", "license" => "Apache-2.0"}],
      "corpora" => [%{"name" => "bar", "sha256" => "short"}]
    }

    assert {:error, errors} = Sources.validate_lock(bad)
    assert length(errors) == 2
  end
end
