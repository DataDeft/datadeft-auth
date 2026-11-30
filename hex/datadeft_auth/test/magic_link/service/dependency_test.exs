defmodule DatadeftAuth.MagicLink.Service.DependencyTest do
  use ExUnit.Case, async: true
  alias DatadeftAuth.MagicLink.Service.Dependency

  test "a raising clock maps to its exception reason; only returned errors are classified" do
    for clock <- [fn -> raise "clock" end, fn -> exit(:timeout) end, fn -> throw(:clock) end] do
      assert Dependency.now(clock) == {:error, :internal}
      assert Dependency.now(clock, [], :unavailable) == {:error, :unavailable}
    end

    assert Dependency.now(fn -> {:error, :rate_limited} end) == {:error, :unavailable}
    assert Dependency.now(fn -> {:error, :unavailable} end, []) == {:error, :internal}
    assert Dependency.now(fn -> {:ok, -1} end) == {:error, :internal}
    assert Dependency.now(fn -> {:ok, 1_000} end) == {:ok, 1_000}
  end
end
