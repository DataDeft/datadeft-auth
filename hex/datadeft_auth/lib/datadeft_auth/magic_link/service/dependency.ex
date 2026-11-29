defmodule DatadeftAuth.MagicLink.Service.Dependency do
  @moduledoc false

  # Shared handling of injected {module, state} dependencies, clocks and
  # entropy. Failures map to the fixed public :unavailable or :internal.

  @u64_max 18_446_744_073_709_551_615
  @retryable [:unavailable, :rate_limited, :conditional_write_failed]

  def implements?({module, _}, callbacks) when is_atom(module) do
    Code.ensure_loaded?(module) and
      Enum.all?(callbacks, fn {name, arity} -> function_exported?(module, name, arity) end)
  end

  def implements?(_, _), do: false

  def now(clock, retryable \\ @retryable) do
    case clock.() do
      {:ok, now} when is_integer(now) and now in 0..@u64_max -> {:ok, now}
      {:error, reason} -> error(reason, retryable)
      _ -> {:error, :internal}
    end
  end

  def result({:ok, _} = success), do: success
  def result({:error, reason}), do: error(reason)
  def result(_), do: {:error, :internal}

  def error(reason, retryable \\ @retryable) do
    if reason in retryable, do: {:error, :unavailable}, else: {:error, :internal}
  end

  def entropy(bytes) do
    {:ok, :crypto.strong_rand_bytes(bytes)}
  rescue
    _ -> {:error, :entropy_unavailable}
  end
end
