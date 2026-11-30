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

  def now(clock, retryable \\ @retryable, exception_reason \\ :internal) do
    case invoke(clock, exception_reason) do
      {:ok, now} when is_integer(now) and now in 0..@u64_max -> {:ok, now}
      {:error, reason} -> error(reason, retryable)
      _ -> {:error, :internal}
    end
  end

  # A raised callback carries no typed retry signal; e.g. a write may have
  # committed before it raised. Never attach exception data to the refusal.
  def call({module, state}, callback, args, exception_reason \\ :internal),
    do: invoke(fn -> apply(module, callback, [state | args]) end, exception_reason)

  # A raised read changed nothing: a retryable outage that keeps temporary
  # flow state, like any untyped storage failure.
  def read(dependency, callback, args), do: call(dependency, callback, args, :unavailable)

  defp invoke(callback, exception_reason) do
    callback.()
  rescue
    _ -> {:error, exception_reason}
  catch
    _, _ -> {:error, exception_reason}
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
