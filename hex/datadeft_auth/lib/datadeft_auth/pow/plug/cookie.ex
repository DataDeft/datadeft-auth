defmodule DatadeftAuth.PoW.Plug.Cookie do
  @moduledoc false

  def validate(opts, local) do
    with name when is_binary(name) and byte_size(name) in 1..64 <- opts[:cookie_name],
         true <- Regex.match?(~r/\A[a-z][a-z0-9_]*\z/, name),
         "/" <> _ = path when byte_size(path) <= 128 <- opts[:cookie_path],
         true <- Regex.match?(~r/\A[\x21-\x7e]+\z/, path),
         :nomatch <- :binary.match(path, ["?", "#", "%", "\\", ",", ";"]),
         {:ok, site} <- same_site(opts[:same_site], local) do
      secure = if local, do: "", else: "; Secure"
      {:ok, name, "; Path=" <> path <> "; HttpOnly" <> secure <> "; SameSite=" <> site}
    else
      _ -> {:error, :invalid_config}
    end
  end

  def set(name, value, attributes, ttl),
    do: name <> "=" <> value <> attributes <> "; Max-Age=" <> Integer.to_string(ttl)

  def clear(name, attributes),
    do: set(name, "", attributes, 0) <> "; Expires=Thu, 01 Jan 1970 00:00:00 GMT"

  defp same_site(:lax, _), do: {:ok, "Lax"}
  defp same_site(:strict, _), do: {:ok, "Strict"}
  defp same_site(:none, false), do: {:ok, "None"}
  defp same_site(_, _), do: :error
end
