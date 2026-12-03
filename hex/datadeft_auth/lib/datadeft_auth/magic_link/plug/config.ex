if Code.ensure_loaded?(Plug.Conn) do
  defmodule DatadeftAuth.MagicLink.Plug.Config do
    @moduledoc false
    alias DatadeftAuth.Plug.Origin

    @defaults [
      insecure_local: false,
      country_header: nil,
      confirm_page: "/auth/magic-link/confirm",
      after_sign_in: "/auth/magic-link/complete",
      after_logout: "/"
    ]

    def validate(origin, opts) do
      with true <- Keyword.keyword?(opts),
           {:ok, opts} <- Keyword.validate(opts, @defaults),
           local when is_boolean(local) <- opts[:insecure_local],
           true <- Origin.valid?(origin, local),
           true <- header?(opts[:country_header]),
           true <-
             Enum.all?([:confirm_page, :after_sign_in, :after_logout], &safe_path?(opts[&1])) do
        {:ok, Map.new(opts)}
      else
        _ -> {:error, :invalid_config}
      end
    end

    defp header?(nil), do: true

    defp header?(name) when is_binary(name) and byte_size(name) in 1..128,
      do: Regex.match?(~r/\A[a-z][a-z0-9-]*\z/, name)

    defp header?(_), do: false

    # Fixed paths, never user input. Restrict to an unescaped absolute path
    # without a query, fragment, dot segment or token (which contains dots).
    defp safe_path?(path) when is_binary(path) and byte_size(path) in 1..2048,
      do: Regex.match?(~r|\A/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*\z|, path)

    defp safe_path?(_), do: false
  end
end
