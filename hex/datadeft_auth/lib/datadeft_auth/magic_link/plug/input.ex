if Code.ensure_loaded?(Plug.Conn) do
  defmodule DatadeftAuth.MagicLink.Plug.Input do
    @moduledoc false

    import Plug.Conn, only: [get_req_header: 2]
    alias DatadeftAuth.Plug.Input, as: Shared

    @json "application/json"
    @form "application/x-www-form-urlencoded"
    @max_body 4096
    @max_query 768

    def request_body(conn) do
      case Shared.bounded_body(conn, [@json], @max_body) do
        {:ok, body, conn, @json} -> decode_request(conn, body)
        {:error, _, _} = error -> error
      end
    end

    def confirmation_body(conn) do
      case Shared.bounded_body(conn, [@json, @form], @max_body) do
        {:ok, body, conn, type} -> decode_confirmation(conn, body, type)
        {:error, _, _} = error -> error
      end
    end

    defp decode_request(conn, body) do
      with {:ok, fields} <- Shared.json_fields(body),
           email = fields["email"],
           terms = fields["terms_accepted"],
           privacy = fields["privacy_accepted"],
           locale = fields["locale"],
           true <- is_binary(email) and is_boolean(terms) and is_boolean(privacy),
           true <- is_nil(locale) or is_binary(locale),
           true <-
             map_size(fields) == 3 or (map_size(fields) == 4 and Map.has_key?(fields, "locale")) do
        {:ok, {email, terms, privacy, locale}, conn}
      else
        _ -> {:error, :bad_request, conn}
      end
    end

    defp decode_confirmation(conn, body, type) do
      with {:ok, %{"confirmation" => nonce} = fields} <- confirmation_fields(body, type),
           true <- map_size(fields) == 1 and is_binary(nonce) do
        {:ok, nonce, conn}
      else
        _ -> {:error, :bad_request, conn}
      end
    end

    def token(<<"token=", value::binary>> = query)
        when byte_size(query) <= @max_query and byte_size(value) > 0 do
      if Regex.match?(~r/\A[\x00-\x7F]+\z/, value) and
           :binary.match(value, ["&", "%", "="]) == :nomatch,
         do: value,
         else: ""
    end

    def token(_), do: ""

    defdelegate same_origin_post?(conn, origin), to: Shared

    def same_origin_fetch?(conn),
      do: get_req_header(conn, "sec-fetch-site") == ["same-origin"]

    def country(_, nil), do: nil

    def country(conn, header) do
      case get_req_header(conn, header) do
        [<<a, b>> = code] when a in ?A..?Z and b in ?A..?Z -> code
        _ -> nil
      end
    end

    defdelegate cookie(conn, name), to: Shared
    defdelegate cookie_value?(value), to: Shared

    defp confirmation_fields(body, @json), do: Shared.json_fields(body)

    defp confirmation_fields(body, @form) do
      with [pair] <- :binary.split(body, "&", [:global, :trim_all]),
           [key, value] <- :binary.split(pair, "=") do
        {:ok, %{URI.decode_www_form(key) => URI.decode_www_form(value)}}
      else
        _ -> :error
      end
    rescue
      ArgumentError -> :error
    end
  end
end
