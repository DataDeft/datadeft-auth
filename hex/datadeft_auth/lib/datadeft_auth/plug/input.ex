if Code.ensure_loaded?(Plug.Conn) do
  defmodule DatadeftAuth.Plug.Input do
    @moduledoc false
    import Plug.Conn, only: [get_req_header: 2, read_body: 2]

    @max_cookie_fields 128
    @max_cookie_bytes 8192
    @max_cookie_value 4096
    @cookie_octets ~r/\A[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+\z/

    def same_origin_post?(%{method: "POST"} = conn, origin) do
      get_req_header(conn, "origin") == [origin] and
        get_req_header(conn, "sec-fetch-site") in [[], ["same-origin"]]
    end

    def same_origin_post?(_, _), do: false

    def cookie(conn, name) do
      fields = get_req_header(conn, "cookie")

      if cookie_headers_within_limits?(fields) do
        pairs = Enum.flat_map(fields, &:binary.split(&1, ";", [:global]))
        find_unique_cookie(pairs, name, nil)
      else
        {:error, :invalid_cookie}
      end
    end

    def cookie_value?(value) when is_binary(value) and byte_size(value) in 1..@max_cookie_value,
      do: Regex.match?(@cookie_octets, value)

    def cookie_value?(_), do: false

    defp cookie_headers_within_limits?(fields) do
      length(fields) <= @max_cookie_fields and
        Enum.reduce(fields, 0, fn field, bytes -> bytes + byte_size(field) end) <=
          @max_cookie_bytes
    end

    defp find_unique_cookie([], _, nil), do: {:error, :invalid_cookie}
    defp find_unique_cookie([], _, value), do: {:ok, value}

    defp find_unique_cookie([pair | rest], name, selected) do
      # Rust trims SP and HTAB on the whole pair but not on either side of '='.
      pair = trim_ows(pair)

      case :binary.split(pair, "=") do
        [^name, value] when is_nil(selected) ->
          if cookie_value?(value) do
            find_unique_cookie(rest, name, value)
          else
            {:error, :invalid_cookie}
          end

        [^name, _] ->
          {:error, :invalid_cookie}

        _ ->
          find_unique_cookie(rest, name, selected)
      end
    end

    defp trim_ows(<<c, rest::binary>>) when c in [?\s, ?\t], do: trim_ows(rest)
    defp trim_ows(pair), do: trim_trailing_ows(pair, byte_size(pair))

    defp trim_trailing_ows(pair, n) when n > 0 and binary_part(pair, n - 1, 1) in [" ", "\t"],
      do: trim_trailing_ows(pair, n - 1)

    defp trim_trailing_ows(pair, n), do: binary_part(pair, 0, n)

    # Check the media type first: a parser fills an empty map for a request
    # without one, and that is the client's shape error, not a mount error.
    def bounded_body(conn, allowed, cap) do
      with {:ok, mime} <- content_type(conn, allowed),
           :ok <- require_unparsed_body(conn),
           :ok <- content_length(conn, cap) do
        read_bounded_body(conn, mime, cap)
      else
        {:error, reason} -> {:error, reason, conn}
      end
    end

    defp read_bounded_body(conn, mime, cap) do
      # Read one extra byte to distinguish a full-sized body from an oversized one.
      read_limit = cap + 1

      case read_body(conn, length: read_limit, read_length: read_limit, read_timeout: 5_000) do
        {:ok, body, next} when byte_size(body) in 1..cap//1 -> {:ok, body, next, mime}
        {:ok, "", next} -> {:error, :bad_request, next}
        {status, _, next} when status in [:ok, :more] -> {:error, :payload_too_large, next}
        {:error, _} -> {:error, :bad_request, conn}
      end
    end

    # Never use a pre-parsed map: the original size and duplicate fields are lost.
    defp require_unparsed_body(%{body_params: %Plug.Conn.Unfetched{aspect: :body_params}}),
      do: :ok

    defp require_unparsed_body(_), do: {:error, :body_already_parsed}

    defp content_type(conn, allowed) do
      case get_req_header(conn, "content-type") do
        [type] ->
          [mime | _] = :binary.split(type, ";")
          mime = mime |> String.trim() |> String.downcase(:ascii)

          if mime in allowed,
            do: {:ok, mime},
            else: {:error, :unsupported_media_type}

        _ ->
          {:error, :unsupported_media_type}
      end
    end

    defp content_length(conn, cap) do
      case get_req_header(conn, "content-length") do
        [] ->
          :ok

        [value] when byte_size(value) <= 20 ->
          case Integer.parse(value) do
            {size, ""} when size in 0..cap//1 -> :ok
            {size, ""} when size > cap -> {:error, :payload_too_large}
            _ -> {:error, :bad_request}
          end

        _ ->
          {:error, :bad_request}
      end
    end

    def json_fields(body) do
      case Jason.decode(body, objects: :ordered_objects) do
        {:ok, %Jason.OrderedObject{values: pairs}} ->
          fields = Map.new(pairs)
          if map_size(fields) == length(pairs), do: {:ok, fields}, else: :error

        _ ->
          :error
      end
    end
  end
end
