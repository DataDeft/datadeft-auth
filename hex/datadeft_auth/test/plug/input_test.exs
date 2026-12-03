defmodule DatadeftAuth.Plug.InputTest do
  use ExUnit.Case, async: true

  import Plug.Conn, only: [read_body: 1]
  import Plug.Test, only: [conn: 3]

  alias DatadeftAuth.Plug.Input

  @json "application/json"

  test "selects exactly one valid cookie and trims only whole pairs" do
    assert Input.cookie(cookie_conn(["other=ignored; \tproof=a=b \t"]), "proof") == {:ok, "a=b"}

    for fields <- [
          [],
          ["proof =value"],
          ["proof= value"],
          ["proof="],
          ["proof=ok; proof=ok"],
          ["proof=ok", "proof=ok"],
          ["proof=; proof=ok"]
        ] do
      assert Input.cookie(cookie_conn(fields), "proof") == {:error, :invalid_cookie}
    end
  end

  test "bounds cookie header count and total bytes, including unrelated fields" do
    cookie = "proof=ok"
    at_field_limit = [cookie | List.duplicate("other=1", 127)]
    at_byte_limit = [cookie, String.duplicate("a", 8192 - byte_size(cookie))]

    assert Input.cookie(cookie_conn(at_field_limit), "proof") == {:ok, "ok"}

    assert Input.cookie(cookie_conn(["other=1" | at_field_limit]), "proof") ==
             {:error, :invalid_cookie}

    assert Input.cookie(cookie_conn(at_byte_limit), "proof") == {:ok, "ok"}
    assert Input.cookie(cookie_conn(["a" | at_byte_limit]), "proof") == {:error, :invalid_cookie}
  end

  test "checks media type, parser state, and declared size in that order before reading" do
    request = conn(:post, "/", "{}")
    parsed = %{request | body_params: %{}, req_headers: [{"content-length", "9"}]}
    assert Input.bounded_body(parsed, [@json], 3) == {:error, :unsupported_media_type, parsed}

    headers = [{"content-type", @json} | parsed.req_headers]
    parsed = %{parsed | req_headers: headers}
    assert Input.bounded_body(parsed, [@json], 3) == {:error, :body_already_parsed, parsed}

    oversized = %{request | req_headers: headers}
    assert Input.bounded_body(oversized, [@json], 3) == {:error, :payload_too_large, oversized}
  end

  test "returns the updated connection from one bounded read, including oversized reads" do
    request = body_conn("abc")
    assert {:ok, "abc", next, @json} = Input.bounded_body(request, [@json], 3)
    assert {:ok, "", _} = read_body(next)

    assert {:error, :bad_request, _} = Input.bounded_body(body_conn(""), [@json], 3)

    assert {:error, :payload_too_large, next} = Input.bounded_body(body_conn("abcd"), [@json], 3)
    assert {:ok, "", _} = read_body(next)

    assert {:error, :payload_too_large, next} =
             Input.bounded_body(body_conn("abcdef"), [@json], 3)

    assert {:ok, "ef", _} = read_body(next)
  end

  defmodule FailingBodyAdapter do
    def read_req_body(_state, _opts), do: {:error, :timeout}
  end

  test "an adapter read error is a bad request on the original connection" do
    request = %{body_conn("abc") | adapter: {FailingBodyAdapter, nil}}
    assert Input.bounded_body(request, [@json], 3) == {:error, :bad_request, request}
  end

  defp cookie_conn(fields) do
    %{conn(:get, "/", nil) | req_headers: Enum.map(fields, &{"cookie", &1})}
  end

  defp body_conn(body) do
    %{conn(:post, "/", body) | req_headers: [{"content-type", @json}]}
  end
end
