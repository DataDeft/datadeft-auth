defmodule DatadeftAuth.AWS.CredentialSource.HTTPTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.CredentialSource.HTTP
  alias DatadeftAuth.AWS.HTTPS

  test "an SSO refresh POST is sent only when inets can disable Retry-After replay" do
    {:ok, _} = Application.ensure_all_started(:inets)

    {:ok, listener} =
      :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}, packet: :http_bin])

    try do
      {:ok, port} = :inet.port(listener)
      url = "http://127.0.0.1:#{port}/token"

      if HTTPS.supported?() do
        server = Task.async(fn -> serve_retry_after(listener) end)
        assert {:ok, 503, _, ""} = HTTP.request(:post, url, [], "", 2_000)
        assert :ok = Task.await(server)
      else
        assert {:error, :replay_unsafe} = HTTP.request(:post, url, [], "", 250)
        assert {:error, :timeout} = :gen_tcp.accept(listener, 100)
      end
    after
      :gen_tcp.close(listener)
    end
  end

  defp serve_retry_after(listener) do
    {:ok, socket} = :gen_tcp.accept(listener, 2_000)

    assert {:ok, {:http_request, :POST, {:abs_path, "/token"}, _}} =
             :gen_tcp.recv(socket, 0, 1_000)

    read_headers(socket)

    :ok =
      :gen_tcp.send(
        socket,
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
      )

    :ok = :gen_tcp.close(socket)
    assert {:error, :timeout} = :gen_tcp.accept(listener, 1_250)
    :ok
  end

  defp read_headers(socket) do
    case :gen_tcp.recv(socket, 0, 1_000) do
      {:ok, :http_eoh} -> :ok
      {:ok, {:http_header, _, _, _, _}} -> read_headers(socket)
    end
  end
end
