defmodule AwsTransports.TLSFixture do
  @moduledoc false

  # Loopback only. Keys exist in memory and are never used by a live client.
  def start(owner) do
    config =
      :public_key.pkix_test_data(%{
        root: [digest: :sha256, key: {:rsa, 2048, 65_537}],
        peer: [
          digest: :sha256,
          key: {:rsa, 2048, 65_537},
          extensions: [{:Extension, {2, 5, 29, 17}, false, [dNSName: ~c"localhost"]}]
        ]
      })

    certs = Keyword.fetch!(config, :cacerts)

    {:ok, listener} =
      :ssl.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}] ++ config)

    {:ok, {_, port}} = :ssl.sockname(listener)
    acceptor = spawn_link(fn -> accept(listener, owner) end)
    :ok = :ssl.controlling_process(listener, acceptor)
    {port, certs, fn -> :ssl.close(listener) end}
  end

  defp accept(listener, owner) do
    case :ssl.transport_accept(listener) do
      {:ok, connection} ->
        worker = spawn_link(fn -> receive do: ({:socket, socket} -> handshake(socket, owner)) end)
        :ok = :ssl.controlling_process(connection, worker)
        send(worker, {:socket, connection})
        accept(listener, owner)

      {:error, :closed} ->
        :ok
    end
  end

  defp handshake(socket, owner) do
    case :ssl.handshake(socket, 2_000) do
      {:ok, socket} -> serve(socket, owner, make_ref())
      {:error, _} -> :ok
    end

    :ssl.close(socket)
  end

  defp serve(socket, owner, id) do
    :ok = :ssl.setopts(socket, packet: :http_bin)

    with {:ok, {:http_request, :POST, {:abs_path, path}, {1, 1}}} <- :ssl.recv(socket, 0, 3_000),
         {:ok, length} <- headers(socket, nil),
         :ok <- :ssl.setopts(socket, packet: :raw),
         {:ok, body} <- :ssl.recv(socket, length, 2_000) do
      send(owner, {:received_post, path, id, body})

      case response(path) do
        :close ->
          :ok

        reply ->
          case :ssl.send(socket, reply) do
            :ok -> serve(socket, owner, id)
            {:error, :closed} -> :ok
          end
      end
    else
      {:error, :closed} -> :ok
      {:error, :timeout} -> :ok
    end
  end

  defp headers(socket, length) do
    case :ssl.recv(socket, 0, 2_000) do
      {:ok, {:http_header, _, :"Content-Length", _, value}} ->
        headers(socket, String.to_integer(value))

      {:ok, {:http_header, _, _, _, _}} ->
        headers(socket, length)

      {:ok, :http_eoh} when is_integer(length) and length in 1..4096 ->
        {:ok, length}

      {:error, _} = error ->
        error
    end
  end

  defp response("/drop"), do: :close

  defp response("/retry") do
    "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 2\r\n\r\n{}"
  end

  defp response("/redirect") do
    "HTTP/1.1 307 Temporary Redirect\r\nLocation: /redirected\r\nContent-Length: 2\r\n\r\n{}"
  end

  defp response("/at-cap"), do: padded_response(25 * 1024 * 1024)
  defp response("/over-cap"), do: padded_response(25 * 1024 * 1024 + 1)
  defp response(_), do: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"

  defp padded_response(size),
    do: ["HTTP/1.1 200 OK\r\nContent-Length: #{size}\r\n\r\n", :binary.copy(" ", size - 2), "{}"]
end
