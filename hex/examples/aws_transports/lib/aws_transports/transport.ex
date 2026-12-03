defmodule AwsTransports.Transport do
  @moduledoc false

  alias DatadeftAuth.AWS.Client

  @max_response_bytes 25 * 1024 * 1024

  # The application owns this child, not DatadeftAuth.AWS.Client. Finch lazily
  # maintains a separate pool for each regional AWS origin.
  def finch_child(name, cacerts \\ :public_key.cacerts_get()) do
    {Finch,
     name: name,
     pools: %{
       default: [
         protocols: [:http1],
         count: 1,
         size: 4,
         conn_max_idle_time: 60_000,
         conn_opts: [
           transport_opts: [timeout: 2_000, verify: :verify_peer, cacerts: cacerts]
         ]
       ]
     }}
  end

  # `credentials` names the app's running DatadeftAuth.AWS.CredentialSource.
  def client(:httpc, region, credentials), do: Client.new(region, credentials)

  def client({:finch, name}, region, credentials) do
    Client.new(region, credentials, transport: &finch_post(name, &1, &2, &3))
  end

  # Keep the URL, signed headers and body intact. Do not follow redirects,
  # interpret AWS errors or replay POSTs. One call makes at most one request.
  def finch_post(name, "https://" <> _ = url, headers, body) do
    request = Finch.build(:post, url, headers, body)

    case Finch.stream_while(request, name, {nil, [], [], 0}, &collect/2,
           pool_timeout: 250,
           receive_timeout: 2_000,
           request_timeout: 7_000
         ) do
      {:ok, {status, headers, chunks, _}} when is_integer(status) ->
        {:ok, status, headers, IO.iodata_to_binary(Enum.reverse(chunks))}

      _ ->
        {:error, :unavailable}
    end
  rescue
    # Finch can raise when it cannot check out a connection before the deadline.
    _ -> {:error, :unavailable}
  catch
    :exit, _ -> {:error, :unavailable}
  end

  def finch_post(_, _, _, _), do: {:error, :unavailable}

  defp collect({:status, status}, {_, headers, chunks, size}),
    do: {:cont, {status, headers, chunks, size}}

  defp collect({:headers, headers}, {status, _, chunks, size}),
    do: {:cont, {status, headers, chunks, size}}

  defp collect({:data, chunk}, {status, headers, chunks, size}) do
    size = size + byte_size(chunk)

    if size <= @max_response_bytes,
      do: {:cont, {status, headers, [chunk | chunks], size}},
      else: {:halt, :response_too_large}
  end

  defp collect({:trailers, _}, acc), do: {:cont, acc}
end
