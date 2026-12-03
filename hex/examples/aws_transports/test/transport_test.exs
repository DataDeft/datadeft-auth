defmodule AwsTransports.TransportTest do
  use ExUnit.Case, async: false

  alias AwsTransports.{TLSFixture, Transport}
  alias DatadeftAuth.AWS.HTTPS

  @headers [{"content-type", "application/json"}]

  test "Finch reuses TLS but never replays a POST or follows a redirect" do
    {port, certs, close} = TLSFixture.start(self())
    on_exit(close)
    start_supervised!(Transport.finch_child(TestFinch, certs))

    assert {:ok, _} =
             Transport.client(
               {:finch, TestFinch},
               "eu-central-1",
               AwsTransports.UnusedCredentials
             )

    post = &Transport.finch_post(TestFinch, url(port, &1), @headers, "{}")
    first = assert_connection_and_no_replay(post, true)

    assert {:ok, 200, _, "{}"} = post.("/after-drop")
    assert_received {:received_post, "/after-drop", reconnected, "{}"}
    refute reconnected == first

    assert {:error, :unavailable} =
             Transport.finch_post(TestFinch, ip_url(port), @headers, "{}")

    refute_received {:received_post, "/hostname-mismatch", _, _}
  end

  test "built-in httpc uses one connection per request and does not replay on supported OTP" do
    if HTTPS.supported?() do
      {port, certs, close} = TLSFixture.start(self())
      on_exit(close)
      install_test_ca(certs)
      assert {:ok, _} = Transport.client(:httpc, "eu-central-1", AwsTransports.UnusedCredentials)
      assert_connection_and_no_replay(&HTTPS.post(url(port, &1), @headers, "{}"), false)
      assert {:error, :unavailable} = HTTPS.post(ip_url(port), @headers, "{}")
      refute_received {:received_post, "/hostname-mismatch", _, _}
    else
      assert {:error, :invalid_config} =
               Transport.client(:httpc, "eu-central-1", AwsTransports.UnusedCredentials)
    end
  end

  defp assert_connection_and_no_replay(post, reused?) do
    assert {:ok, 200, _, "{}"} = post.("/one")
    assert_received {:received_post, "/one", first, "{}"}
    assert {:ok, 200, _, "{}"} = post.("/two")
    assert_received {:received_post, "/two", second, "{}"}
    assert first == second == reused?

    assert {:ok, 503, _, "{}"} = post.("/retry")
    assert_received {:received_post, "/retry", _, "{}"}
    assert {:ok, 307, _, "{}"} = post.("/redirect")
    assert_received {:received_post, "/redirect", _, "{}"}
    assert {:error, :unavailable} = post.("/drop")
    assert_received {:received_post, "/drop", _, "{}"}
    refute_receive {:received_post, _, _, _}, 1_100
    first
  end

  defp install_test_ca(certs) do
    path = Path.join(System.tmp_dir!(), "dd-auth-test-ca-#{System.unique_integer([:positive])}")
    pem = :public_key.pem_encode(Enum.map(certs, &{:Certificate, &1, :not_encrypted}))
    File.write!(path, pem, [:exclusive])

    on_exit(fn ->
      File.rm(path)
      :public_key.cacerts_clear()
    end)

    :public_key.cacerts_clear()
    :ok = :public_key.cacerts_load(String.to_charlist(path))
  end

  defp url(port, path), do: "https://localhost:#{port}#{path}"
  defp ip_url(port), do: "https://127.0.0.1:#{port}/hostname-mismatch"
end
