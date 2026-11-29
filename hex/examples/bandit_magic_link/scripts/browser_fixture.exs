# Test-only setup. The standalone application is deliberately not started.
Code.require_file("../../../datadeft_auth/test/support/local_dynamo.ex", __DIR__)

defmodule BrowserFixture do
  alias BanditMagicLink.{Mailbox, Router}
  alias DatadeftAuth.AWS.{AuthSecrets, DynamoDB}
  alias DatadeftAuth.MagicLink.Plug, as: Web
  alias DatadeftAuth.MagicLink.Service.{Flow, Request, Session}
  alias DatadeftAuth.PoW
  alias DatadeftAuth.Test.LocalDynamo

  def run do
    origin = System.fetch_env!("DD_BROWSER_ORIGIN")
    %URI{scheme: "http", host: "127.0.0.1", port: port, path: nil} = URI.parse(origin)
    Enum.each([:inets, :ssl, :aws_signature, :bandit], &Application.ensure_all_started/1)
    {:ok, client} = LocalDynamo.signed(System.fetch_env!("DYNAMODB_LOCAL_ENDPOINT"))
    {:ok, keys} = AuthSecrets.from_json(File.read!(System.fetch_env!("DD_BROWSER_ACTIVE")))

    {:ok, store} =
      DynamoDB.new(System.fetch_env!("DD_BROWSER_TABLE"), keys.storage_hmac_key, client)

    repo = {DynamoDB, store}
    clock = fn -> {:ok, System.system_time(:second)} end
    mailbox = %Mailbox{dir: System.fetch_env!("DD_BROWSER_TMP"), origin: origin}
    io = %{repository: repo, limiter: repo, outbox: {Mailbox, mailbox}, clock: clock}
    versions = {"example-terms-v1", "example-privacy-v1"}

    {:ok, request} = Request.new(keys.lookup_hmac_key, versions, io)

    {:ok, flow} =
      Flow.new(keys.lookup_hmac_key, {keys.confirm_keyring, keys.session_keyring}, versions, io)

    {:ok, sessions} = Session.new(keys.session_keyring, repo, clock)
    {:ok, web} = Web.new(origin, request, flow, sessions, insecure_local: true)
    {:ok, policy} = PoW.Policy.new(2, 4)

    {:ok, pow} =
      PoW.Plug.new(origin, keys.pow_challenge_secret, policy, keys.pow_proof_keyring, repo,
        insecure_local: true
      )

    config = %{magic_link: web, pow: pow, origin: origin}

    {:ok, server} =
      Bandit.start_link(
        plug: {Router, {config, port}},
        scheme: :http,
        ip: {127, 0, 0, 1},
        port: 0,
        startup_log: false
      )

    {:ok, {{127, 0, 0, 1}, listen_port}} = ThousandIsland.listener_info(server)
    IO.puts("ready #{listen_port}")
    Process.sleep(:infinity)
  end
end

BrowserFixture.run()
