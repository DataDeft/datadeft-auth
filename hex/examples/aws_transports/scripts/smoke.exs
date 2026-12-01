defmodule AwsTransports.Smoke do
  alias AwsTransports.{Stack, Transport}
  alias DatadeftAuth.AWS.{Credentials, SES}
  alias DatadeftAuth.MagicLink.Core.Email

  @resource_prefix ~r/\Add-auth-acceptance-[A-Za-z0-9_-]{1,64}\z/
  @finch AwsTransports.Finch

  def run([mode, flag]) when mode in ["httpc", "finch"] and flag in ["--preflight", "--live"] do
    mode = if mode == "httpc", do: :httpc, else: {:finch, @finch}
    config = step("validate isolated sandbox inputs", &configuration/0)
    client = step("start signed client", fn -> start_client(mode, config.region) end)

    if flag == "--live" do
      live(client, config)
    else
      IO.puts("Preflight only: no AWS requests made.")
    end
  end

  def run(_), do: fail("use httpc or finch followed by --preflight or --live")

  defp configuration do
    table = System.get_env("DD_AUTH_AWS_TABLE", "")
    secret = System.get_env("DD_AUTH_AWS_SECRET", "")

    with "isolated-sandbox-only" <- System.get_env("DD_AUTH_AWS_SANDBOX"),
         true <- Regex.match?(@resource_prefix, table) and Regex.match?(@resource_prefix, secret),
         {:ok, _} <- credentials(),
         {:ok, sender} <- Email.normalize(System.get_env("DD_AUTH_AWS_FROM", "")),
         {:ok, inbox} <- Email.normalize(System.get_env("DD_AUTH_AWS_INBOX", "")) do
      {:ok,
       %{
         region: System.get_env("AWS_REGION", ""),
         table: table,
         secret: secret,
         sender: Email.value(sender),
         inbox: inbox
       }}
    end
  end

  defp start_client({:finch, @finch} = mode, region) do
    with {:ok, _} <-
           Supervisor.start_link([Transport.finch_child(@finch)], strategy: :one_for_one) do
      Transport.client(mode, region, &credentials/0)
    end
  end

  defp start_client(:httpc, region), do: Transport.client(:httpc, region, &credentials/0)

  defp credentials do
    Credentials.new(
      System.get_env("AWS_ACCESS_KEY_ID"),
      System.get_env("AWS_SECRET_ACCESS_KEY"),
      System.get_env("AWS_SESSION_TOKEN", "")
    )
  end

  defp live(client, config) do
    run_id = Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    subject = "Datadeft auth transport smoke " <> run_id
    now = System.system_time(:second)

    stack =
      step("load Secrets Manager keys and configure auth repository and outbox", fn ->
        Stack.load(
          client,
          config.secret,
          config.table,
          config.sender,
          render(config.inbox, subject)
        )
      end)

    step("DynamoDB synthetic counter and consistent read", fn ->
      Stack.counter(stack, run_id, now)
    end)

    step("SES accepted one synthetic message", fn ->
      Stack.send_test_mail(stack, config.inbox, now)
    end)

    IO.puts("Check the controlled inbox for subject: " <> subject)
  end

  defp render(inbox, subject) do
    fn
      %{email: ^inbox} ->
        {:ok,
         %SES.Rendered{
           to: Email.value(inbox),
           subject: subject,
           text: "Synthetic transport smoke. This message contains no authentication link."
         }}

      _ ->
        {:error, :internal}
    end
  end

  defp step(label, fun) do
    case fun.() do
      {:ok, value} ->
        IO.puts("PASS: " <> label)
        value

      :ok ->
        IO.puts("PASS: " <> label)

      _ ->
        fail(label)
    end
  rescue
    _ -> fail(label)
  catch
    _, _ -> fail(label)
  end

  defp fail(label) do
    IO.puts(:stderr, "FAIL: " <> label)
    System.halt(1)
  end
end

AwsTransports.Smoke.run(System.argv())
