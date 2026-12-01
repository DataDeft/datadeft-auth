defmodule AwsTransports.TransportSmoke do
  @moduledoc false

  # Live transport smoke: the app-style Stack over built-in httpc or Finch. The
  # `:client` and `:credentials` seams are for tests only.

  alias AwsTransports.{Sandbox, Stack, Transport}

  @finch AwsTransports.Finch

  def run(args, env, seams \\ [])

  def run([mode, flag | credential_args], env, seams)
      when mode in ["httpc", "finch"] and flag in ["--preflight", "--live"] do
    mode = if mode == "httpc", do: :httpc, else: {:finch, @finch}
    client = Keyword.get(seams, :client, &start_client/3)

    with {:ok, config} <-
           Sandbox.step("validate isolated sandbox inputs", fn ->
             Sandbox.config(env, credential_args)
           end),
         {:ok, aws} <-
           Sandbox.step("start signed client", fn ->
             client.(mode, config.region, config.credentials)
           end) do
      if flag == "--live", do: live(aws, config, seams), else: Sandbox.preflight()
    end
  end

  def run(_, _, _),
    do:
      Sandbox.fail(
        "use httpc or finch, --preflight or --live, then --sso-profile NAME or --instance-role"
      )

  defp start_client({:finch, name} = mode, region, credentials) do
    with {:ok, _} <-
           Supervisor.start_link([Transport.finch_child(name)], strategy: :one_for_one) do
      Transport.client(mode, region, credentials)
    end
  end

  defp start_client(:httpc, region, credentials),
    do: Transport.client(:httpc, region, credentials)

  defp live(client, config, seams) do
    run_id = Sandbox.run_id()
    subject = "Datadeft auth transport smoke " <> run_id
    text = "Synthetic transport smoke. This message contains no authentication link."
    now = System.system_time(:second)

    with {:ok, _} <-
           Sandbox.step("temporary credentials from the configured source", fn ->
             Sandbox.start_credentials(config, seams)
           end),
         {:ok, stack} <-
           Sandbox.step(
             "load Secrets Manager keys and configure auth repository and outbox",
             fn ->
               Stack.load(
                 client,
                 config.secret,
                 config.table,
                 config.sender,
                 Sandbox.renderer(config.inbox, subject, text)
               )
             end
           ),
         {:ok, _} <-
           Sandbox.step("DynamoDB synthetic counter and consistent read", fn ->
             Stack.counter(stack, run_id, now)
           end),
         {:ok, _} <-
           Sandbox.step("SES accepted one synthetic message", fn ->
             Sandbox.send_test_mail(stack.outbox, config.inbox, now)
           end) do
      IO.puts("Check the controlled inbox for subject: " <> subject)
    end
  end
end
