defmodule AwsTransports.Sandbox do
  @moduledoc false

  # Setup shared by the maintainer-only AWS smokes. Each smoke keeps its own
  # checks; this module only guards the sandbox and reports steps.

  alias DatadeftAuth.AWS.{CredentialSource, SES}
  alias DatadeftAuth.MagicLink.Core.{Email, Token}
  alias DatadeftAuth.MagicLink.Service.Mail

  @acknowledgement "isolated-sandbox-only"
  @resource_prefix ~r/\Add-auth-acceptance-[A-Za-z0-9_-]{1,64}\z/
  @credentials AwsTransports.Credentials

  # Validate the settings from an environment map such as System.get_env() and
  # the credential arguments. Credentials come only from a CredentialSource:
  # The caller selects exactly one source. It starts with --live, so
  # preflight makes no AWS request.
  def config(env, credential_args) when is_map(env) do
    table = Map.get(env, "DD_AUTH_AWS_TABLE", "")
    secret = Map.get(env, "DD_AUTH_AWS_SECRET", "")

    with @acknowledgement <- env["DD_AUTH_AWS_SANDBOX"],
         true <- Regex.match?(@resource_prefix, table) and Regex.match?(@resource_prefix, secret),
         {:ok, source} <- credential_source(credential_args),
         {:ok, sender} <- Email.normalize(Map.get(env, "DD_AUTH_AWS_FROM", "")),
         {:ok, inbox} <- Email.normalize(Map.get(env, "DD_AUTH_AWS_INBOX", "")) do
      {:ok,
       %{
         region: Map.get(env, "AWS_REGION", ""),
         table: table,
         secret: secret,
         sender: Email.value(sender),
         inbox: inbox,
         source: source,
         credentials: @credentials
       }}
    else
      _ -> {:error, :configuration}
    end
  end

  defp credential_source(["--ecs-task-role"]), do: {:ok, :ecs_task_role}
  defp credential_source(["--ec2-instance-profile"]), do: {:ok, :ec2_instance_profile}

  defp credential_source(["--sso-profile", name]) when is_binary(name) and name != "",
    do: {:ok, {:sso_profile, name}}

  defp credential_source(_), do: {:error, :configuration}

  # Start the source and wait for its first credentials, as one step. The
  # `:credentials` seam replaces the source start in tests.
  def start_credentials(config, seams) do
    start = Keyword.get(seams, :credentials, &start_source/1)

    step("temporary credentials from the configured source", fn ->
      with {:ok, _} <- start.(config),
           {:ok, _} <- CredentialSource.fetch(config.credentials) do
        :ok
      end
    end)
  end

  defp start_source(config),
    do: CredentialSource.start_link(name: config.credentials, source: config.source)

  def run_id, do: Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)

  # Only the configured inbox renders, and the message never carries the link.
  def renderer(inbox, subject, text) do
    fn
      %Mail{email: ^inbox} ->
        {:ok, %SES.Rendered{to: Email.value(inbox), subject: subject, text: text}}

      _ ->
        {:error, :internal}
    end
  end

  # Mail's token is required for the typed outbox interface. The renderer
  # omits it; there is no persisted auth challenge behind this email.
  def send_test_mail(outbox, inbox, now) do
    with {:ok, token} <- Token.generate(fn size -> {:ok, :crypto.strong_rand_bytes(size)} end) do
      SES.enqueue_magic_link(outbox, %Mail{
        email: inbox,
        token: token,
        expires_at_unix: now + 600,
        locale: "en"
      })
    end
  end

  def preflight do
    IO.puts("Preflight only: no AWS requests made.")
  end

  # Only `:ok` and `{:ok, value}` pass. Any other result, raise, throw or exit
  # fails. Output is the label alone, never a reason or value.
  def step(label, fun) do
    case attempt(fun) do
      {:ok, value} ->
        IO.puts("PASS: " <> label)
        {:ok, value}

      :ok ->
        IO.puts("PASS: " <> label)
        {:ok, :ok}

      _ ->
        fail(label)
    end
  end

  defp attempt(fun) do
    fun.()
  catch
    _, _ -> :error
  end

  def fail(label) do
    IO.puts(:stderr, "FAIL: " <> label)
    {:error, label}
  end

  # The scripts exit non-zero unless every step passed.
  def finish(:ok), do: :ok
  def finish(_), do: System.halt(1)
end
