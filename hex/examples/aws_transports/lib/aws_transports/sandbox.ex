defmodule AwsTransports.Sandbox do
  @moduledoc false

  # Setup shared by the maintainer-only AWS smokes. Each smoke keeps its own
  # checks; this module only guards the sandbox and reports steps.

  alias DatadeftAuth.AWS.{Credentials, SES}
  alias DatadeftAuth.MagicLink.Core.{Email, Token}
  alias DatadeftAuth.MagicLink.Service.Mail

  @acknowledgement "isolated-sandbox-only"
  @resource_prefix ~r/\Add-auth-acceptance-[A-Za-z0-9_-]{1,64}\z/
  @credential_names ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]

  # Validate the settings from an environment map such as System.get_env().
  # Credentials stay out of application config; the provider re-checks them
  # on each signing call.
  def config(env) when is_map(env) do
    table = Map.get(env, "DD_AUTH_AWS_TABLE", "")
    secret = Map.get(env, "DD_AUTH_AWS_SECRET", "")
    credentials = Map.take(env, @credential_names)

    with @acknowledgement <- env["DD_AUTH_AWS_SANDBOX"],
         true <- Regex.match?(@resource_prefix, table) and Regex.match?(@resource_prefix, secret),
         {:ok, _} <- credentials(credentials),
         {:ok, sender} <- Email.normalize(Map.get(env, "DD_AUTH_AWS_FROM", "")),
         {:ok, inbox} <- Email.normalize(Map.get(env, "DD_AUTH_AWS_INBOX", "")) do
      {:ok,
       %{
         region: Map.get(env, "AWS_REGION", ""),
         table: table,
         secret: secret,
         sender: Email.value(sender),
         inbox: inbox,
         credentials: fn -> credentials(credentials) end
       }}
    else
      _ -> {:error, :configuration}
    end
  end

  # Require an STS session token: an empty token is invalid, so there is no
  # fallback to long-lived keys.
  defp credentials(env) do
    Credentials.new(
      env["AWS_ACCESS_KEY_ID"],
      env["AWS_SECRET_ACCESS_KEY"],
      Map.get(env, "AWS_SESSION_TOKEN", "")
    )
  end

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
  rescue
    _ -> :error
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
