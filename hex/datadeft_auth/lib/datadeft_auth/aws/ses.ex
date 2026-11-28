defmodule DatadeftAuth.AWS.SES do
  @moduledoc """
  SES v2 magic-link outbox. The application chooses the destination and
  renders its locale-aware subject and content from the injected mail value.
  Sender and Reply-To are deployment configuration, never request parameters.
  Use `{DatadeftAuth.AWS.SES, outbox}` as the service's outbox.
  """
  alias DatadeftAuth.AWS.Client
  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.Mail

  @enforce_keys [:client, :from, :render, :reply_to]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{}

  defmodule Rendered do
    @moduledoc "Application-rendered message. Content can include a bearer URL; do not log it."
    @enforce_keys [:to, :subject, :text]
    defstruct [:to, :subject, :text, :html]
    @type t :: %__MODULE__{to: binary(), subject: binary(), text: binary(), html: binary() | nil}
  end

  @spec new(Client.t(), binary(), (Mail.t() -> {:ok, Rendered.t()} | {:error, atom()}), keyword()) ::
          {:ok, t()} | {:error, :invalid_config}
  def new(client, from, render, opts \\ [])

  def new(%Client{} = client, from, render, opts)
      when is_binary(from) and byte_size(from) in 1..320 and is_function(render, 1) do
    with true <- String.valid?(from) and not Regex.match?(~r/[\x00-\x1f\x7f]/, from),
         true <- Keyword.keyword?(opts),
         {:ok, opts} <- Keyword.validate(opts, reply_to: []),
         {:ok, reply_to} <- normalize_reply_to(opts[:reply_to]) do
      {:ok, %__MODULE__{client: client, from: from, render: render, reply_to: reply_to}}
    else
      _ -> {:error, :invalid_config}
    end
  end

  def new(_, _, _, _), do: {:error, :invalid_config}

  @doc "Render and send once, without logging or retrying an ambiguous delivery."
  @spec enqueue_magic_link(t(), Mail.t()) :: :ok | {:error, :internal | :unavailable}
  def enqueue_magic_link(%__MODULE__{} = outbox, %Mail{} = email) do
    with {:ok, %Rendered{} = rendered} <- outbox.render.(email),
         {:ok, payload} <- payload(outbox, rendered) do
      case Client.post(outbox.client, :ses, nil, payload) do
        {:ok, 200, _, body} -> accepted(body)
        _ -> {:error, :unavailable}
      end
    else
      {:error, :unavailable} -> {:error, :unavailable}
      _ -> {:error, :internal}
    end
  rescue
    _ -> {:error, :internal}
  catch
    _, _ -> {:error, :internal}
  end

  def enqueue_magic_link(_, _), do: {:error, :internal}

  defp payload(outbox, %Rendered{to: to, subject: subject, text: text, html: html})
       when is_binary(to) and is_binary(subject) and is_binary(text) and
              (is_binary(html) or is_nil(html)) do
    body = %{"Text" => content(text)}
    body = if is_nil(html), do: body, else: Map.put(body, "Html", content(html))

    sent = %{
      "FromEmailAddress" => outbox.from,
      "Destination" => %{"ToAddresses" => [to]},
      "Content" => %{"Simple" => %{"Subject" => content(subject), "Body" => body}}
    }

    {:ok,
     if(outbox.reply_to == [], do: sent, else: Map.put(sent, "ReplyToAddresses", outbox.reply_to))}
  end

  defp payload(_, _), do: {:error, :internal}
  defp content(text), do: %{"Data" => text, "Charset" => "UTF-8"}

  defp accepted(body) do
    case Client.decode_map(body) do
      {:ok, %{"MessageId" => id}} when is_binary(id) and byte_size(id) > 0 -> :ok
      _ -> {:error, :unavailable}
    end
  end

  defp normalize_reply_to(values) when is_list(values) and length(values) <= 4 do
    values
    |> Enum.reduce_while({:ok, []}, fn address, {:ok, acc} ->
      case Email.normalize(address) do
        {:ok, email} -> {:cont, {:ok, [Email.value(email) | acc]}}
        _ -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, addresses} -> {:ok, Enum.reverse(addresses)}
      :error -> :error
    end
  end

  defp normalize_reply_to(_), do: :error
end

defimpl Inspect, for: DatadeftAuth.AWS.SES do
  def inspect(_, _), do: "#DatadeftAuth.AWS.SES<redacted>"
end

defimpl Inspect, for: DatadeftAuth.AWS.SES.Rendered do
  def inspect(_, _), do: "#DatadeftAuth.AWS.SES.Rendered<redacted>"
end
