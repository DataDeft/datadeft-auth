defmodule DatadeftAuth.AWS.SESTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.{Client, Credentials, SES}
  alias DatadeftAuth.AWS.SES.Rendered
  alias DatadeftAuth.MagicLink.Core.{Email, Token}
  alias DatadeftAuth.MagicLink.Service.Mail

  test "the SES v2 payload uses the injected renderer and configuration-only reply-to" do
    transport = fn url, headers, body ->
      send(self(), {:wire, url, Map.new(headers), Jason.decode!(body)})
      {:ok, 200, [], ~s({"MessageId":"synthetic"})}
    end

    email = mail()

    renderer = fn ^email ->
      {:ok,
       %Rendered{
         to: "alice@example.test",
         subject: "Sign in",
         text: "Synthetic text",
         html: "<p>Synthetic HTML</p>"
       }}
    end

    assert {:ok, outbox} =
             SES.new(client(transport), "signin@example.test", renderer,
               reply_to: [" Support@EXAMPLE.TEST "]
             )

    assert :ok = SES.enqueue_magic_link(outbox, email)

    assert_received {:wire, "https://email.eu-central-1.amazonaws.com/v2/email/outbound-emails",
                     headers, sent}

    assert headers["content-type"] == "application/json"
    assert headers["authorization"] =~ "/eu-central-1/ses/aws4_request"
    refute Map.has_key?(headers, "x-amz-target")

    assert sent == %{
             "FromEmailAddress" => "signin@example.test",
             "ReplyToAddresses" => ["support@example.test"],
             "Destination" => %{"ToAddresses" => ["alice@example.test"]},
             "Content" => %{
               "Simple" => %{
                 "Subject" => %{"Data" => "Sign in", "Charset" => "UTF-8"},
                 "Body" => %{
                   "Text" => %{"Data" => "Synthetic text", "Charset" => "UTF-8"},
                   "Html" => %{"Data" => "<p>Synthetic HTML</p>", "Charset" => "UTF-8"}
                 }
               }
             }
           }

    assert inspect(outbox) =~ "redacted"
    refute inspect(outbox) =~ "signin@example.test"
  end

  test "plain text sends no optional HTML or reply-to; SES errors are scrubbed" do
    transport = fn _, _, body ->
      send(self(), {:ses, Jason.decode!(body)})
      {:ok, 400, [{"x-amzn-errortype", "MessageRejected"}], ~s({"message":"not safe to expose"})}
    end

    renderer = fn _ ->
      {:ok, %Rendered{to: "alice@example.test", subject: "Sign in", text: "Synthetic"}}
    end

    assert {:ok, outbox} = SES.new(client(transport), "signin@example.test", renderer)
    assert {:error, :unavailable} = SES.enqueue_magic_link(outbox, mail())
    assert_received {:ses, payload}
    refute Map.has_key?(payload, "ReplyToAddresses")
    refute Map.has_key?(get_in(payload, ["Content", "Simple", "Body"]), "Html")

    for bad <- [["not an address"], List.duplicate("support@example.test", 5)] do
      assert {:error, :invalid_config} =
               SES.new(client(transport), "signin@example.test", renderer, reply_to: bad)
    end

    {:ok, broken} =
      SES.new(client(transport), "signin@example.test", fn _ -> raise "render fault" end)

    assert {:error, :internal} = SES.enqueue_magic_link(broken, mail())
    refute_received {:ses, _}
  end

  defp mail do
    {:ok, email} = Email.normalize("alice@example.test")

    {:ok, token} =
      Token.parse("mlv1." <> String.duplicate("ab", 16) <> "." <> String.duplicate("cd", 32))

    %Mail{email: email, token: token, expires_at_unix: 1_783_598_400, locale: "en"}
  end

  defp client(transport) do
    {:ok, client} =
      Client.new("eu-central-1", fn -> Credentials.new("Synthetic", "synthetic") end,
        transport: transport,
        clock: fn -> ~U[2026-07-09 12:00:00Z] end
      )

    client
  end
end
