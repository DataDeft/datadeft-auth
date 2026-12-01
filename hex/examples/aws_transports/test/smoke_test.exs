defmodule AwsTransports.SmokeTest do
  # Captures :stderr, which is global.
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias AwsTransports.{FakeAws, RotationSmoke, Sandbox, TransportSmoke}
  alias DatadeftAuth.AWS.{Client, SES}
  alias DatadeftAuth.MagicLink.Core.{Email, Token}
  alias DatadeftAuth.MagicLink.Service.Mail

  @operations [:current, :previous, :update, :get, :send]

  test "preflight validates the sandbox and makes no AWS request" do
    for {result, out, err} <- [
          rotation(["--preflight"], FakeAws.env()),
          transport(["httpc", "--preflight"], FakeAws.env()),
          transport(["finch", "--preflight"], FakeAws.env())
        ] do
      assert :ok = result
      assert out =~ "Preflight only: no AWS requests made."
      assert err == ""
    end

    refute_received {:aws, _}
  end

  test "both smokes refuse an unacknowledged or long-lived setup before any request" do
    env = FakeAws.env()

    for bad <- [
          Map.delete(env, "DD_AUTH_AWS_SANDBOX"),
          Map.put(env, "DD_AUTH_AWS_SANDBOX", "yes"),
          Map.delete(env, "AWS_SESSION_TOKEN"),
          Map.put(env, "AWS_SESSION_TOKEN", ""),
          Map.put(env, "DD_AUTH_AWS_TABLE", "auth-production"),
          Map.put(env, "DD_AUTH_AWS_SECRET", "arn:aws:secretsmanager:eu-central-1:0:secret:x"),
          Map.put(env, "DD_AUTH_AWS_INBOX", "Name <recipient@example.com>")
        ],
        flag <- ["--preflight", "--live"],
        {result, out, err} <- [rotation([flag], bad), transport(["finch", flag], bad)] do
      assert {:error, _} = result
      refute out =~ "PASS"
      assert err =~ "FAIL: "
    end

    refute_received {:aws, _}
  end

  test "live runs pass against a synthetic AWS" do
    {result, out, err} = rotation(["--live"], FakeAws.env())
    assert {:ok, ""} = {result, err}
    assert length(Regex.scan(~r/^PASS: /m, out)) == 5
    assert out =~ "Awaiting inbox confirmation for subject: Datadeft auth sandbox smoke "

    for op <- [:current, :previous, :update, :update, :update, :get, :send],
        do: assert_received({:aws, ^op})

    refute_received {:aws, _}

    {result, out, err} = transport(["finch", "--live"], FakeAws.env())
    assert {:ok, ""} = {result, err}
    assert length(Regex.scan(~r/^PASS: /m, out)) == 5
    assert out =~ "Check the controlled inbox for subject: Datadeft auth transport smoke "
    for op <- @operations, do: assert_received({:aws, ^op})
    refute_received {:aws, _}
  end

  test "only the rotation smoke requires a distinct previous secret stage" do
    for previous <- [:missing, :same] do
      {result, out, err} = rotation(["--live"], FakeAws.env(), previous: previous)
      assert {:error, _} = result
      assert err =~ "FAIL: "
      refute out =~ "Awaiting inbox confirmation"
    end

    assert {:ok, _, ""} = transport(["httpc", "--live"], FakeAws.env(), previous: :missing)
  end

  test "an injected AWS failure cannot produce a pass" do
    for options <- [[lost_write: true] | Enum.map(@operations, &[fail: &1])],
        {name, run} <- [rotation: &rotation/3, transport: &transport(["httpc" | &1], &2, &3)] do
      {result, out, err} = run.(["--live"], FakeAws.env(), options)
      assert {:error, _} = result, "#{name} passed with #{inspect(options)}"
      assert err =~ "FAIL: "
      refute out =~ "inbox"
    end
  end

  test "a step passes only :ok or {:ok, value} and never prints a reason" do
    for outcome <- [
          fn -> :error end,
          fn -> {:error, "reason-detail"} end,
          fn -> nil end,
          fn -> false end,
          fn -> {:ok} end,
          fn -> {:ok, 1, 2} end,
          fn -> raise "reason-detail" end,
          fn -> throw(:reason) end,
          fn -> exit(:reason) end
        ] do
      assert {{:error, "label"}, "", "FAIL: label\n"} =
               capture(fn -> Sandbox.step("label", outcome) end)
    end

    assert {{:ok, :ok}, "PASS: label\n", ""} =
             capture(fn -> Sandbox.step("label", fn -> :ok end) end)

    assert {{:ok, 7}, "PASS: label\n", ""} =
             capture(fn -> Sandbox.step("label", fn -> {:ok, 7} end) end)
  end

  test "the renderer addresses only the configured inbox" do
    {:ok, inbox} = Email.normalize("recipient@example.com")
    {:ok, other} = Email.normalize("other@example.com")
    {:ok, token} = Token.generate(fn size -> {:ok, :crypto.strong_rand_bytes(size)} end)
    mail = %Mail{email: inbox, token: token, expires_at_unix: 1, locale: "en"}
    render = Sandbox.renderer(inbox, "Subject", "No link")

    assert {:ok, %SES.Rendered{to: "recipient@example.com", subject: "Subject", text: "No link"}} =
             render.(mail)

    assert {:error, :internal} = render.(%{mail | email: other})
  end

  defp rotation(args, env, options \\ []) do
    aws = FakeAws.transport(options)
    capture(fn -> RotationSmoke.run(args, env, &Client.new(&1, &2, transport: aws)) end)
  end

  defp transport(args, env, options \\ []) do
    aws = FakeAws.transport(options)
    client = fn _mode, region, provider -> Client.new(region, provider, transport: aws) end
    capture(fn -> TransportSmoke.run(args, env, client) end)
  end

  defp capture(fun) do
    {{result, out}, err} = with_io(:stderr, fn -> with_io(fun) end)
    {result, out, err}
  end
end
