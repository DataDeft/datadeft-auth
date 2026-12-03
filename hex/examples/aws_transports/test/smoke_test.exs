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
          rotation(["--preflight", "--ecs-task-role"], FakeAws.env()),
          rotation(["--preflight", "--sso-profile", "dev"], FakeAws.env()),
          transport(["httpc", "--preflight", "--ecs-task-role"], FakeAws.env()),
          rotation(["--preflight", "--ec2-instance-profile"], FakeAws.env()),
          transport(["finch", "--preflight", "--ec2-instance-profile"], FakeAws.env()),
          transport(["finch", "--preflight", "--sso-profile", "dev"], FakeAws.env())
        ] do
      assert :ok = result
      assert out =~ "Preflight only: no AWS requests made."
      assert err == ""
    end

    refute_received {:aws, _}
  end

  test "the smoke selects exactly the requested credential source" do
    for {args, source} <- [
          {["--ecs-task-role"], :ecs_task_role},
          {["--ec2-instance-profile"], :ec2_instance_profile},
          {["--sso-profile", "dev"], {:sso_profile, "dev"}}
        ] do
      assert {:ok, %{source: ^source}} = Sandbox.config(FakeAws.env(), args)
    end
  end

  test "both smokes refuse an unacknowledged setup or credential choice before any request" do
    env = FakeAws.env()

    bad_env =
      for bad <- [
            Map.delete(env, "DD_AUTH_AWS_SANDBOX"),
            Map.put(env, "DD_AUTH_AWS_SANDBOX", "yes"),
            Map.put(env, "DD_AUTH_AWS_TABLE", "auth-production"),
            Map.put(env, "DD_AUTH_AWS_SECRET", "arn:aws:secretsmanager:eu-central-1:0:secret:x"),
            Map.put(env, "DD_AUTH_AWS_INBOX", "Name <recipient@example.com>")
          ],
          do: {bad, ["--ecs-task-role"]}

    # No default, legacy alias, combined sources, or direct keys.
    bad_credentials =
      for args <- [
            [],
            ["--sso-profile"],
            ["--sso-profile", ""],
            ["--instance-role"],
            ["--ecs-task-role", "--ec2-instance-profile"],
            ["--access-key", "AKIA"]
          ],
          do: {env, args}

    for {env, credential_args} <- bad_env ++ bad_credentials,
        flag <- ["--preflight", "--live"],
        {result, out, err} <- [
          rotation([flag | credential_args], env),
          transport(["finch", flag | credential_args], env)
        ] do
      assert {:error, _} = result
      refute out =~ "PASS"
      assert err =~ "FAIL: "
    end

    refute_received {:aws, _}
  end

  test "an unavailable credential source stops a live run before any AWS request" do
    for {result, out, err} <- [
          rotation(["--live", "--ecs-task-role"], FakeAws.env(), credentials: :fail),
          transport(["httpc", "--live", "--ecs-task-role"], FakeAws.env(), credentials: :fail)
        ] do
      assert {:error, "temporary credentials from the configured source"} = result
      assert err =~ "FAIL: temporary credentials from the configured source"
      refute out =~ "inbox"
    end

    refute_received {:aws, _}
  end

  test "live runs pass against a synthetic AWS" do
    {result, out, err} = rotation(["--live", "--ecs-task-role"], FakeAws.env())
    assert {:ok, ""} = {result, err}
    assert length(Regex.scan(~r/^PASS: /m, out)) == 6
    assert out =~ "Awaiting inbox confirmation for subject: Datadeft auth sandbox smoke "

    for op <- [:current, :previous, :update, :update, :update, :get, :send],
        do: assert_received({:aws, ^op})

    refute_received {:aws, _}

    {result, out, err} = transport(["finch", "--live", "--ecs-task-role"], FakeAws.env())
    assert {:ok, ""} = {result, err}
    assert length(Regex.scan(~r/^PASS: /m, out)) == 6
    assert out =~ "Check the controlled inbox for subject: Datadeft auth transport smoke "
    for op <- @operations, do: assert_received({:aws, ^op})
    refute_received {:aws, _}
  end

  test "only the rotation smoke requires a distinct previous secret stage" do
    for previous <- [:missing, :same] do
      {result, out, err} =
        rotation(["--live", "--ecs-task-role"], FakeAws.env(), previous: previous)

      assert {:error, _} = result
      assert err =~ "FAIL: "
      refute out =~ "Awaiting inbox confirmation"
    end

    assert {:ok, _, ""} =
             transport(["httpc", "--live", "--ecs-task-role"], FakeAws.env(), previous: :missing)
  end

  test "an injected AWS failure cannot produce a pass" do
    for options <- [[lost_write: true] | Enum.map(@operations, &[fail: &1])],
        {name, run} <- [rotation: &rotation/3, transport: &transport(["httpc" | &1], &2, &3)] do
      {result, out, err} = run.(["--live", "--ecs-task-role"], FakeAws.env(), options)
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

    seams = [
      client: &Client.new(&1, &2, transport: aws),
      credentials: FakeAws.start_credentials(Keyword.get(options, :credentials, :ok))
    ]

    capture(fn -> RotationSmoke.run(args, env, seams) end)
  end

  defp transport(args, env, options \\ []) do
    aws = FakeAws.transport(options)

    seams = [
      client: fn _mode, region, credentials ->
        Client.new(region, credentials, transport: aws)
      end,
      credentials: FakeAws.start_credentials(Keyword.get(options, :credentials, :ok))
    ]

    capture(fn -> TransportSmoke.run(args, env, seams) end)
  end

  defp capture(fun) do
    {{result, out}, err} = with_io(:stderr, fn -> with_io(fun) end)
    {result, out, err}
  end
end
