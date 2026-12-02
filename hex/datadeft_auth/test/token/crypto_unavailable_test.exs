defmodule DatadeftAuth.Token.CryptoUnavailableTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.MagicLink.Core.{ConfirmCookie, Lookup}
  alias DatadeftAuth.MagicLink.Service.{SessionCookie, SessionId}
  alias DatadeftAuth.PoW.ProofCookie
  alias DatadeftAuth.Token.Keyring

  @now 1_700_000_000

  @tag :tmp_dir
  test "a missing AEAD backend is not evidence of a bad cookie", %{tmp_dir: dir} do
    {:ok, session_id} = SessionId.parse("sid-" <> String.duplicate("ab", 32))
    {:ok, session} = SessionCookie.mint(ring(:session, 1), session_id, nil, @now, @now)
    {:ok, proof} = ProofCookie.mint(ring(:pow_proof, 2), String.duplicate("cd", 32), nil, @now)

    bindings =
      {:selector, :verifier, :email}
      |> Tuple.to_list()
      |> Enum.map(fn kind -> %Lookup{kind: kind, bytes: <<1::256>>} end)
      |> List.to_tuple()

    {:ok, flow} =
      ConfirmCookie.mint(ring(:confirm, 3), bindings, @now + 60, @now, fn 32 ->
        {:ok, <<2::256>>}
      end)

    fixture = Path.join(dir, "synthetic-cookies")

    File.write!(
      fixture,
      :erlang.term_to_binary({
        @now,
        session,
        ProofCookie.cookie_value(proof),
        ConfirmCookie.cookie_value(flow),
        ConfirmCookie.confirmation(flow)
      })
    )

    # Omit JOSE from a separate VM instead of changing the test VM's loaded code.
    path = :code.which(Keyring) |> List.to_string() |> Path.dirname()

    {output, exit_code} =
      System.cmd("elixir", ["--erl", "+S 2:2", "-pa", path, "-e", probe(), "--", fixture],
        stderr_to_stdout: true
      )

    assert exit_code == 0, output
  end

  defp ring(purpose, root) do
    {:ok, ring} =
      Keyring.new(purpose, [{:active, "test-key", <<root::256>>, @now + 60, @now + 3_000_000}])

    ring
  end

  defp probe do
    ~S"""
    alias DatadeftAuth.MagicLink.Core.ConfirmCookie
    alias DatadeftAuth.MagicLink.Service.{Session, SessionCookie}
    alias DatadeftAuth.PoW.{Flow, Policy, ProofCookie}
    alias DatadeftAuth.Token.Keyring

    defmodule EmptyRepository do
      def find_session(_, _, _), do: {:ok, nil}
      def is_session_owner_active(_, _, _), do: {:ok, false}
      def revoke_session(_, _, _), do: :ok
    end

    [fixture] = System.argv()
    {now, session, proof, flow, confirmation} =
      fixture |> File.read!() |> :erlang.binary_to_term([:safe])

    if Code.ensure_loaded?(:jose_xchacha20_poly1305_crypto) do
      IO.puts("test VM unexpectedly loaded JOSE")
      System.halt(1)
    end

    ring = fn purpose, root ->
      {:ok, ring} = Keyring.new(purpose, [{:active, "test-key", <<root::256>>, now + 60, now + 3_000_000}])
      ring
    end

    {:ok, policy} = Policy.new(2, 4)
    session_ring = ring.(:session, 1)
    pow_ring = ring.(:pow_proof, 2)
    flow_ring = ring.(:confirm, 3)
    {:ok, service} = Session.new(session_ring, {EmptyRepository, nil}, fn -> {:ok, now} end)

    unavailable = {:error, :unavailable}
    errors = [
      {"session cookie", SessionCookie.open(session_ring, session, now, {60, 60}), unavailable},
      {"session validation", Session.validate(service, session, nil), unavailable},
      {"flow cookie read", ConfirmCookie.read(flow_ring, flow, now, 60), unavailable},
      {"flow cookie verify", ConfirmCookie.verify(flow_ring, flow, confirmation, now, 60), unavailable},
      {"proof cookie", ProofCookie.verify(pow_ring, proof, now, 60), unavailable},
      {"proof admission", Flow.admit(policy, pow_ring, proof, {nil, nil}, now), {:error, :internal}}
    ]

    failures = for {label, result, expected} <- errors, result != expected, do: label
    Enum.each(failures, &IO.puts("expected a provider failure: " <> &1))
    if failures != [], do: System.halt(1)
    """
  end
end
