defmodule DatadeftAuth.MagicLink.PlugTest do
  use ExUnit.Case, async: true
  import Plug.Conn
  import Plug.Test, only: [conn: 2, conn: 3]
  alias DatadeftAuth.MagicLink.Core.{Email, LookupKey, Token}
  alias DatadeftAuth.MagicLink.Plug, as: Web
  alias DatadeftAuth.MagicLink.Service.{Flow, Request, Session, SessionRecord, UserId}
  alias DatadeftAuth.Token.Keyring

  @origin "https://login.example.test"
  @request_body ~s({"email":"alice@example.test","terms_accepted":true,"privacy_accepted":true})
  @unavailable ~s({"error":"unavailable","message":"The service is temporarily unavailable. Try again later."})
  @bad_request ~s({"error":"bad_request","message":"Invalid request."})

  defmodule Store do
    @behaviour DatadeftAuth.MagicLink.Service.SessionRepository

    alias DatadeftAuth.MagicLink.Core.Lookup
    alias DatadeftAuth.MagicLink.Service.SessionRecord

    def check_rate_limit(pid, _, _, _, _) do
      fault!(pid, :limit)
      Agent.get(pid, & &1.limit)
    end

    def enqueue_magic_link(pid, mail) do
      fault!(pid, :delivery)
      owner = Agent.get(pid, & &1.owner)
      send(owner, {:mail, mail})
      :ok
    end

    def put_magic_link_if_absent(pid, row) do
      fault!(pid, :persist)

      Agent.update(pid, &%{&1 | row: row})
    end

    def find_magic_link_for_authentication(pid, selector) do
      fault!(pid, :challenge)

      Agent.get(pid, fn state ->
        if state.row && Lookup.matches?(state.row.selector_lookup_hmac, selector),
          do: {:ok, state.row},
          else: {:ok, nil}
      end)
    end

    def find_user_for_authentication(pid, _) do
      fault!(pid, :user)
      {:ok, nil}
    end

    def commit_magic_link_authentication(pid, command) do
      fault!(pid, :commit)

      Agent.get_and_update(pid, fn state ->
        case state.row.consumed_at_unix do
          nil ->
            {_, user} = command.user

            session = %SessionRecord{
              session_id: command.session_id,
              user_id: user,
              email: state.row.email,
              created_at_unix: command.now_unix,
              revoked_at_unix: nil
            }

            {:ok,
             %{state | row: %{state.row | consumed_at_unix: command.now_unix}, session: session}}

          _ ->
            {{:error, :rejected}, state}
        end
      end)
    end

    @impl true
    def find_session(pid, id, _) do
      fault!(pid, :session)

      Agent.get(pid, fn state ->
        case state.session do
          %SessionRecord{session_id: ^id, revoked_at_unix: nil} = record -> {:ok, record}
          _ -> {:ok, nil}
        end
      end)
    end

    @impl true
    def is_session_owner_active(pid, _, _) do
      fault!(pid, :owner)
      {:ok, true}
    end

    @impl true
    def revoke_session(pid, id, now) do
      fault!(pid, :revoke)

      Agent.get_and_update(pid, fn state ->
        case state.session do
          %SessionRecord{session_id: ^id} = record when state.revoke == :ok ->
            {:ok, %{state | session: %{record | revoked_at_unix: now}}}

          _ when state.revoke == :raced ->
            {{:error, :conditional_write_failed}, state}

          _ ->
            {{:error, :unavailable}, state}
        end
      end)
    end

    defp fault!(pid, callback) do
      case Agent.get(pid, &{&1.raise_on, &1.owner}) do
        {^callback, owner} ->
          send(owner, {:callback_raised, callback})
          raise "synthetic dependency fault"

        {{:exit, ^callback}, owner} ->
          send(owner, {:callback_raised, callback})
          exit({:timeout, {GenServer, :call, [pid, :synthetic, 5_000]}})

        _ ->
          :ok
      end
    end
  end

  setup do
    owner = self()

    {:ok, store} =
      Agent.start_link(fn ->
        %{
          owner: owner,
          limit: {:ok, :allowed},
          row: nil,
          session: nil,
          revoke: :ok,
          raise_on: nil
        }
      end)

    db = {Store, store}
    clock = fn -> {:ok, 1_000} end
    io = %{repository: db, outbox: db, limiter: db, clock: clock}
    {:ok, lookup} = LookupKey.new(:binary.copy(<<33>>, 32))

    {:ok, confirm} =
      Keyring.new(:confirm, [{:active, "flow", :binary.copy(<<44>>, 32), 2_000, 2_300}])

    {:ok, session} =
      Keyring.new(:session, [{:active, "session", :binary.copy(<<55>>, 32), 2_000, 2_594_000}])

    {:ok, request} = Request.new(lookup, {"terms", "privacy"}, io)
    {:ok, flow} = Flow.new(lookup, {confirm, session}, {"terms", "privacy"}, io)
    {:ok, sessions} = Session.new(session, db, clock)

    {:ok, web} =
      Web.new(@origin, request, flow, sessions, country_header: "cloudfront-viewer-country")

    %{
      web: web,
      store: store,
      services: [request, flow, sessions],
      keys: {lookup, confirm, session},
      io: io
    }
  end

  test "bounds and strictly decodes request JSON; shared fixed public bodies", %{
    web: web,
    store: store
  } do
    for {type, body} <- [
          {"text/plain", @request_body},
          {"application/json", "{}"},
          {"application/json", String.duplicate(" ", 4100) <> @request_body},
          {"application/json",
           ~s({"email":"other@example.test",) <>
             binary_part(@request_body, 1, byte_size(@request_body) - 1)},
          {"application/json", String.replace_suffix(@request_body, "}", ~s(,"extra":true}))},
          {"application/json", String.replace_suffix(@request_body, "}", ~s(,"locale":false}))},
          {"application/json",
           String.replace_suffix(@request_body, "}", ~s(,"locale":null,"extra":true}))}
        ] do
      response =
        conn(:post, "/auth/magic-link/request", body)
        |> put_req_header("content-type", type)
        |> Web.request(web)

      assert response.status == 400
      assert response.resp_body == @bad_request
    end

    for headers <- [
          [{"content-type", "application/json"}],
          [{"content-length", "9000"}],
          [{"content-length", "0"}, {"content-length", "1"}]
        ] do
      invalid = json(:post, "/auth/magic-link/request", @request_body)

      assert Web.request(%{invalid | req_headers: invalid.req_headers ++ headers}, web).status ==
               400
    end

    refute_received {:mail, _}
    assert Agent.get(store, & &1.row) == nil

    first = send_request(web)
    assert_receive {:mail, _}
    Agent.update(store, &%{&1 | limit: {:ok, :denied}})
    denied = send_request(web)
    assert {first.status, first.resp_body} == {denied.status, denied.resp_body}
    assert first.resp_body == ~s({"status":"ok"})
    refute_received {:mail, _}

    Agent.update(store, &%{&1 | limit: {:error, :unavailable}})
    failed = send_request(web)
    assert failed.status == 503
    assert failed.resp_body == @unavailable
    assert get_resp_header(failed, "cache-control") == ["no-store"]
    assert is_binary(failed.private.datadeft_auth_reason)
    refute failed.resp_body =~ failed.private.datadeft_auth_reason
  end

  test "request decoding rejects wrongly typed fields before the service" do
    for body <- [
          ~s({"email":1,"terms_accepted":true,"privacy_accepted":true}),
          ~s({"email":"alice@example.test","terms_accepted":"yes","privacy_accepted":true}),
          ~s({"email":"alice@example.test","terms_accepted":true,"privacy_accepted":"yes"})
        ] do
      assert {:error, :bad_request, _} =
               Web.Input.request_body(json(:post, "/auth/magic-link/request", body))
    end
  end

  test "request accepts a null or string locale", %{web: web} do
    for {json_locale, locale} <- [{"null", nil}, {~s("de-AT"), "de-AT"}] do
      body = String.replace_suffix(@request_body, "}", ~s(,"locale":#{json_locale}}))
      request = json(:post, "/auth/magic-link/request", body)

      assert {:ok, {"alice@example.test", true, true, ^locale}, _} =
               Web.Input.request_body(request)

      response = Web.request(request, web)
      assert {response.status, response.resp_body} == {200, ~s({"status":"ok"})}
      assert_received {:mail, _}
    end
  end

  test "open is scanner-safe and non-reflective; flow state checks fetch site and duplicate cookies",
       %{web: web, store: store} do
    {open, token, cookie} = open_flow(web)
    assert open.status == 303
    assert get_resp_header(open, "location") == ["/auth/magic-link/confirm"]
    assert [set] = get_resp_header(open, "set-cookie")
    assert set == cookie <> "; Path=/auth; HttpOnly; Secure; SameSite=Lax; Max-Age=300"
    assert get_resp_header(open, "referrer-policy") == ["strict-origin"]
    assert get_resp_header(open, "x-frame-options") == ["DENY"]
    assert [csp] = get_resp_header(open, "content-security-policy")
    assert csp =~ "frame-ancestors 'none'"

    refute Enum.any?(open.resp_headers, fn {key, value} ->
             key != "set-cookie" && String.contains?(value, token)
           end)

    for query <- [
          "missing=1",
          "token=" <> token <> "&token=" <> token,
          "token=%61",
          "token=" <> String.duplicate("a", 768)
        ] do
      invalid = Web.open(conn(:get, "/auth/magic-link/open?" <> query), web)
      assert invalid.status == open.status
      assert get_resp_header(invalid, "location") == get_resp_header(open, "location")
      assert get_resp_header(invalid, "set-cookie") == []
    end

    for site <- [nil, "cross-site", "same-site"] do
      refused = get_state(web, cookie, site)
      assert refused.resp_body == ~s({"usable":false})
      assert get_resp_header(refused, "set-cookie") == []
    end

    duplicate = get_state(web, cookie <> "; " <> cookie)
    assert duplicate.resp_body == ~s({"usable":false})
    assert [clear] = get_resp_header(duplicate, "set-cookie")
    assert clear =~ "Path=/auth; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Expires="

    for fields <- [
          [cookie, cookie],
          ["dd_auth_confirm=\"quoted\""],
          ["dd_auth_confirm=" <> String.duplicate("a", 4097)],
          [cookie, String.duplicate("x", 8192)],
          [cookie | List.duplicate("ignored=1", 128)]
        ] do
      request = conn(:get, "/auth/magic-link/flow-state")
      headers = [{"sec-fetch-site", "same-origin"} | Enum.map(fields, &{"cookie", &1})]
      refused = Web.flow_state(%{request | req_headers: headers}, web)
      assert refused.resp_body == ~s({"usable":false})
    end

    for value <- [cookie, "unrelated=raw comma, hello; invalid; " <> cookie] do
      usable = get_state(web, value)

      assert {:ok,
              %{"usable" => true, "account" => "a•••••@example.test", "confirmation" => nonce}} =
               Jason.decode(usable.resp_body)

      assert byte_size(nonce) == 64
      assert get_resp_header(usable, "cross-origin-resource-policy") == ["same-origin"]
      assert get_resp_header(usable, "access-control-allow-origin") == []
    end

    assert Agent.get(store, & &1.row.consumed_at_unix) == nil
    assert Agent.get(store, & &1.session) == nil
  end

  test "server-rendered landing receives account plus nonce, while rejected GETs change no cookies",
       %{
         web: web,
         store: store
       } do
    {_, token, _} = open_flow(web)

    render = fn account, nonce ->
      assert account == "a•••••@example.test"
      assert byte_size(nonce) == 64
      "<!doctype html><h1>Sign in</h1>"
    end

    landing = Web.landing(conn(:get, "/auth/magic-link/landing?token=" <> token), web, render)
    assert landing.status == 200
    assert get_resp_header(landing, "cache-control") == ["no-store"]
    assert [_] = get_resp_header(landing, "set-cookie")
    assert Agent.get(store, & &1.row.consumed_at_unix) == nil

    rejected = Web.landing(conn(:get, "/auth/magic-link/landing?token=bad"), web, render)
    assert rejected.status == 200
    assert get_resp_header(rejected, "set-cookie") == []

    for broken <- [fn _, _ -> raise "template" end, fn _, _ -> :not_iodata end] do
      failed = Web.landing(conn(:get, "/auth/magic-link/landing?token=" <> token), web, broken)
      assert_unavailable(failed)
      assert failed.private[:datadeft_auth_reason] == "magic_link_render_failed"
      assert get_resp_header(failed, "set-cookie") == []
    end
  end

  test "confirm uses one origin and one nonce; protected pages and logout use live storage", %{
    web: web,
    store: store
  } do
    {_, _, cookie} = open_flow(web)
    %{"confirmation" => nonce} = Jason.decode!(get_state(web, cookie).resp_body)

    base =
      conn(:post, "/auth/magic-link/consume", "confirmation=" <> nonce)
      |> put_req_header("content-type", "application/x-www-form-urlencoded; charset=UTF-8")
      |> put_req_header("cookie", cookie)

    for extras <- [
          [],
          [{"origin", "null"}],
          [{"origin", "https://foreign.example.test"}],
          [{"origin", @origin}, {"origin", @origin}],
          [{"origin", @origin}, {"sec-fetch-site", "same-site"}]
        ] do
      rejected = Web.confirm(%{base | req_headers: base.req_headers ++ extras}, web)
      assert rejected.status == 400
      assert Agent.get(store, & &1.row.consumed_at_unix) == nil
    end

    assert Web.confirm(%{base | method: "GET"}, web).status == 400

    for body <- [
          ~s({"confirmation":"#{nonce}","country":"HU"}),
          ~s({"confirmation":"#{nonce}","confirmation":"#{nonce}"})
        ] do
      invalid =
        json(:post, "/auth/magic-link/consume", body)
        |> put_req_header("cookie", cookie)
        |> put_req_header("origin", @origin)
        |> Web.confirm(web)

      assert invalid.status == 400
      assert ["dd_auth_confirm=" <> _] = get_resp_header(invalid, "set-cookie")
    end

    assert Agent.get(store, & &1.row.consumed_at_unix) == nil

    base =
      base
      |> put_req_header("origin", @origin)
      |> put_req_header("sec-fetch-site", "same-origin")
      |> put_req_header("cloudfront-viewer-country", "HU")

    Agent.update(store, &%{&1 | limit: {:error, :unavailable}})
    retry_later = Web.confirm(base, web)
    assert retry_later.status == 503 and retry_later.resp_body == @unavailable
    assert get_resp_header(retry_later, "set-cookie") == []
    Agent.update(store, &%{&1 | limit: {:ok, :allowed}})
    signed_in = Web.confirm(base, web)
    assert signed_in.status == 303
    assert get_resp_header(signed_in, "location") == ["/auth/magic-link/complete"]
    assert Agent.get(store, & &1.row.consumed_at_unix) == 1_000

    assert signed_in
           |> get_resp_header("set-cookie")
           |> Enum.find(&String.starts_with?(&1, "dd_auth_confirm=")) =~ "Max-Age=0"

    session_header =
      signed_in
      |> get_resp_header("set-cookie")
      |> Enum.find(&String.starts_with?(&1, "dd_session="))

    [session_cookie, attrs] = String.split(session_header, ";", parts: 2)
    assert attrs == " Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400"
    assert Web.confirm(base, web).status == 400

    me = conn(:get, "/me") |> put_req_header("cookie", session_cookie)
    assert {:error, no_country} = Web.authenticate(me, web)
    assert no_country.status == 401
    assert get_resp_header(no_country, "www-authenticate") == ["DD-Session"]
    assert ["dd_session=" <> _] = get_resp_header(no_country, "set-cookie")

    assert {:ok, protected, %SessionRecord{user_id: %UserId{}, email: %Email{}}} =
             Web.authenticate(put_req_header(me, "cloudfront-viewer-country", "HU"), web)

    assert get_resp_header(protected, "cache-control") == ["no-store"]
    assert get_resp_header(protected, "content-security-policy") == []
    assert get_resp_header(protected, "x-frame-options") == []

    logout = conn(:post, "/auth/logout") |> put_req_header("cookie", session_cookie)
    assert Web.logout(logout, web).status == 400
    logout = put_req_header(logout, "origin", @origin)
    Agent.update(store, &%{&1 | revoke: :fail})
    failed = Web.logout(logout, web)
    assert failed.status == 503 and failed.resp_body == @unavailable
    assert get_resp_header(failed, "set-cookie") == []
    assert Agent.get(store, & &1.session.revoked_at_unix) == nil
    # Another logout or an admin revoke won the conditional write.
    Agent.update(store, &%{&1 | revoke: :raced})
    raced = Web.logout(logout, web)
    assert raced.status == 303
    assert ["dd_session=; Path=/;" <> _] = get_resp_header(raced, "set-cookie")
    Agent.update(store, &%{&1 | revoke: :ok})
    ended = Web.logout(logout, web)
    assert ended.status == 303
    assert Agent.get(store, & &1.session.revoked_at_unix) == 1_000

    assert ["dd_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Expires=" <> _] =
             get_resp_header(ended, "set-cookie")

    assert {:error, replay} =
             Web.authenticate(put_req_header(me, "cloudfront-viewer-country", "HU"), web)

    assert replay.status == 401
  end

  test "already-parsed request and confirmation fail closed without discarding the flow", %{
    web: web,
    store: store
  } do
    parsers = Plug.Parsers.init(parsers: [:json], json_decoder: Jason)

    request = json(:post, "/auth/magic-link/request", @request_body)
    result = request |> Plug.Parsers.call(parsers) |> Web.request(web)
    assert_parsed_body_refusal(result)
    assert Agent.get(store, & &1.row) == nil

    {_, _, flow_cookie} = open_flow(web)
    confirm = confirmation(web, flow_cookie)
    result = confirm |> Plug.Parsers.call(parsers) |> Web.confirm(web)
    assert_parsed_body_refusal(result)
    assert get_resp_header(result, "set-cookie") == []
    assert Agent.get(store, & &1.row.consumed_at_unix) == nil
    assert Web.confirm(confirm, web).status == 303
  end

  test "a missing content type stays a shape error behind a pass-through parser", %{web: web} do
    parsers = Plug.Parsers.init(parsers: [:json], pass: ["*/*"], json_decoder: Jason)

    result =
      conn(:post, "/auth/magic-link/request", @request_body)
      |> Plug.Parsers.call(parsers)
      |> Web.request(web)

    assert {result.status, result.resp_body} == {400, @bad_request}
    assert result.private[:datadeft_auth_reason] == "magic_link_unsupported_media_type"
  end

  test "raising request, flow and session dependencies produce fixed refusals without write retries",
       %{web: web, store: store} do
    for fault <- [:persist, :delivery] do
      Agent.update(store, &%{&1 | raise_on: fault})
      assert_unavailable(send_request(web))
      assert_receive {:callback_raised, ^fault}
      refute_received {:callback_raised, ^fault}
      refute_received {:mail, _}
    end

    Agent.update(store, &%{&1 | raise_on: nil})
    {_, token, flow_cookie} = open_flow(web)
    confirm = confirmation(web, flow_cookie)
    open = conn(:get, "/auth/magic-link/open?token=" <> token)

    # Like Rust, the flow-state check keeps the cookie on any 503, including
    # the :internal a raised limiter maps to.
    for fault <- [:limit, :challenge] do
      Agent.update(store, &%{&1 | raise_on: fault})
      assert_unavailable(Web.open(open, web))
      state = get_state(web, flow_cookie)
      assert_unavailable(state)
      refute clears_flow?(state)
      assert_receive {:callback_raised, ^fault}
      assert_receive {:callback_raised, ^fault}
    end

    for {fault, cleared} <- [user: false, commit: true] do
      Agent.update(store, &%{&1 | raise_on: fault})
      refused = Web.confirm(confirm, web)
      assert_unavailable(refused)
      assert clears_flow?(refused) == cleared

      refute Enum.any?(
               get_resp_header(refused, "set-cookie"),
               &String.starts_with?(&1, "dd_session=")
             )

      assert_receive {:callback_raised, ^fault}
      refute_received {:callback_raised, ^fault}
      assert Agent.get(store, & &1.row.consumed_at_unix) == nil
    end

    Agent.update(store, &%{&1 | raise_on: nil})
    session_cookie = authenticate_flow(confirm, web)
    me = conn(:get, "/me") |> put_req_header("cookie", session_cookie)

    for fault <- [:session, :owner] do
      Agent.update(store, &%{&1 | raise_on: fault})
      assert {:error, response} = Web.authenticate(me, web)
      assert_unavailable(response)
      assert response.private[:datadeft_auth_reason] == "session_unavailable"
      assert get_resp_header(response, "set-cookie") == []
    end

    Agent.update(store, &%{&1 | raise_on: :revoke})

    logout =
      conn(:post, "/auth/logout")
      |> put_req_header("origin", @origin)
      |> put_req_header("cookie", session_cookie)
      |> Web.logout(web)

    assert_unavailable(logout)
    assert get_resp_header(logout, "set-cookie") == []
    assert_receive {:callback_raised, :revoke}
    refute_received {:callback_raised, :revoke}
    assert Agent.get(store, & &1.session.revoked_at_unix) == nil
  end

  test "an exiting dependency, like a GenServer.call timeout, gets the fixed 503",
       %{web: web, store: store} do
    {_, _, flow_cookie} = open_flow(web)
    Agent.update(store, &%{&1 | raise_on: {:exit, :challenge}})
    state = get_state(web, flow_cookie)
    assert_unavailable(state)
    refute clears_flow?(state)
    assert_receive {:callback_raised, :challenge}
  end

  test "raising clocks are contained and a failed refresh does not end the session", %{web: web} do
    failure = fn -> raise "synthetic clock fault" end
    assert_unavailable(send_request(put_in(web.request.io.clock, failure)))

    {_, token, flow_cookie} = open_flow(web)
    landing = conn(:get, "/auth/magic-link/open?token=" <> token)
    assert_unavailable(Web.open(landing, put_in(web.flow.io.clock, failure)))

    session = web |> confirmation(flow_cookie) |> authenticate_flow(web)
    me = conn(:get, "/me") |> put_req_header("cookie", session)
    assert {:error, refused} = Web.authenticate(me, put_in(web.session.clock, failure))
    assert_unavailable(refused)
    assert get_resp_header(refused, "set-cookie") == []

    {:ok, ticks} = Agent.start_link(fn -> 0 end)

    clock = fn ->
      case Agent.get_and_update(ticks, &{&1, &1 + 1}) do
        0 -> {:ok, 1_000}
        _ -> failure.()
      end
    end

    assert {:ok, authenticated, %SessionRecord{}} =
             Web.authenticate(me, put_in(web.session.clock, clock))

    assert authenticated.private[:datadeft_auth_reason] == "session_refresh_internal"
    assert get_resp_header(authenticated, "set-cookie") == []
  end

  test "insecure cookies require explicit loopback configuration", %{
    services: [request, flow, sessions]
  } do
    for origin <- [
          "null",
          "https://login.example.test/",
          "https://LOGIN.example.test",
          "https://login.example.test:443",
          "http://example.test"
        ] do
      assert {:error, :invalid_config} = Web.new(origin, request, flow, sessions)
    end

    for path <- [
          "https://external.test/",
          "//external.test/",
          "/../escape",
          "/a?token=ignored",
          "/a%2Fb"
        ] do
      assert {:error, :invalid_config} =
               Web.new(@origin, request, flow, sessions, after_sign_in: path)
    end

    assert {:error, :invalid_config} = Web.new("http://127.0.0.1:4000", request, flow, sessions)

    assert {:error, :invalid_config} =
             Web.new("http://example.test", request, flow, sessions, insecure_local: true)

    assert {:ok, local} =
             Web.new("http://127.0.0.1:4000", request, flow, sessions, insecure_local: true)

    {open, _, _} = open_flow(local)
    assert [header] = get_resp_header(open, "set-cookie")
    refute header =~ "; Secure"
  end

  test "services that could never complete a sign-in together are rejected", %{
    services: [request, flow, sessions],
    keys: {lookup, confirm, session},
    io: io
  } do
    {:ok, other_lookup} = LookupKey.new(:binary.copy(<<34>>, 32))
    {:ok, other_request} = Request.new(other_lookup, {"terms", "privacy"}, io)
    assert {:error, :invalid_config} = Web.new(@origin, other_request, flow, sessions)

    {:ok, other_session} =
      Keyring.new(:session, [{:active, "other", :binary.copy(<<56>>, 32), 2_000, 2_594_000}])

    {:ok, other_flow} = Flow.new(lookup, {confirm, other_session}, {"terms", "privacy"}, io)
    assert {:error, :invalid_config} = Web.new(@origin, request, other_flow, sessions)

    {:ok, enforcing} =
      Flow.new(lookup, {confirm, session}, {"terms", "privacy"}, io, enforce_country: true)

    assert {:error, :invalid_config} = Web.new(@origin, request, enforcing, sessions)

    assert {:ok, _} =
             Web.new(@origin, request, enforcing, sessions,
               country_header: "cloudfront-viewer-country"
             )
  end

  defp assert_unavailable(response) do
    assert {response.status, response.resp_body} == {503, @unavailable}
    assert response.halted
    assert get_resp_header(response, "cache-control") == ["no-store"]
    assert get_resp_header(response, "content-type") == ["application/json"]
  end

  defp clears_flow?(response) do
    response
    |> get_resp_header("set-cookie")
    |> Enum.any?(&String.starts_with?(&1, "dd_auth_confirm=; "))
  end

  defp assert_parsed_body_refusal(response) do
    assert_unavailable(response)
    assert response.private[:datadeft_auth_reason] == "magic_link_body_already_parsed"
  end

  defp confirmation(web, cookie) do
    %{"confirmation" => nonce} = Jason.decode!(get_state(web, cookie).resp_body)

    json(:post, "/auth/magic-link/consume", Jason.encode!(%{confirmation: nonce}))
    |> put_req_header("cookie", cookie)
    |> put_req_header("origin", @origin)
  end

  defp authenticate_flow(conn, web) do
    response = Web.confirm(conn, web)
    assert response.status == 303

    header =
      response
      |> get_resp_header("set-cookie")
      |> Enum.find(&String.starts_with?(&1, "dd_session="))

    [cookie | _] = String.split(header, ";", parts: 2)
    cookie
  end

  defp json(method, path, body),
    do: conn(method, path, body) |> put_req_header("content-type", "application/json")

  defp send_request(web),
    do: json(:post, "/auth/magic-link/request", @request_body) |> Web.request(web)

  defp open_flow(web) do
    assert send_request(web).status == 200
    assert_receive {:mail, mail}
    token = Token.value(mail.token)
    open = conn(:get, "/auth/magic-link/open?token=" <> token) |> Web.open(web)
    assert [header] = get_resp_header(open, "set-cookie")
    [cookie | _] = String.split(header, ";", parts: 2)
    {open, token, cookie}
  end

  defp get_state(web, cookie, site \\ "same-origin") do
    request = conn(:get, "/auth/magic-link/flow-state") |> put_req_header("cookie", cookie)
    request = if site, do: put_req_header(request, "sec-fetch-site", site), else: request
    Web.flow_state(request, web)
  end
end
