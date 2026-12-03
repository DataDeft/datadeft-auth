defmodule DatadeftAuth.PoW.PlugTest do
  use ExUnit.Case, async: true
  import Plug.Conn
  import Plug.Test, only: [conn: 2, conn: 3]

  alias DatadeftAuth.PoW.{Flow, Plug, Policy, ProofCookie, Secret}
  alias DatadeftAuth.Token.Keyring
  # `Plug` above is the PoW plug.
  alias Elixir.Plug.Parsers

  @origin "https://login.example.test"
  @time 1_783_598_400_000
  @seconds div(@time, 1000)
  @solution "007060c2f73f6b7ce87ad3eccac9692a27449d0f012b607359cac1fd8a96d716"
  @unauthorized ~s({"error":"pow_required","message":"Proof of work required."})
  @unavailable ~s({"error":"unavailable","message":"The service is temporarily unavailable. Try again later."})

  setup do
    {:ok, secret} = Secret.new(:binary.list_to_bin(Enum.to_list(0..31)))
    {:ok, policy} = Policy.new(2, 1)

    {:ok, ring} =
      Keyring.new(:pow_proof, [{:active, "pow", <<0::256>>, @seconds, @seconds + 86_400}])

    {:ok, store} = Agent.start_link(fn -> %{decision: :spent, calls: 0} end)

    options = [
      clock: fn -> @time end,
      entropy: fn -> :binary.list_to_bin(Enum.to_list(0..15)) end
    ]

    {:ok, config} = Plug.new(@origin, secret, policy, ring, {__MODULE__, store}, options)
    %{config: config, store: store, keys: {secret, policy, ring}}
  end

  test "challenge and validation use shared-client HTTP shape and exact secure cookie attributes",
       %{config: config} do
    created = Plug.create(post("/auth/pow/create", "{}"), config)
    assert created.status == 200 and created.halted
    assert get_resp_header(created, "cache-control") == ["no-store"]
    assert %{"dif" => 2} = challenge = Jason.decode!(created.resp_body)

    verified = Plug.validate(post("/auth/pow/validate", solved(challenge)), config)
    assert verified.status == 204 and verified.halted
    assert verified.resp_body == ""
    assert [cookie] = get_resp_header(verified, "set-cookie")
    [pair, attributes] = String.split(cookie, "; ", parts: 2)
    assert attributes == "Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=10800"

    assert {:ok, ready, %ProofCookie{}} =
             conn(:get, "/gated") |> put_req_header("cookie", pair) |> Plug.admit(config)

    refute ready.halted
    assert get_resp_header(ready, "cache-control") == ["no-store"]
    assert [clear] = ready |> Plug.clear(config) |> get_resp_header("set-cookie")

    assert clear ==
             "dd_pow=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
  end

  test "rotated config verifies a previous challenge but issues it under the active secret", %{
    config: old_config,
    keys: {old, policy, ring},
    store: store
  } do
    {:ok, active} = Secret.new(<<255::256>>)
    entropy = :binary.list_to_bin(Enum.to_list(0..15))

    assert {:ok, config} =
             Plug.new(@origin, active, policy, ring, {__MODULE__, store},
               previous_secret: old,
               clock: fn -> @time end,
               entropy: fn -> entropy end
             )

    previous = Plug.create(post("/auth/pow/create", "{}"), old_config)
    current = Plug.create(post("/auth/pow/create", "{}"), config)
    {:ok, challenge} = Flow.create(active, policy, @time, entropy)
    assert Jason.decode!(current.resp_body) == challenge
    refute Jason.decode!(previous.resp_body)["tag"] == challenge["tag"]

    body = solved(Jason.decode!(previous.resp_body))
    assert Plug.validate(post("/auth/pow/validate", body), config).status == 204
  end

  test "no cookie, duplicate cookie, failure, and budget exhaustion are indistinguishable", %{
    config: config,
    store: store
  } do
    created = Plug.create(post("/auth/pow/create", "{}"), config)
    body = solved(Jason.decode!(created.resp_body))
    verified = Plug.validate(post("/auth/pow/validate", body), config)
    [cookie] = get_resp_header(verified, "set-cookie")
    pair = cookie |> String.split(";", parts: 2) |> hd()
    gated = conn(:get, "/gated") |> put_req_header("cookie", pair)
    Agent.update(store, &%{&1 | decision: :exhausted})

    assert {:error, missing} = Plug.admit(conn(:get, "/gated"), config)

    assert {:error, duplicate} =
             Plug.admit(%{gated | req_headers: [{"cookie", pair} | gated.req_headers]}, config)

    assert {:error, exhausted} = Plug.admit(gated, config)

    bad =
      Plug.validate(post("/auth/pow/validate", String.replace(body, ~s("89"), ~s("90"))), config)

    for refused <- [missing, duplicate, exhausted, bad] do
      assert {refused.status, refused.resp_body} == {401, @unauthorized}
      assert get_resp_header(refused, "www-authenticate") == ["DD-PoW"]
      assert get_resp_header(refused, "cache-control") == ["no-store"]
      assert refused.halted
    end

    assert Agent.get(store, & &1.calls) == 1
    Agent.update(store, &%{&1 | decision: :unavailable})
    assert {:error, failed} = Plug.admit(gated, config)
    assert {failed.status, failed.resp_body} == {503, @unavailable}
    assert get_resp_header(failed, "content-type") == ["application/json"]
    assert get_resp_header(failed, "cache-control") == ["no-store"]
    assert get_resp_header(failed, "www-authenticate") == []
    assert failed.private.datadeft_auth_reason == "pow_budget_unavailable"
  end

  test "both body-reading routes refuse already-parsed bodies as a mount error", %{config: config} do
    parsers = Parsers.init(parsers: [:json], json_decoder: Jason)

    for {route, handler} <- [{"create", &Plug.create/2}, {"validate", &Plug.validate/2}] do
      parsed = Parsers.call(post("/auth/pow/" <> route, "{}"), parsers)
      response = handler.(parsed, config)

      assert {response.status, response.resp_body} == {503, @unavailable}
      assert response.halted
      assert response.private[:datadeft_auth_reason] == "pow_body_already_parsed"
      assert get_resp_header(response, "content-type") == ["application/json"]
      assert get_resp_header(response, "cache-control") == ["no-store"]
      assert get_resp_header(response, "set-cookie") == []
    end
  end

  test "JSON POST refusals keep the connection from the point of failure", %{config: config} do
    for {route, handler} <- [{"create", &Plug.create/2}, {"validate", &Plug.validate/2}] do
      path = "/auth/pow/" <> route
      oversized = String.duplicate(" ", 1025) <> "tail"

      for {origin, body, unread} <- [
            {"https://elsewhere.example.test", "{}", "{}"},
            {@origin, "{", ""},
            {@origin, oversized, "tail"}
          ] do
        request = put_req_header(post(path, body), "origin", origin)
        response = handler.(request, config)

        assert response.status == 400
        assert response.halted
        assert response.private[:datadeft_auth_reason] == "pow_bad_request"
        assert {:ok, ^unread, _conn} = read_body(response)
      end
    end
  end

  test "a missing content type stays a shape error behind a pass-through parser", %{
    config: config
  } do
    parsers = Parsers.init(parsers: [:json], pass: ["*/*"], json_decoder: Jason)

    untyped =
      conn(:post, "/auth/pow/create", "{}")
      |> put_req_header("origin", @origin)
      |> Parsers.call(parsers)

    response = Plug.create(untyped, config)
    assert response.status == 400
    assert response.private[:datadeft_auth_reason] == "pow_bad_request"
  end

  test "rejects cross-origin, extra or repeated fields, media type, and overlong requests", %{
    config: config,
    keys: {secret, policy, ring},
    store: store
  } do
    base = post("/auth/pow/create", "{}")

    assert Plug.create(put_req_header(base, "origin", "https://elsewhere.example.test"), config).status ==
             400

    assert Plug.create(put_req_header(base, "content-type", "text/plain"), config).status == 400
    assert Plug.create(put_req_header(base, "sec-fetch-site", "cross-site"), config).status == 400

    assert Plug.create(post("/auth/pow/create", String.duplicate(" ", 1023) <> "{}"), config).status ==
             400

    for body <- [~s({"non":"0","non":"1"}), ~s({"dif":2}), "[]"] do
      assert Plug.validate(post("/auth/pow/validate", body), config).status == 400
    end

    service_clock = fn -> {:ok, @seconds} end

    for options <- [
          [cookie_path: "/; Secure"],
          [cookie_name: "DD_POW"],
          [insecure_local: true],
          [clock: service_clock],
          [clock: fn -> raise "clock" end]
        ] do
      assert {:error, :invalid_config} =
               Plug.new(@origin, secret, policy, ring, {__MODULE__, store}, options)
    end

    assert {:error, :invalid_config} =
             Plug.new("http://127.0.0.1:4000", secret, policy, ring, {__MODULE__, store},
               insecure_local: true,
               same_site: :none
             )
  end

  test "cookie paths are bounded and used verbatim in the response", %{
    keys: {secret, policy, ring},
    store: store
  } do
    configure = fn path ->
      Plug.new(@origin, secret, policy, ring, {__MODULE__, store}, cookie_path: path)
    end

    for path <- ["/", "/auth//pow", "/" <> String.duplicate("x", 127)] do
      assert {:ok, config} = configure.(path)
      response = conn(:get, "/gated") |> Plug.clear(config)

      assert get_resp_header(response, "set-cookie") == [
               "dd_pow=; Path=#{path}; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
             ]
    end

    for path <- [nil, "", "auth/pow", "/" <> String.duplicate("x", 128)] do
      assert configure.(path) == {:error, :invalid_config}
    end

    for char <- ["?", "#", "%", "\\", ",", ";", " ", "\t", "\r", "\n", <<0>>, "é"] do
      assert configure.("/auth" <> char <> "pow") == {:error, :invalid_config}
    end
  end

  def spend(store, _, _, _, _) do
    Agent.get_and_update(store, fn state ->
      result =
        if state.decision == :unavailable, do: {:error, :unavailable}, else: {:ok, state.decision}

      {result, %{state | calls: state.calls + 1}}
    end)
  end

  defp post(path, body) do
    conn(:post, path, body)
    |> put_req_header("origin", @origin)
    |> put_req_header("content-type", "application/json")
  end

  defp solved(challenge) do
    challenge
    |> Map.delete("dif")
    |> Map.merge(%{"non" => "89", "sol" => @solution})
    |> Jason.encode!()
  end
end
