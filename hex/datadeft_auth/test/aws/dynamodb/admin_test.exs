defmodule DatadeftAuth.AWS.DynamoDB.AdminTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.{DynamoDB, StorageKey}
  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.{Admin, UserId}
  alias DatadeftAuth.MagicLink.Service.Admin.Actor
  alias DatadeftAuth.Test.{AwsCredentials, LocalDynamo}

  defmodule Client do
    def request(owner, operation, input) do
      send(owner, {:request, operation, input})

      receive do
        {:reply, result} -> result
      after
        1_000 -> {:error, :unavailable}
      end
    end
  end

  @user "usr-0123456789abcdef0123456789abcdef"
  @handle "sih_" <> String.duplicate("ac", 32)
  @old_handle "sih_" <> String.duplicate("db", 32)
  @profile %{"pk" => %{"S" => "USERID#" <> @user}, "sk" => %{"S" => "PROFILE"}}

  test "admin input is capped and invisible controls are refused" do
    assert {:ok, actor} = Actor.new("admin@example.test", "synthetic reason")
    refute inspect(actor) =~ "synthetic reason"
    refute inspect(actor) =~ "admin@example.test"

    for {id, reason} <- [
          {"", nil},
          {"x\r", nil},
          {"x", "a\u202eb"},
          {"x", String.duplicate("ü", 257)}
        ] do
      assert {:error, :invalid_input} = Actor.new(id, reason)
    end

    {:ok, id} = UserId.parse(@user)
    unused = {__MODULE__, :no_repository_call}

    for handle <- [
          "sih_" <> String.duplicate("AC", 32),
          "sih_" <> String.duplicate("a", 63),
          "sid_" <> String.duplicate("ac", 32),
          nil
        ] do
      assert Admin.revoke_session(unused, id, handle, actor, fn -> {:ok, 100} end) ==
               {:error, :invalid_input}
    end
  end

  test "admin reads refuse malformed stored identities" do
    {:ok, key} = StorageKey.new(<<1::256>>)
    {:ok, store} = DynamoDB.new("synthetic-auth", key, {Client, self()})
    {:ok, id} = UserId.parse(@user)
    {:ok, email} = Email.normalize("synthetic@example.test")
    reply = fn result -> send(self(), {:reply, {:ok, result}}) end

    profile =
      Map.merge(@profile, %{
        "entity_type" => %{"S" => "user_profile"},
        "user_id" => %{"S" => @user},
        "email_normalized" => %{"S" => "synthetic@example.test"},
        "disabled" => %{"BOOL" => false}
      })

    session =
      Map.merge(session_key(@handle), %{
        "entity_type" => %{"S" => "session"},
        "user_id" => %{"S" => @user},
        "email_normalized" => %{"S" => "synthetic@example.test"},
        "created_at_unix" => %{"N" => "100"},
        "expires_at_unix" => %{"N" => "200"}
      })

    lookup = %{"entity_type" => %{"S" => "user_email_lookup"}, "user_id" => %{"S" => @user}}

    reply.(%{"Items" => [profile]})
    assert {:ok, %{items: [%{user_id: ^id}]}} = DynamoDB.Admin.list_users(store, nil, 100)
    reply.(%{"Items" => [session]})

    assert {:ok, %{items: [%{user_id: ^id}]}} =
             DynamoDB.Admin.list_active_sessions(store, 150, nil, 100)

    reply.(%{"Item" => profile})
    assert {:ok, %{user_id: ^id}} = DynamoDB.Admin.get_user(store, id)
    reply.(%{"Item" => lookup})
    reply.(%{"Item" => profile})
    assert {:ok, %{user_id: ^id}} = DynamoDB.Admin.find_user_by_email(store, email)

    for {field, value} <- [
          {"user_id", %{"S" => "usr_legacy"}},
          {"user_id", %{"S" => @user, "N" => "1"}},
          {"email_normalized", %{"S" => "Synthetic@example.test"}},
          {"email_normalized", %{"S" => "synthetic@example.test", "N" => "1"}}
        ] do
      reply.(%{"Items" => [Map.put(profile, field, value)]})
      assert DynamoDB.Admin.list_users(store, nil, 100) == {:error, :internal}
      reply.(%{"Items" => [Map.put(session, field, value)]})
      assert DynamoDB.Admin.list_active_sessions(store, 150, nil, 100) == {:error, :internal}
      reply.(%{"Item" => Map.put(profile, field, value)})
      assert DynamoDB.Admin.get_user(store, id) == {:error, :internal}
    end

    for value <- [%{"S" => "usr_legacy"}, %{"S" => @user, "N" => "1"}] do
      reply.(%{"Item" => Map.put(lookup, "user_id", value)})
      assert DynamoDB.Admin.find_user_by_email(store, email) == {:error, :internal}
    end

    refute_received {:reply, _}
  end

  @tag :dynamodb
  test "disable and enable append atomic audit events, fence stale enables, and never revive old sessions" do
    endpoint = System.fetch_env!("DYNAMODB_LOCAL_ENDPOINT")
    table = "admin-" <> Base.encode16(:crypto.strong_rand_bytes(8), case: :lower)
    setup_table(endpoint, table)
    on_exit(fn -> LocalDynamo.request(endpoint, "DeleteTable", %{"TableName" => table}) end)

    {:ok, key} = StorageKey.new(<<1::256>>)
    {:ok, {client, state} = signed} = LocalDynamo.signed(endpoint, AwsCredentials.start())
    {:ok, store} = DynamoDB.new(table, key, signed)
    {:ok, id} = UserId.parse(@user)
    {:ok, actor} = Actor.new("synthetic-admin", "synthetic reason")
    {:ok, later} = Actor.new("another-admin")

    request = fn op, input -> client.request(state, op, Map.put(input, "TableName", table)) end
    read = fn key -> request.("GetItem", %{"Key" => key, "ConsistentRead" => true}) end
    put = fn item -> assert {:ok, _} = request.("PutItem", %{"Item" => item}) end
    at = fn now -> fn -> {:ok, now} end end

    assert {:error, :not_found} = Admin.disable_user({DynamoDB.Admin, store}, id, actor, at.(120))
    assert {:ok, %{"Count" => 0}} = request.("Scan", %{})

    put.(
      Map.merge(@profile, %{
        "entity_type" => %{"S" => "user_profile"},
        "user_id" => %{"S" => @user},
        "email_normalized" => %{"S" => "synthetic@example.test"},
        "disabled" => %{"BOOL" => false}
      })
    )

    # This login node's clock is ahead of the admin clock. Relying only on the
    # re-enable timestamp would revive this session after a failed disable.
    seed_session(put, @handle, 250, 400)
    seed_session(put, @old_handle, 1, 30)

    fault = fn
      "Query", _ -> {:error, :unavailable}
      op, input -> client.request(state, op, input)
    end

    {:ok, interrupted} = DynamoDB.new(table, key, {__MODULE__, fault})

    assert {:error, :unavailable} =
             Admin.disable_user({DynamoDB.Admin, interrupted}, id, actor, at.(120))

    assert {:ok, false} = DynamoDB.is_session_owner_active(store, id, 250)

    assert {:error, :unavailable} =
             Admin.enable_user({DynamoDB.Admin, interrupted}, id, actor, at.(125))

    assert {:ok, false} = DynamoDB.is_session_owner_active(store, id, 250)

    race = fn
      "Query", input ->
        assert {:ok, 1} = Admin.disable_user({DynamoDB.Admin, store}, id, later, at.(130))
        client.request(state, "Query", input)

      op, input ->
        client.request(state, op, input)
    end

    {:ok, raced} = DynamoDB.new(table, key, {__MODULE__, race})
    assert {:error, :conflict} = Admin.enable_user({DynamoDB.Admin, raced}, id, actor, at.(135))

    assert {:ok, %{"Item" => disabled}} = read.(@profile)
    assert disabled["admin_version"] == %{"N" => "2"}
    assert disabled["disabled_at_unix"] == %{"N" => "120"}
    assert disabled["disabled_by"] == %{"S" => "synthetic-admin"}
    assert {:ok, false} = DynamoDB.is_session_owner_active(store, id, 250)

    assert :ok = Admin.enable_user({DynamoDB.Admin, store}, id, actor, at.(140))

    assert {:error, :already_in_state} =
             Admin.enable_user({DynamoDB.Admin, store}, id, actor, at.(145))

    assert {:ok, false} = DynamoDB.is_session_owner_active(store, id, 139)
    assert {:ok, true} = DynamoDB.is_session_owner_active(store, id, 140)
    assert {:ok, %{"Item" => enabled}} = read.(@profile)
    assert enabled["admin_version"] == %{"N" => "3"}
    refute Map.has_key?(enabled, "disabled_at_unix")
    refute Map.has_key?(enabled, "disabled_by")

    assert {:ok, %{"Item" => revoked}} = read.(session_key(@handle))
    assert revoked["revoked_at_unix"] == %{"N" => "130"}
    assert revoked["revoked_by"] == %{"S" => "another-admin"}
    assert {:ok, %{"Item" => expired}} = read.(session_key(@old_handle))
    refute Map.has_key?(expired, "revoked_at_unix")

    assert {:ok, %{"Items" => events}} =
             request.("Query", %{
               "KeyConditionExpression" => "pk = :pk",
               "ExpressionAttributeValues" => %{":pk" => %{"S" => "AUDIT#" <> @user}},
               "ConsistentRead" => true
             })

    assert Enum.frequencies_by(events, & &1["action"]["S"]) == %{
             "disable_user" => 2,
             "revoke_session" => 1,
             "enable_user" => 1
           }

    for event <- events do
      assert event["entity_type"] == %{"S" => "admin_event"}
      assert event["user_id"] == %{"S" => @user}
      assert %{"S" => "evt-" <> hex} = event["event_id"]
      assert hex =~ ~r/\A[0-9a-f]{32}\z/
      time = String.pad_leading(event["at_unix"]["N"], 20, "0")
      assert event["sk"] == %{"S" => "EVENT#" <> time <> "#evt-" <> hex}
      refute Map.has_key?(event, "ttl")
    end

    repo = {DynamoDB.Admin, store}
    assert {:ok, %{disabled: false, admin_version: 3}} = Admin.get_user(repo, id)
    assert {:ok, %{items: [%{user_id: ^id}]}} = Admin.list_users(repo, nil, 100)

    assert {:ok, [{revoked, :revoked}, {old, :expired}]} =
             Admin.list_sessions_for_user(repo, id, at.(140))

    assert Admin.SessionSummary.display_id(revoked) == "sess-acacacac"
    assert old.handle == @old_handle
    assert {:ok, %{items: []}} = Admin.list_active_sessions(repo, nil, 100, at.(140))

    assert {:ok, %{items: [%{action: :enable_user}], next: next}} =
             Admin.list_admin_events(repo, id, nil, 1)

    assert {:ok, %{items: remaining, next: nil}} =
             Admin.list_admin_events(repo, id, next, 100)

    assert Enum.map(remaining, & &1.action) |> Enum.frequencies() == %{
             disable_user: 2,
             revoke_session: 1
           }

    {:ok, other} = UserId.parse("usr-" <> String.duplicate("f", 32))
    assert {:error, :internal} = Admin.list_admin_events(repo, other, next, 100)
    assert {:error, :already_in_state} = Admin.revoke_session(repo, id, @handle, actor, at.(150))
    assert {:error, :not_found} = Admin.revoke_session(repo, other, @handle, actor, at.(150))
    assert :ok = Admin.revoke_session(repo, id, @old_handle, actor, at.(150))
  end

  def request(fun, op, input), do: fun.(op, input)

  defp session_key(handle),
    do: %{"pk" => %{"S" => "SESSION#" <> handle}, "sk" => %{"S" => "SESSION"}}

  defp seed_session(put, handle, created, expires) do
    put.(
      Map.merge(session_key(handle), %{
        "entity_type" => %{"S" => "session"},
        "user_id" => %{"S" => @user},
        "email_normalized" => %{"S" => "synthetic@example.test"},
        "created_at_unix" => %{"N" => Integer.to_string(created)},
        "expires_at_unix" => %{"N" => Integer.to_string(expires)}
      })
    )

    put.(%{
      "pk" => %{"S" => "USER#" <> @user},
      "sk" => %{"S" => "SESSION#" <> Integer.to_string(created) <> "#" <> handle},
      "entity_type" => %{"S" => "user_session_index"}
    })
  end

  defp setup_table(endpoint, table) do
    assert {:ok, _} =
             LocalDynamo.request(endpoint, "CreateTable", %{
               "TableName" => table,
               "AttributeDefinitions" => [
                 %{"AttributeName" => "pk", "AttributeType" => "S"},
                 %{"AttributeName" => "sk", "AttributeType" => "S"}
               ],
               "KeySchema" => [
                 %{"AttributeName" => "pk", "KeyType" => "HASH"},
                 %{"AttributeName" => "sk", "KeyType" => "RANGE"}
               ],
               "BillingMode" => "PAY_PER_REQUEST"
             })
  end
end
