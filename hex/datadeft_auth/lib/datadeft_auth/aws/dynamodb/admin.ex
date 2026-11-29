defmodule DatadeftAuth.AWS.DynamoDB.Admin do
  @moduledoc """
  DynamoDB repository for `DatadeftAuth.MagicLink.Service.Admin`. Pass
  `{DatadeftAuth.AWS.DynamoDB.Admin, store}` to the service. The transactions
  below are trusted service IO, not client-facing authorization.
  """
  @behaviour DatadeftAuth.MagicLink.Service.Admin
  import DatadeftAuth.AWS.DynamoDB.Items, only: [number: 1, string: 1]
  alias DatadeftAuth.AWS.DynamoDB.{Items, Keys, Rotation}
  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.Admin.{Actor, Event, SessionSummary, UserSummary}
  alias DatadeftAuth.MagicLink.Service.UserId

  @u64_max 18_446_744_073_709_551_615
  @profile_condition "entity_type = :profile AND user_id = :user"
  @session_prefix "SESSION#"

  @impl true
  @doc false
  def get_user(store, id) do
    case Rotation.get(store, Keys.profile(id)) do
      {:ok, nil} -> {:ok, nil}
      {:ok, item} -> user(item, id)
      error -> error
    end
  end

  @impl true
  @doc false
  def find_user_by_email(store, email) do
    with {:ok, item, _} <- Rotation.get_with_fallback(store, &Keys.user_email(&1, email)) do
      if is_nil(item), do: {:ok, nil}, else: user_from_lookup(store, email, item)
    end
  end

  @impl true
  @doc false
  def list_users(store, cursor, limit) do
    page(
      store,
      "Scan",
      %{
        "FilterExpression" => "entity_type = :profile",
        "ExpressionAttributeValues" => %{":profile" => string("user_profile")}
      },
      cursor,
      limit,
      nil,
      &parse_user/1
    )
  end

  @impl true
  @doc false
  def list_active_sessions(store, now, cursor, limit) do
    page(
      store,
      "Scan",
      %{
        "FilterExpression" =>
          "entity_type = :session AND expires_at_unix >= :now AND attribute_not_exists(revoked_at_unix)",
        "ExpressionAttributeValues" => %{":session" => string("session"), ":now" => number(now)}
      },
      cursor,
      limit,
      nil,
      &parse_session/1
    )
  end

  @impl true
  @doc false
  def list_admin_events(store, id, cursor, limit) do
    pk = "AUDIT#" <> UserId.value(id)
    page(store, "Query", by_prefix(pk, "EVENT#"), cursor, limit, pk, &parse_event(&1, id))
  end

  @impl true
  @doc false
  def list_sessions_for_user(store, id), do: list_sessions(store, id, nil, [])

  @impl true
  @doc false
  def set_user_disabled_audited(store, %Event{session: nil} = event, version) do
    with {:ok, fields, values} <- profile_update(event, version) do
      update =
        Map.merge(fields, %{
          "Key" => Keys.profile(event.user),
          "ExpressionAttributeValues" =>
            Map.merge(values, %{
              ":profile" => string("user_profile"),
              ":user" => string(UserId.value(event.user)),
              ":at" => number(event.at)
            })
        })

      transact(store, event, update)
    end
  end

  def set_user_disabled_audited(_, _, _), do: {:error, :internal}

  @impl true
  @doc false
  def revoke_session_audited(store, %Event{action: :revoke_session} = event) do
    with {:ok, handle} <- handle(event.session) do
      update = %{
        "Key" => Keys.session(handle),
        "UpdateExpression" => "SET revoked_at_unix = :at, revoked_by = :actor",
        "ConditionExpression" =>
          "entity_type = :session AND user_id = :user AND attribute_not_exists(revoked_at_unix)",
        "ExpressionAttributeValues" => %{
          ":at" => number(event.at),
          ":actor" => string(event.actor.id),
          ":session" => string("session"),
          ":user" => string(UserId.value(event.user))
        }
      }

      transact(store, event, update)
    end
  end

  def revoke_session_audited(_, _), do: {:error, :internal}

  defp profile_update(%Event{action: :disable_user, actor: %{id: actor}}, nil) do
    {:ok,
     %{
       "ConditionExpression" => @profile_condition,
       "UpdateExpression" =>
         "SET disabled = :true, disabled_at_unix = if_not_exists(disabled_at_unix, :at), disabled_by = if_not_exists(disabled_by, :actor) ADD admin_version :one"
     }, %{":true" => %{"BOOL" => true}, ":actor" => string(actor), ":one" => number(1)}}
  end

  defp profile_update(%Event{action: :enable_user}, expected)
       when is_integer(expected) and expected >= 0 and expected < @u64_max do
    values = %{
      ":true" => %{"BOOL" => true},
      ":false" => %{"BOOL" => false},
      ":next" => number(expected + 1)
    }

    {condition, values} =
      if expected == 0 do
        {"attribute_not_exists(admin_version)", values}
      else
        {"admin_version = :expected", Map.put(values, ":expected", number(expected))}
      end

    {:ok,
     %{
       "ConditionExpression" => @profile_condition <> " AND disabled = :true AND " <> condition,
       "UpdateExpression" =>
         "SET disabled = :false, sessions_valid_after_unix = :at, admin_version = :next REMOVE disabled_at_unix, disabled_by"
     }, values}
  end

  defp profile_update(_, _), do: {:error, :internal}

  defp transact(store, event, update) do
    audit = %{
      "Item" => event_item(event),
      "ConditionExpression" => "attribute_not_exists(pk)",
      "TableName" => store.table
    }

    input = %{
      "ClientRequestToken" => event.id,
      "TransactItems" => [
        %{"Update" => Map.put(update, "TableName", store.table)},
        %{"Put" => audit}
      ]
    }

    case request(store, "TransactWriteItems", input) do
      {:ok, _} ->
        :ok

      {:error, {:transaction_canceled, ["ConditionalCheckFailed", audit]}}
      when audit in [nil, "None"] ->
        {:error, :conditional_write_failed}

      {:error, {:transaction_canceled, _}} ->
        {:error, :unavailable}

      {:error, reason} when reason in [:internal, :unavailable] ->
        {:error, reason}

      _ ->
        {:error, :internal}
    end
  end

  defp event_item(event) do
    id = UserId.value(event.user)
    time = event.at |> Integer.to_string() |> String.pad_leading(20, "0")

    %{
      "pk" => string("AUDIT#" <> id),
      "sk" => string("EVENT#" <> time <> "#" <> event.id),
      "entity_type" => string("admin_event"),
      "event_id" => string(event.id),
      "at_unix" => number(event.at),
      "action" => string(Atom.to_string(event.action)),
      "user_id" => string(id),
      "actor_id" => string(event.actor.id)
    }
    |> put_optional("actor_reason", event.actor.reason)
    |> put_optional("session_handle", event.session)
  end

  defp put_optional(item, _key, nil), do: item
  defp put_optional(item, key, value), do: Map.put(item, key, string(value))

  defp list_sessions(store, id, start, acc) do
    pk = "USER#" <> UserId.value(id)

    query = pk |> by_prefix(@session_prefix) |> put_start_key(start)

    with {:ok, output} <- request(store, "Query", query),
         {:ok, acc} <- collect_sessions(store, id, Map.get(output, "Items", []), acc) do
      case output["LastEvaluatedKey"] do
        key when is_nil(key) or key == %{} ->
          {:ok, Enum.reverse(acc)}

        %{"pk" => %{"S" => ^pk}, "sk" => %{"S" => "SESSION#" <> _}} = key when key != start ->
          list_sessions(store, id, key, acc)

        _ ->
          {:error, :internal}
      end
    end
  end

  defp by_prefix(pk, prefix) do
    %{
      "KeyConditionExpression" => "pk = :pk AND begins_with(sk, :prefix)",
      "ExpressionAttributeValues" => %{":pk" => string(pk), ":prefix" => string(prefix)},
      "ConsistentRead" => true,
      "ScanIndexForward" => false
    }
  end

  defp page(store, operation, query, cursor, limit, partition, parse) do
    with {:ok, start} <- decode_cursor(cursor, partition),
         input = query |> Map.put("Limit", limit) |> put_start_key(start),
         {:ok, output} <- request(store, operation, input),
         {:ok, items} <- parse_items(Map.get(output, "Items", []), parse),
         {:ok, next} <- encode_cursor(output["LastEvaluatedKey"], partition) do
      {:ok, %{items: items, next: next}}
    end
  end

  defp put_start_key(query, nil), do: query
  defp put_start_key(query, start), do: Map.put(query, "ExclusiveStartKey", start)

  defp decode_cursor(nil, _), do: {:ok, nil}

  defp decode_cursor(cursor, partition) do
    with {:ok, raw} <- Base.url_decode64(cursor, padding: false),
         ^cursor <- Base.url_encode64(raw, padding: false),
         [pk, sk] <- :binary.split(raw, "\n", [:global]),
         true <- cursor_keys?(pk, sk, partition) do
      {:ok, %{"pk" => string(pk), "sk" => string(sk)}}
    else
      _ -> {:error, :internal}
    end
  end

  defp encode_cursor(key, _) when is_nil(key) or key == %{}, do: {:ok, nil}

  defp encode_cursor(%{"pk" => %{"S" => pk}, "sk" => %{"S" => sk}}, partition) do
    if cursor_keys?(pk, sk, partition) do
      {:ok, Base.url_encode64(pk <> "\n" <> sk, padding: false)}
    else
      {:error, :internal}
    end
  end

  defp encode_cursor(_, _), do: {:error, :internal}

  defp cursor_keys?(pk, sk, partition) do
    (is_nil(partition) or pk == partition) and
      Enum.all?([pk, sk], fn value ->
        is_binary(value) and byte_size(value) in 1..383 and
          String.valid?(value) and not String.contains?(value, "\n")
      end)
  end

  defp parse_items(items, parse) when is_list(items) do
    Enum.reduce_while(items, {:ok, []}, fn
      item, {:ok, acc} when is_map(item) ->
        case parse.(item) do
          {:ok, entry} -> {:cont, {:ok, [entry | acc]}}
          error -> {:halt, error}
        end

      _, _ ->
        {:halt, {:error, :internal}}
    end)
    |> case do
      {:ok, items} -> {:ok, Enum.reverse(items)}
      error -> error
    end
  end

  defp parse_items(_, _), do: {:error, :internal}

  defp parse_user(item) do
    with {:ok, raw} <- Items.required_string(item, "user_id"),
         {:ok, id} <- UserId.parse(raw) do
      user(item, id)
    else
      _ -> {:error, :internal}
    end
  end

  defp parse_session(item) do
    with {:ok, raw} <- Items.required_string(item, "user_id"),
         {:ok, id} <- UserId.parse(raw),
         {:ok, "SESSION#" <> handle} <- Items.required_string(item, "pk"),
         {:ok, handle} <- handle(handle) do
      session(item, id, handle)
    else
      _ -> {:error, :internal}
    end
  end

  defp parse_event(item, id) do
    expected = UserId.value(id)

    with {:ok, "admin_event"} <- Items.required_string(item, "entity_type"),
         {:ok, ^expected} <- Items.required_string(item, "user_id"),
         {:ok, "evt-" <> hex = event_id} <- Items.required_string(item, "event_id"),
         true <- Regex.match?(~r/\A[0-9a-f]{32}\z/, hex),
         {:ok, raw} <- Items.required_string(item, "action"),
         {:ok, action} <- parse_action(raw),
         {:ok, at} <- Items.required_u64(item, "at_unix"),
         {:ok, actor} <- Items.required_string(item, "actor_id"),
         {:ok, reason} <- Items.optional_string(item, "actor_reason"),
         {:ok, handle} <- Items.optional_string(item, "session_handle"),
         {:ok, session} <- if(is_nil(handle), do: {:ok, nil}, else: handle(handle)) do
      # Retain history even if new actor input constraints tighten.
      {:ok,
       %Event{
         id: event_id,
         at: at,
         action: action,
         user: id,
         actor: %Actor{id: actor, reason: reason},
         session: session
       }}
    else
      _ -> {:error, :internal}
    end
  end

  defp parse_action("disable_user"), do: {:ok, :disable_user}
  defp parse_action("enable_user"), do: {:ok, :enable_user}
  defp parse_action("revoke_session"), do: {:ok, :revoke_session}
  defp parse_action(_), do: {:error, :internal}

  defp user_from_lookup(store, email, item) do
    with {:ok, "user_email_lookup"} <- Items.required_string(item, "entity_type"),
         {:ok, raw} <- Items.required_string(item, "user_id"),
         {:ok, id} <- UserId.parse(raw) do
      case get_user(store, id) do
        {:ok, %UserSummary{email: ^email}} = result -> result
        {:ok, nil} = result -> result
        {:error, _} = error -> error
        _ -> {:error, :internal}
      end
    else
      _ -> {:error, :internal}
    end
  end

  defp collect_sessions(store, id, entries, acc) when is_list(entries) do
    Enum.reduce_while(entries, {:ok, acc}, fn entry, {:ok, acc} ->
      case fetch_index_session(store, id, entry) do
        {:ok, nil} -> {:cont, {:ok, acc}}
        {:ok, session} -> {:cont, {:ok, [session | acc]}}
        error -> {:halt, error}
      end
    end)
  end

  defp collect_sessions(_, _, _, _), do: {:error, :internal}

  defp fetch_index_session(store, id, %{"sk" => %{"S" => "SESSION#" <> suffix}}) do
    with [_time, raw] <- :binary.split(suffix, "#"),
         {:ok, handle} <- handle(raw) do
      case Rotation.get(store, Keys.session(handle)) do
        {:ok, nil} -> {:ok, nil}
        {:ok, item} -> session(item, id, handle)
        error -> error
      end
    else
      _ -> {:error, :internal}
    end
  end

  defp fetch_index_session(_, _, _), do: {:error, :internal}

  defp session(item, id, handle) do
    expected_user = UserId.value(id)
    expected_pk = @session_prefix <> handle

    with {:ok, "session"} <- Items.required_string(item, "entity_type"),
         {:ok, ^expected_user} <- Items.required_string(item, "user_id"),
         {:ok, ^expected_pk} <- Items.required_string(item, "pk"),
         {:ok, email} <- Items.required_string(item, "email_normalized"),
         {:ok, email} <- Email.from_normalized(email),
         {:ok, created} <- Items.required_u64(item, "created_at_unix"),
         {:ok, expires} <- Items.required_u64(item, "expires_at_unix"),
         {:ok, revoked} <- Items.optional_u64(item, "revoked_at_unix"),
         {:ok, by} <- Items.optional_string(item, "revoked_by") do
      {:ok,
       %SessionSummary{
         handle: handle,
         user_id: id,
         email: email,
         created_at_unix: created,
         expires_at_unix: expires,
         revoked_at_unix: revoked,
         revoked_by: by
       }}
    else
      _ -> {:error, :internal}
    end
  end

  defp user(item, id) do
    expected = UserId.value(id)

    with {:ok, "user_profile"} <- Items.required_string(item, "entity_type"),
         {:ok, ^expected} <- Items.required_string(item, "user_id"),
         {:ok, email} <- Items.required_string(item, "email_normalized"),
         {:ok, email} <- Email.from_normalized(email),
         {:ok, disabled} <- Items.required_bool(item, "disabled"),
         {:ok, version} <- Items.optional_u64(item, "admin_version"),
         {:ok, disabled_at} <- Items.optional_u64(item, "disabled_at_unix"),
         {:ok, disabled_by} <- Items.optional_string(item, "disabled_by"),
         {:ok, terms} <- Items.optional_string(item, "terms_version"),
         {:ok, privacy} <- Items.optional_string(item, "privacy_version"),
         {:ok, consent} <- Items.optional_u64(item, "consented_at_unix") do
      {:ok,
       %UserSummary{
         user_id: id,
         email: email,
         disabled: disabled,
         admin_version: version || 0,
         disabled_at_unix: disabled_at,
         disabled_by: disabled_by,
         terms_version: terms,
         privacy_version: privacy,
         consented_at_unix: consent
       }}
    else
      _ -> {:error, :internal}
    end
  end

  defp handle("sih_" <> hex = handle) when byte_size(hex) == 64 do
    if Regex.match?(~r/\A[0-9a-f]{64}\z/, hex), do: {:ok, handle}, else: {:error, :internal}
  end

  defp handle(_), do: {:error, :internal}

  defp request(store, operation, input) do
    {module, state} = store.client

    input =
      if operation == "TransactWriteItems",
        do: input,
        else: Map.put(input, "TableName", store.table)

    case module.request(state, operation, input) do
      {:ok, output} when is_map(output) -> {:ok, output}
      {:error, {:transaction_canceled, _}} = error when operation == "TransactWriteItems" -> error
      {:error, reason} when reason in [:internal, :unavailable] -> {:error, reason}
      _ -> {:error, :internal}
    end
  end
end
