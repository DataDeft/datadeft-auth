defmodule DatadeftAuth.MagicLink.Service.Admin do
  @moduledoc """
  Account administration over an audited repository and an injected Unix-second
  clock. Only call from an already-authorized admin workflow. There are no
  admin HTTP routes or application-specific authorization rules here.
  """

  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.Admin.{Actor, SessionSummary, UserSummary}
  alias DatadeftAuth.MagicLink.Service.{Dependency, UserId}

  @u64_max 18_446_744_073_709_551_615
  @clock_skew_secs 60

  @type repository :: {module(), term()}
  @type clock :: (-> {:ok, non_neg_integer()} | {:error, atom()})
  @type error ::
          :invalid_input | :not_found | :already_in_state | :conflict | :unavailable | :internal

  defmodule Event do
    @moduledoc "The append-only audit entry for one administrative change."
    @enforce_keys [:id, :at, :action, :user, :actor, :session]
    defstruct @enforce_keys
    @type t :: %__MODULE__{}
  end

  @type page(record) :: %{items: [record], next: binary() | nil}
  @type dependency_error :: {:error, :unavailable | :internal}
  @type write_result :: :ok | {:error, :conditional_write_failed | :unavailable | :internal}
  @callback get_user(term(), UserId.t()) :: {:ok, UserSummary.t() | nil} | dependency_error()
  @callback find_user_by_email(term(), Email.t()) ::
              {:ok, UserSummary.t() | nil} | dependency_error()
  @callback list_users(term(), binary() | nil, pos_integer()) ::
              {:ok, page(UserSummary.t())} | dependency_error()
  @callback list_sessions_for_user(term(), UserId.t()) ::
              {:ok, [SessionSummary.t()]} | dependency_error()
  @callback list_active_sessions(term(), non_neg_integer(), binary() | nil, pos_integer()) ::
              {:ok, page(SessionSummary.t())} | dependency_error()
  @callback list_admin_events(term(), UserId.t(), binary() | nil, pos_integer()) ::
              {:ok, page(Event.t())} | dependency_error()
  @callback set_user_disabled_audited(term(), Event.t(), non_neg_integer() | nil) ::
              write_result()
  @callback revoke_session_audited(term(), Event.t()) :: write_result()

  @doc "Strongly read an authoritative profile."
  @spec get_user(repository(), UserId.t()) :: {:ok, UserSummary.t() | nil} | {:error, error()}
  def get_user(repo, id) do
    with {:ok, id} <- checked_id(id), do: query(repo, :get_user, [id])
  end

  @doc "Look up an authoritative profile by exact normalized email."
  @spec find_user_by_email(repository(), Email.t()) ::
          {:ok, UserSummary.t() | nil} | {:error, error()}
  def find_user_by_email(repo, %Email{} = email) do
    case Email.from_normalized(Email.value(email)) do
      {:ok, email} -> query(repo, :find_user_by_email, [email])
      _ -> {:error, :invalid_input}
    end
  end

  def find_user_by_email(_, _), do: {:error, :invalid_input}

  @doc "List one filtered page of users. Continue while the opaque cursor is non-nil."
  @spec list_users(repository(), binary() | nil, non_neg_integer()) ::
          {:ok, page(UserSummary.t())} | {:error, error()}
  def list_users(repo, cursor, limit) do
    with {:ok, limit} <- page_limit(cursor, limit), do: query(repo, :list_users, [cursor, limit])
  end

  @doc "List one filtered page of unexpired, non-revoked session rows."
  @spec list_active_sessions(repository(), binary() | nil, non_neg_integer(), clock()) ::
          {:ok, page(SessionSummary.t())} | {:error, error()}
  def list_active_sessions(repo, cursor, limit, clock) do
    with {:ok, limit} <- page_limit(cursor, limit), {:ok, now} <- timestamp(clock) do
      query(repo, :list_active_sessions, [now, cursor, limit])
    end
  end

  @doc "List a user's sessions with their display status. Use live auth for authorization."
  @spec list_sessions_for_user(repository(), UserId.t(), clock()) ::
          {:ok, [{SessionSummary.t(), :active | :expired | :revoked}]} | {:error, error()}
  def list_sessions_for_user(repo, id, clock) do
    with {:ok, id} <- checked_id(id),
         {:ok, now} <- timestamp(clock),
         {:ok, sessions} <- query(repo, :list_sessions_for_user, [id]) do
      {:ok, Enum.map(sessions, &{&1, SessionSummary.status(&1, now)})}
    end
  end

  @doc "List one page of a user's audit trail, newest first."
  @spec list_admin_events(repository(), UserId.t(), binary() | nil, non_neg_integer()) ::
          {:ok, page(Event.t())} | {:error, error()}
  def list_admin_events(repo, id, cursor, limit) do
    with {:ok, id} <- checked_id(id), {:ok, limit} <- page_limit(cursor, limit) do
      query(repo, :list_admin_events, [id, cursor, limit])
    end
  end

  @doc "Permanently revoke one session belonging to the user, with an atomic audit entry."
  @spec revoke_session(repository(), UserId.t(), binary(), Actor.t(), clock()) ::
          :ok | {:error, error()}
  def revoke_session(repo, id, handle, actor, clock) do
    with {:ok, id, actor} <- inputs(id, actor),
         :ok <- check_handle(handle),
         {:ok, event} <- event(:revoke_session, id, actor, handle, clock) do
      case call(repo, :revoke_session_audited, [event]) do
        :ok -> :ok
        {:error, :conditional_write_failed} -> classify_revocation(repo, id, handle)
        error -> dependency_error(error)
      end
    end
  end

  @doc """
  Atomically disable and audit, then revoke all sessions that might still be
  usable. Returns how many sessions this call revoked. If revocation fails,
  the user remains disabled. Repeat to finish; every disable bumps the fence.
  """
  @spec disable_user(repository(), UserId.t(), Actor.t(), clock()) ::
          {:ok, non_neg_integer()} | {:error, error()}
  def disable_user(repo, id, actor, clock) do
    with {:ok, id, actor} <- inputs(id, actor),
         {:ok, event} <- event(:disable_user, id, actor, nil, clock),
         :ok <- disable(repo, event) do
      revoke_all(repo, id, actor, clock)
    end
  end

  @doc """
  Revoke old sessions before re-enabling. The final update and audit write
  require the version read before revocation. On conflict, re-read and decide
  again. On a dependency failure the last write may have committed.
  """
  @spec enable_user(repository(), UserId.t(), Actor.t(), clock()) :: :ok | {:error, error()}
  def enable_user(repo, id, actor, clock) do
    with {:ok, id, actor} <- inputs(id, actor),
         {:ok, version} <- disabled_version(repo, id),
         {:ok, _} <- revoke_all(repo, id, actor, clock),
         {:ok, event} <- event(:enable_user, id, actor, nil, clock) do
      enable(repo, event, version)
    end
  end

  @doc "End all sessions that may still validate. Revocation is final and audited per session."
  @spec revoke_all_sessions(repository(), UserId.t(), Actor.t(), clock()) ::
          {:ok, non_neg_integer()} | {:error, error()}
  def revoke_all_sessions(repo, id, actor, clock) do
    with {:ok, id, actor} <- inputs(id, actor), do: revoke_all(repo, id, actor, clock)
  end

  defp inputs(%UserId{} = id, %Actor{id: actor_id, reason: reason}) do
    with {:ok, id} <- checked_id(id),
         {:ok, actor} <- Actor.new(actor_id, reason) do
      {:ok, id, actor}
    else
      _ -> {:error, :invalid_input}
    end
  end

  defp inputs(_, _), do: {:error, :invalid_input}

  defp checked_id(%UserId{} = id) do
    case UserId.parse(UserId.value(id)) do
      {:ok, id} -> {:ok, id}
      _ -> {:error, :invalid_input}
    end
  end

  defp checked_id(_), do: {:error, :invalid_input}

  defp check_handle("sih_" <> hex) when byte_size(hex) == 64 do
    if Regex.match?(~r/\A[0-9a-f]{64}\z/, hex), do: :ok, else: {:error, :invalid_input}
  end

  defp check_handle(_), do: {:error, :invalid_input}

  defp classify_revocation(repo, id, handle) do
    with {:ok, sessions} <- query(repo, :list_sessions_for_user, [id]) do
      if Enum.any?(sessions, &(&1.handle == handle and not is_nil(&1.revoked_at_unix))),
        do: {:error, :already_in_state},
        else: {:error, :not_found}
    end
  end

  defp page_limit(cursor, limit) when limit in 0..4_294_967_295 do
    if is_nil(cursor) or
         (is_binary(cursor) and byte_size(cursor) in 1..1024 and
            Regex.match?(~r/\A[A-Za-z0-9_-]+\z/, cursor)),
       do: {:ok, min(max(limit, 1), 100)},
       else: {:error, :invalid_input}
  end

  defp page_limit(_, _), do: {:error, :invalid_input}

  defp query(repo, operation, args) do
    case call(repo, operation, args) do
      {:ok, _} = success -> success
      error -> dependency_error(error)
    end
  end

  defp disable(repo, event) do
    case call(repo, :set_user_disabled_audited, [event, nil]) do
      :ok -> :ok
      {:error, :conditional_write_failed} -> {:error, :not_found}
      error -> dependency_error(error)
    end
  end

  defp enable(repo, event, version) do
    case call(repo, :set_user_disabled_audited, [event, version]) do
      :ok -> :ok
      {:error, :conditional_write_failed} -> classify_enable_conflict(repo, event.user)
      error -> dependency_error(error)
    end
  end

  defp classify_enable_conflict(repo, id) do
    case disabled_version(repo, id) do
      {:ok, _} -> {:error, :conflict}
      error -> error
    end
  end

  defp disabled_version(repo, id) do
    case call(repo, :get_user, [id]) do
      {:ok, nil} ->
        {:error, :not_found}

      {:ok, %{disabled: false}} ->
        {:error, :already_in_state}

      {:ok, %{disabled: true, admin_version: version}} when version in 0..@u64_max ->
        {:ok, version}

      error ->
        dependency_error(error)
    end
  end

  defp revoke_all(repo, id, actor, clock) do
    with {:ok, now} <- timestamp(clock) do
      case call(repo, :list_sessions_for_user, [id]) do
        {:ok, sessions} when is_list(sessions) ->
          Enum.reduce_while(
            sessions,
            {:ok, 0},
            &revoke_if_live(&1, &2, repo, id, actor, clock, now)
          )

        error ->
          dependency_error(error)
      end
    end
  end

  defp revoke_if_live(
         %{revoked_at_unix: nil, expires_at_unix: expires, handle: handle},
         {:ok, count},
         repo,
         id,
         actor,
         clock,
         now
       )
       when expires in 0..@u64_max and expires + @clock_skew_secs >= now do
    result =
      with {:ok, event} <- event(:revoke_session, id, actor, handle, clock) do
        call(repo, :revoke_session_audited, [event])
      end

    case result do
      :ok -> {:cont, {:ok, count + 1}}
      {:error, :conditional_write_failed} -> {:cont, {:ok, count}}
      error -> {:halt, dependency_error(error)}
    end
  end

  defp revoke_if_live(%{revoked_at_unix: nil, expires_at_unix: expires}, acc, _, _, _, _, now)
       when expires in 0..@u64_max and expires + @clock_skew_secs < now,
       do: {:cont, acc}

  defp revoke_if_live(%{revoked_at_unix: revoked}, acc, _, _, _, _, _)
       when revoked in 0..@u64_max,
       do: {:cont, acc}

  defp revoke_if_live(_, _, _, _, _, _, _), do: {:halt, {:error, :internal}}

  defp event(action, id, actor, session, clock) do
    with {:ok, random_id} <- event_id(),
         {:ok, now} <- timestamp(clock) do
      {:ok,
       %Event{id: random_id, at: now, action: action, user: id, actor: actor, session: session}}
    end
  end

  defp event_id do
    {:ok, "evt-" <> Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)}
  rescue
    _ -> {:error, :unavailable}
  end

  # Admin keeps its own rescue: a raising clock is :unavailable, not a crash.
  defp timestamp(clock) when is_function(clock, 0) do
    Dependency.now(clock, [:unavailable, :rate_limited])
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  defp timestamp(_), do: {:error, :invalid_input}

  defp call({module, state}, function, args) when is_atom(module) do
    apply(module, function, [state | args])
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  defp call(_, _, _), do: {:error, :internal}

  defp dependency_error({:error, error}) when error in [:unavailable, :rate_limited],
    do: {:error, :unavailable}

  defp dependency_error(_), do: {:error, :internal}
end

defimpl Inspect, for: DatadeftAuth.MagicLink.Service.Admin.Event do
  def inspect(_, _), do: "#DatadeftAuth.MagicLink.Service.Admin.Event<redacted>"
end
