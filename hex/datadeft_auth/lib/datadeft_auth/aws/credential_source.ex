defmodule DatadeftAuth.AWS.CredentialSource do
  @moduledoc """
  The only way to give `DatadeftAuth.AWS.Client` credentials. A supervised
  process obtains temporary credentials from one source and keeps them fresh:

    * `:ecs_task_role`: the ECS task role. The ECS agent must provide a valid
      `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or startup fails. Never uses
      EC2 instance metadata.
    * `:ec2_instance_profile`: the EC2 instance profile through IMDSv2 only.
      Use this for services running directly on EC2. Startup refuses known
      ECS and container identity markers instead of using a host or node role.
    * `{:sso_profile, name}`: an IAM Identity Center profile in
      `~/.aws/config`, using the token cache an SSO login writes to
      `~/.aws/sso/cache`. Expiring `sso_session` tokens are refreshed and
      written back on inets 9.6.1 or later. On older inets, sign in again when
      the cached token is no longer usable. Profiles with static keys,
      `credential_process`, assume-role or web identity settings are refused.

  The configuration selects exactly one source. There is no autodetection
  or fallback, no way to pass keys directly, and nothing is executed. Add
  the source before anything that uses the client:

      children = [
        {DatadeftAuth.AWS.CredentialSource, name: MyApp.AwsCredentials, source: :ecs_task_role},
        MyApp.Repo
      ]

      {:ok, client} = DatadeftAuth.AWS.Client.new("eu-central-1", MyApp.AwsCredentials)

  Credentials are fetched when the process starts and refreshed 5 minutes
  before they expire. A failed refresh is retried with backoff (1 s doubling
  to 30 s) while the current credentials stay usable. A request finds them in
  an ETS table without any I/O. Credentials expiring within 60 seconds are
  never handed out. When none are usable, callers wait for one refresh at a
  time; after a failed refresh they get `{:error, :unavailable}` at once until
  a backoff retry succeeds. A bad configuration fails `start_link/1`; a source
  that is temporarily unreachable does not.
  """

  use GenServer

  alias DatadeftAuth.AWS.Credentials
  alias DatadeftAuth.AWS.CredentialSource.{HTTP, InstanceRole, SSOProfile}

  @refresh_before 300
  @usable_margin 60
  @min_interval 30_000
  @max_interval 3_600_000
  @retry_cap 30_000
  # A refresh makes at most three requests of at most 5 s each.
  @call_timeout 20_000

  @type name :: atom()
  @type source :: :ecs_task_role | :ec2_instance_profile | {:sso_profile, String.t()}

  @doc false
  def child_spec(opts) do
    %{id: {__MODULE__, Keyword.get(opts, :name)}, start: {__MODULE__, :start_link, [opts]}}
  end

  @doc """
  Start a source registered under `:name` (an atom, also the `Client.new/3`
  argument) for `:source`. Returns `{:error, :invalid_config}` for a bad name
  or source, a missing or invalid ECS path, an EC2 source in a detected
  container environment, or an unreadable or unsupported SSO profile.
  """
  @spec start_link(keyword()) :: GenServer.on_start() | {:error, :invalid_config}
  def start_link(opts), do: start_link(opts, [])

  # Tests replace the HTTP client, the clock, the ECS credentials path and the
  # AWS directory here; applications get start_link/1 only.
  @doc false
  def start_link(opts, seams) do
    with true <- Keyword.keyword?(opts) and Keyword.keyword?(seams),
         {:ok, opts} <- Keyword.validate(opts, [:name, :source]),
         {:ok, seams} <-
           Keyword.validate(seams,
             http: &HTTP.request/5,
             clock: &__MODULE__.now/0,
             ecs_relative_uri: :environment,
             aws_dir: :home
           ),
         true <-
           name?(opts[:name]) and is_function(seams[:http], 5) and
             is_function(seams[:clock], 0),
         {:ok, fetch} <- fetcher(opts[:source], seams) do
      GenServer.start_link(__MODULE__, {opts[:name], fetch, seams[:clock]}, name: opts[:name])
    else
      _ -> {:error, :invalid_config}
    end
  end

  # {module, function, args} rather than a closure, so a code reload never
  # leaves the process holding a fun from a purged module.
  defp fetcher(:ecs_task_role, seams) do
    with {:ok, path} <- InstanceRole.ecs_path(seams[:ecs_relative_uri]),
         do: {:ok, {InstanceRole, :fetch_ecs, [path, seams[:http]]}}
  end

  defp fetcher(:ec2_instance_profile, seams) do
    if InstanceRole.ec2_allowed?(),
      do: {:ok, {InstanceRole, :fetch_ec2, [seams[:http]]}},
      else: {:error, :invalid_config}
  end

  defp fetcher({:sso_profile, name}, seams) do
    with {:ok, dir} <- aws_dir(seams[:aws_dir]),
         {:ok, profile} <- SSOProfile.resolve(dir, name),
         do: {:ok, {SSOProfile, :fetch, [profile, seams[:http], seams[:clock]]}}
  end

  defp fetcher(_, _), do: {:error, :invalid_config}

  defp aws_dir(:home) do
    case System.user_home() do
      home when is_binary(home) and home != "" -> {:ok, Path.join(home, ".aws")}
      _ -> {:error, :invalid_config}
    end
  end

  defp aws_dir(dir) when is_binary(dir), do: {:ok, dir}
  defp aws_dir(_), do: {:error, :invalid_config}

  @doc false
  def name?(name), do: is_atom(name) and name not in [nil, true, false]

  @doc """
  Current credentials for the source registered as `name`. Never blocks on I/O
  while usable credentials are cached.
  """
  @spec fetch(name()) :: {:ok, Credentials.t()} | {:error, :unavailable}
  def fetch(name) do
    with :miss <- cached(name) do
      :ok = GenServer.call(name, :refresh_if_needed, @call_timeout)
      with :miss <- cached(name), do: {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  @doc """
  Non-secret state for health checks: whether usable credentials are cached,
  their expiry, and the last refresh failure reason, if any (see
  AWS-CREDENTIALS.md for the reasons). Reads the cache table, so it answers at
  once even while a refresh is in progress.
  """
  @spec status(name()) :: %{
          ready: boolean(),
          expires_at: non_neg_integer() | nil,
          last_error: atom() | nil
        }
  def status(name) do
    expires_at =
      case :ets.lookup(name, :current) do
        [{:current, _, at}] -> at
        _ -> nil
      end

    [{:last_error, last_error}] = :ets.lookup(name, :last_error)
    %{ready: cached(name) != :miss, expires_at: expires_at, last_error: last_error}
  rescue
    _ -> %{ready: false, expires_at: nil, last_error: :not_running}
  end

  @doc false
  # AWS rejected these credentials as expired: refresh once if they are still
  # the cached ones, so concurrent rejections cause a single refresh.
  @spec rejected(name(), Credentials.t()) :: :ok
  def rejected(name, %Credentials{} = credentials) do
    GenServer.call(name, {:rejected, credentials}, @call_timeout)
  catch
    _, _ -> :ok
  end

  defp cached(name) do
    with [{:current, credentials, expires_at}] <- :ets.lookup(name, :current),
         [{:clock, clock}] <- :ets.lookup(name, :clock),
         true <- expires_at - clock.() > @usable_margin do
      {:ok, credentials}
    else
      _ -> :miss
    end
  rescue
    ArgumentError -> :miss
  end

  @impl true
  def init({name, fetch, clock}) do
    ^name = :ets.new(name, [:named_table, :protected, read_concurrency: true])
    true = :ets.insert(name, [{:clock, clock}, {:last_error, nil}])

    state = %{name: name, fetch: fetch, clock: clock, timer: nil, failures: 0}
    {:ok, state, {:continue, :refresh}}
  end

  @impl true
  def handle_continue(:refresh, state), do: {:noreply, refresh(state)}

  @impl true
  # Only the current timer refreshes; a cancelled one may already have fired.
  def handle_info({:timeout, timer, :refresh}, %{timer: timer} = state),
    do: {:noreply, refresh(state)}

  # A timer set by a release before 0.8.1 still sends :refresh after an upgrade.
  def handle_info(:refresh, state), do: {:noreply, refresh(state)}
  def handle_info(_, state), do: {:noreply, state}

  @impl true
  # Callers queue here, so only one refresh runs. After a failure only the
  # backoff timer retries, so traffic never speeds up the retries.
  def handle_call(:refresh_if_needed, _from, state) do
    if cached(state.name) == :miss and state.failures == 0,
      do: {:reply, :ok, refresh(state)},
      else: {:reply, :ok, state}
  end

  def handle_call({:rejected, credentials}, _from, state) do
    case :ets.lookup(state.name, :current) do
      [{:current, ^credentials, _}] ->
        :ets.delete(state.name, :current)
        {:reply, :ok, refresh(state)}

      _ ->
        {:reply, :ok, state}
    end
  end

  defp refresh(state) do
    cancel(state.timer)
    result = attempt(state.fetch)
    # A fetch can take seconds: judge its expiry from when it ended.
    now = state.clock.()

    case result do
      {:ok, %Credentials{} = credentials, expires_at}
      when is_integer(expires_at) and expires_at - now > @usable_margin ->
        true = :ets.insert(state.name, [{:current, credentials, expires_at}, {:last_error, nil}])
        # Refresh at least hourly, whatever expiry the source reports.
        delay = (expires_at - @refresh_before - now) * 1_000
        delay = delay |> max(@min_interval) |> min(@max_interval)
        schedule(%{state | failures: 0}, delay)

      result ->
        failures = state.failures + 1
        true = :ets.insert(state.name, {:last_error, reason(result)})
        # 1 s, doubling to 30 s.
        delay = min(1_000 * Integer.pow(2, min(failures - 1, 5)), @retry_cap)
        schedule(%{state | failures: failures}, delay)
    end
  end

  defp attempt({module, function, args}) do
    apply(module, function, args)
  catch
    _, _ -> {:error, :unavailable}
  end

  defp reason({:error, reason}) when is_atom(reason), do: reason
  defp reason({:ok, _, _}), do: :expired
  defp reason(_), do: :unavailable

  defp schedule(state, delay), do: %{state | timer: :erlang.start_timer(delay, self(), :refresh)}

  defp cancel(nil), do: :ok
  defp cancel(timer), do: :erlang.cancel_timer(timer)

  @doc false
  def now, do: System.os_time(:second)
end
