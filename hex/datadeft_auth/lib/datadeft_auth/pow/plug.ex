if Code.ensure_loaded?(Plug.Conn) do
  defmodule DatadeftAuth.PoW.Plug do
    @moduledoc """
    Optional, independent Plug endpoints and per-request admission for PoW.
    Mount create/validate before body parsers. The application owns route
    selection and IP/global throttling; no magic-link or session dependency.

    Endpoint responses and admission refusals send and halt. On successful
    admission the caller receives a no-store connection and the verified proof.
    The internal reason in conn.private[:datadeft_auth_reason] is never sent.
    """
    import Plug.Conn
    alias DatadeftAuth.Plug.{Input, Origin, Refusal}
    alias DatadeftAuth.PoW.{Flow, Policy, ProofCookie, Secret}
    alias DatadeftAuth.PoW.Plug.Cookie
    alias DatadeftAuth.Token.Keyring

    @enforce_keys [
      :origin,
      :secret,
      :verification,
      :policy,
      :keyring,
      :budget,
      :name,
      :attributes,
      :io
    ]
    defstruct @enforce_keys
    @type t :: %__MODULE__{}

    @json "application/json"
    @body_limit 1024
    @u64_max 18_446_744_073_709_551_615

    @doc """
    Configure the exact origin, independent PoW keys, policy and shared budget
    store. Optional settings: :cookie_name (dd_pow), :cookie_path (/),
    :same_site (:lax), and :insecure_local (loopback HTTP only). The injected
    clock returns bare Unix milliseconds, not the services' `{:ok, seconds}`;
    `new/6` calls it once and rejects any other shape. Injected entropy must
    return 16 fresh CSPRNG bytes. An optional :classify callback supplies the
    solve-class byte. Use :previous_secret to verify, but never mint,
    challenges during rotation.
    """
    @spec new(binary(), Secret.t(), Policy.t(), Keyring.t(), {module(), term()}, keyword()) ::
            {:ok, t()} | {:error, :invalid_config}
    def new(origin, secret, policy, ring, budget, opts \\ [])

    def new(
          origin,
          %Secret{} = secret,
          %Policy{} = policy,
          %Keyring{purpose: :pow_proof} = ring,
          {module, _} = budget,
          opts
        )
        when is_atom(module) do
      with true <- Keyword.keyword?(opts),
           {:ok, opts} <- Keyword.validate(opts, defaults()),
           previous = opts[:previous_secret],
           true <- is_nil(previous) or is_struct(previous, Secret),
           local when is_boolean(local) <- opts[:insecure_local],
           true <- Origin.valid?(origin, local),
           true <- Code.ensure_loaded?(module) and function_exported?(module, :spend, 5),
           {:ok, name, attributes} <- Cookie.validate(opts, local),
           %{clock: clock, entropy: entropy, classify: classify} <- Map.new(opts),
           true <- is_function(clock, 0) and is_function(entropy, 0) and is_function(classify, 1),
           {:ok, _} <- timestamp(clock) do
        {:ok,
         %__MODULE__{
           origin: origin,
           secret: secret,
           # Verify under both secrets during rotation; mint only with the active one.
           verification: if(is_nil(previous), do: secret, else: {secret, previous}),
           policy: policy,
           keyring: ring,
           budget: budget,
           name: name,
           attributes: attributes,
           io: %{clock: clock, entropy: entropy, classify: classify}
         }}
      else
        _ -> {:error, :invalid_config}
      end
    end

    def new(_, _, _, _, _, _), do: {:error, :invalid_config}

    @doc "Accept the shared client's same-origin POST {} and return a fresh challenge."
    @spec create(Plug.Conn.t(), t()) :: Plug.Conn.t()
    def create(conn, %__MODULE__{} = config) do
      json_post(conn, config, fn conn, fields ->
        with true <- map_size(fields) == 0,
             {:ok, now} <- timestamp(config.io.clock),
             {:ok, entropy} <- entropy(config.io.entropy),
             {:ok, challenge} <- Flow.create(config.secret, config.policy, now, entropy),
             {:ok, json} <- Jason.encode(challenge) do
          reply(conn, 200, json)
        else
          false -> reject(conn, :bad_request)
          _ -> reject(conn, :internal)
        end
      end)
    end

    @doc "Verify a same-origin POST solution and send 204 with a proof cookie."
    @spec validate(Plug.Conn.t(), t()) :: Plug.Conn.t()
    def validate(conn, %__MODULE__{} = config) do
      json_post(conn, config, fn conn, fields ->
        with {:ok, now} <- timestamp(config.io.clock),
             {:ok, minted} <-
               Flow.verify(
                 config.verification,
                 config.policy,
                 config.keyring,
                 fields,
                 now,
                 config.io.classify
               ) do
          value = ProofCookie.cookie_value(minted.cookie)
          header = Cookie.set(config.name, value, config.attributes, config.policy.proof_ttl_secs)

          conn
          |> put_private(:datadeft_auth_pow_delta_ms, minted.mint_to_verify_ms)
          |> prepend_resp_headers([{"set-cookie", header}])
          |> reply(204, "")
        else
          {:error, reason} -> reject(conn, reason)
        end
      end)
    end

    @doc "Verify and spend from the shared budget before the app handles a protected route."
    @spec admit(Plug.Conn.t(), t()) ::
            {:ok, Plug.Conn.t(), ProofCookie.t()} | {:error, Plug.Conn.t()}
    def admit(conn, %__MODULE__{} = config) do
      with {:ok, value} <- Input.cookie(conn, config.name),
           {:ok, now} <- timestamp(config.io.clock),
           {:ok, proof} <-
             Flow.admit(config.policy, config.keyring, value, config.budget, div(now, 1_000)) do
        {:ok, no_store(conn), proof}
      else
        {:error, :invalid_cookie} -> {:error, reject(conn, :proof_required)}
        {:error, reason} -> {:error, reject(conn, reason)}
      end
    end

    @doc "Append the expiry header without sending the response; the application decides when to clear."
    @spec clear(Plug.Conn.t(), t()) :: Plug.Conn.t()
    def clear(conn, %__MODULE__{} = config) do
      header = Cookie.clear(config.name, config.attributes)
      conn |> no_store() |> prepend_resp_headers([{"set-cookie", header}])
    end

    defp json_post(conn, config, handler) do
      with true <- Input.same_origin_post?(conn, config.origin),
           {:ok, fields, body_conn} <- read_json_fields(conn) do
        handler.(body_conn, fields)
      else
        false -> reject(conn, :bad_request)
        {:error, reason, body_conn} -> reject(body_conn, reason)
      end
    end

    defp read_json_fields(conn) do
      case Input.bounded_body(conn, [@json], @body_limit) do
        {:ok, body, body_conn, @json} ->
          case Input.json_fields(body) do
            {:ok, fields} -> {:ok, fields, body_conn}
            :error -> {:error, :bad_request, body_conn}
          end

        {:error, :body_already_parsed, _} = error ->
          error

        {:error, _, body_conn} ->
          {:error, :bad_request, body_conn}
      end
    end

    defp reject(conn, reason) do
      conn = put_private(conn, :datadeft_auth_reason, label(reason))

      case reason do
        x when x in [:proof_required, :budget_exhausted, :solution_rejected] ->
          conn
          |> put_resp_header("www-authenticate", "DD-PoW")
          |> reply(401, ~s({"error":"pow_required","message":"Proof of work required."}))

        :bad_request ->
          reply(conn, 400, Refusal.bad_request())

        _ ->
          reply(conn, 503, Refusal.unavailable())
      end
    end

    # Plug-level reasons first; the rest are PoW.Flow's.
    defp label(:body_already_parsed), do: "pow_body_already_parsed"
    defp label(reason), do: Flow.reason(reason)

    defp reply(conn, 204, ""), do: conn |> no_store() |> send_resp(204, "") |> halt()

    defp reply(conn, status, json) do
      conn |> no_store() |> put_resp_content_type(@json, nil) |> send_resp(status, json) |> halt()
    end

    defp no_store(conn), do: put_resp_header(conn, "cache-control", "no-store")

    defp timestamp(clock) do
      case clock.() do
        now when is_integer(now) and now in 0..@u64_max -> {:ok, now}
        _ -> {:error, :internal}
      end
    catch
      _, _ -> {:error, :internal}
    end

    defp entropy(source) do
      case source.() do
        <<_::128>> = value -> {:ok, value}
        _ -> {:error, :internal}
      end
    catch
      _, _ -> {:error, :internal}
    end

    defp defaults do
      [
        previous_secret: nil,
        insecure_local: false,
        cookie_name: "dd_pow",
        cookie_path: "/",
        same_site: :lax,
        classify: fn _ -> nil end,
        clock: fn -> System.system_time(:millisecond) end,
        entropy: fn -> :crypto.strong_rand_bytes(16) end
      ]
    end
  end

  defimpl Inspect, for: DatadeftAuth.PoW.Plug do
    def inspect(_, _), do: "#DatadeftAuth.PoW.Plug<redacted>"
  end
end
