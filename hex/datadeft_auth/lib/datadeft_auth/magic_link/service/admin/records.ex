defmodule DatadeftAuth.MagicLink.Service.Admin.UserSummary do
  @moduledoc "Authoritative profile summary for authorized administration."
  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.UserId

  @enforce_keys [:user_id, :email, :disabled, :admin_version]
  defstruct @enforce_keys ++
              [
                :disabled_at_unix,
                :disabled_by,
                :terms_version,
                :privacy_version,
                :consented_at_unix
              ]

  @type t :: %__MODULE__{
          user_id: UserId.t(),
          email: Email.t(),
          disabled: boolean(),
          admin_version: non_neg_integer()
        }
end

defmodule DatadeftAuth.MagicLink.Service.Admin.SessionSummary do
  @moduledoc "An admin session record without bearer credentials. Use the full handle for mutations."
  @enforce_keys [:handle, :user_id, :email, :created_at_unix, :expires_at_unix]
  defstruct @enforce_keys ++ [:revoked_at_unix, :revoked_by]
  @type t :: %__MODULE__{}

  @doc false
  # The full mutation handle: "sih_" and 64 lowercase hex digits.
  def handle?("sih_" <> hex) when byte_size(hex) == 64,
    do: match?({:ok, _}, Base.decode16(hex, case: :lower))

  def handle?(_), do: false

  @doc "Short display label; never use it in place of a handle."
  @spec display_id(t()) :: binary()
  def display_id(%__MODULE__{handle: "sih_" <> <<short::binary-size(8), _::binary>>}),
    do: "sess-" <> short

  @doc "Classify the record for display. Revocation wins over expiry."
  @spec status(t(), non_neg_integer()) :: :active | :expired | :revoked
  def status(%__MODULE__{revoked_at_unix: at}, _) when not is_nil(at), do: :revoked
  def status(%__MODULE__{expires_at_unix: at}, now) when at < now, do: :expired
  def status(%__MODULE__{}, _), do: :active
end

defimpl Inspect, for: DatadeftAuth.MagicLink.Service.Admin.UserSummary do
  def inspect(_, _), do: "#DatadeftAuth.MagicLink.Service.Admin.UserSummary<redacted>"
end

defimpl Inspect, for: DatadeftAuth.MagicLink.Service.Admin.SessionSummary do
  def inspect(_, _), do: "#DatadeftAuth.MagicLink.Service.Admin.SessionSummary<redacted>"
end
