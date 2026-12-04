defmodule DatadeftAuth.AWS.DynamoDB.Users do
  @moduledoc false

  alias DatadeftAuth.AWS.DynamoDB.Items
  alias DatadeftAuth.AWS.DynamoDB.Keys
  alias DatadeftAuth.AWS.DynamoDB.Rotation
  alias DatadeftAuth.MagicLink.Service.User

  def find(store, email) do
    case Rotation.get_with_fallback(store, &Keys.user_email(&1, email)) do
      {:ok, nil, _} -> {:ok, nil}
      {:ok, item, migrate?} -> read_and_migrate(store, email, item, migrate?)
      {:error, :unavailable} -> {:error, :unavailable}
      _ -> {:error, :internal}
    end
  end

  defp read_and_migrate(store, email, lookup, migrate?) do
    with {:ok, user} <- read_profile(store, email, lookup),
         {:ok, _} <- maybe_migrate(store, email, user.user_id, migrate?) do
      {:ok, user}
    end
  end

  defp maybe_migrate(store, email, id, true), do: Rotation.put_lookup(store, email, id)
  defp maybe_migrate(_, _, _, false), do: {:ok, false}

  defp read_profile(store, email, lookup) do
    with {:ok, "user_email_lookup"} <- Items.required_string(lookup, "entity_type"),
         {:ok, ^email} <- Items.required_normalized_email(lookup),
         {:ok, id} <- Items.required_user_id(lookup),
         {:ok, profile} when is_map(profile) <- Rotation.get(store, Keys.profile(id)),
         {:ok, user} <- decode_profile(profile, id, email) do
      {:ok, user}
    else
      {:error, :unavailable} -> {:error, :unavailable}
      _ -> {:error, :internal}
    end
  end

  defp decode_profile(profile, expected_id, expected_email) do
    with {:ok, "user_profile"} <- Items.required_string(profile, "entity_type"),
         {:ok, ^expected_id} <- Items.required_user_id(profile),
         {:ok, ^expected_email} <- Items.required_normalized_email(profile),
         {:ok, disabled} <- Items.required_bool(profile, "disabled"),
         {:ok, terms} <- Items.optional_string(profile, "terms_version"),
         {:ok, privacy} <- Items.optional_string(profile, "privacy_version"),
         {:ok, consented} <- Items.optional_u64(profile, "consented_at_unix") do
      {:ok,
       %User{
         user_id: expected_id,
         email: expected_email,
         disabled: disabled,
         terms_version: terms,
         privacy_version: privacy,
         consented_at_unix: consented
       }}
    else
      _ -> {:error, :internal}
    end
  end
end
