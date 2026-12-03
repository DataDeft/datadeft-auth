defmodule DatadeftAuth.AWS.AuthSecrets do
  @moduledoc """
  Loaded purpose-separated keys from the Rust auth secret document schema.
  Only the active roots can mint. Previous HMAC keys are available for read
  fallback only when they differ. Reading and key resolution belong at setup,
  not in a request handler. Do not log or serialize this value.
  """
  alias DatadeftAuth.AWS.StorageKey
  alias DatadeftAuth.MagicLink.Core.LookupKey
  alias DatadeftAuth.PoW.Secret
  alias DatadeftAuth.Token.Keyring

  @enforce_keys [
    :lookup_hmac_key,
    :storage_hmac_key,
    :previous_lookup_hmac_key,
    :previous_storage_hmac_key,
    :confirm_keyring,
    :session_keyring,
    :pow_proof_keyring,
    :pow_challenge_secret,
    :previous_pow_challenge_secret
  ]
  defstruct @enforce_keys
  @type t :: %__MODULE__{}

  @max_document_bytes 65_536
  @key_bytes 32
  @encoded_key_bytes 44
  @u64_max 18_446_744_073_709_551_615
  @key_fields [
    lookup: "magic_link_lookup_hmac_b64",
    storage: "storage_hmac_b64",
    session: "session_cookie_root_b64",
    confirm: "magic_link_confirm_cookie_root_b64",
    challenge: "pow_challenge_secret_b64",
    pow_proof: "pow_proof_cookie_root_b64"
  ]
  @known_fields ["kid", "mint_until_unix", "verify_until_unix" | Keyword.values(@key_fields)]

  @doc "Load all three purpose-bound cookie keyrings and the independent HMAC keys."
  @spec from_json(binary(), binary() | nil) :: {:ok, t()} | {:error, :internal}
  def from_json(active, previous \\ nil) do
    with {:ok, active} <- parse(active),
         {:ok, previous} <- parse_previous(previous),
         {:ok, confirm} <- ring(:confirm, active, previous),
         {:ok, session} <- ring(:session, active, previous),
         {:ok, pow_proof} <- ring(:pow_proof, active, previous),
         {:ok, lookup} <- LookupKey.new(active.lookup),
         {:ok, storage} <- StorageKey.new(active.storage),
         {:ok, challenge} <- Secret.new(active.challenge),
         {:ok, previous_lookup} <-
           previous_distinct_key(active, previous, :lookup, &LookupKey.new/1),
         {:ok, previous_storage} <-
           previous_distinct_key(active, previous, :storage, &StorageKey.new/1),
         {:ok, previous_challenge} <-
           previous_distinct_key(active, previous, :challenge, &Secret.new/1) do
      {:ok,
       %__MODULE__{
         lookup_hmac_key: lookup,
         storage_hmac_key: storage,
         previous_lookup_hmac_key: previous_lookup,
         previous_storage_hmac_key: previous_storage,
         confirm_keyring: confirm,
         session_keyring: session,
         pow_proof_keyring: pow_proof,
         pow_challenge_secret: challenge,
         previous_pow_challenge_secret: previous_challenge
       }}
    else
      _ -> {:error, :internal}
    end
  end

  defp parse_previous(nil), do: {:ok, nil}
  defp parse_previous(document), do: parse(document)

  defp parse(document)
       when is_binary(document) and byte_size(document) in 1..@max_document_bytes do
    with {:ok, %Jason.OrderedObject{values: pairs}} <-
           Jason.decode(document, objects: :ordered_objects),
         {:ok, values} <- unique_known_fields(pairs),
         {:ok, metadata} <- parse_metadata(values),
         {:ok, keys} <- decode_keys(values),
         true <- distinct?(Map.values(keys)) do
      {:ok, Map.merge(keys, metadata)}
    else
      _ -> :error
    end
  end

  defp parse(_), do: :error

  defp unique_known_fields(pairs) do
    fields = Enum.filter(pairs, fn {key, _} -> key in @known_fields end)
    values = Map.new(fields)

    if length(fields) == map_size(values) do
      {:ok, values}
    else
      :error
    end
  end

  defp parse_metadata(%{"kid" => kid, "mint_until_unix" => mint, "verify_until_unix" => verify}) do
    if Keyring.valid_kid?(kid) and valid_window?(mint, verify) do
      {:ok, %{kid: kid, mint: mint, verify: verify}}
    else
      :error
    end
  end

  defp parse_metadata(_), do: :error

  defp valid_window?(mint, verify),
    do:
      is_integer(mint) and is_integer(verify) and mint >= 1 and verify >= mint and
        verify <= @u64_max

  defp decode_keys(values) do
    Enum.reduce_while(@key_fields, {:ok, %{}}, fn {field, name}, {:ok, keys} ->
      case decode_key(values[name]) do
        {:ok, key} -> {:cont, {:ok, Map.put(keys, field, key)}}
        :error -> {:halt, :error}
      end
    end)
  end

  # Require canonical Base64 encoding of exactly 32 bytes.
  defp decode_key(value) when is_binary(value) and byte_size(value) == @encoded_key_bytes do
    with {:ok, <<_::binary-size(@key_bytes)>> = key} <- Base.decode64(value),
         ^value <- Base.encode64(key) do
      {:ok, key}
    else
      _ -> :error
    end
  end

  defp decode_key(_), do: :error

  defp distinct?([]), do: true

  defp distinct?([key | rest]),
    do: Enum.all?(rest, &(not :crypto.hash_equals(key, &1))) and distinct?(rest)

  defp previous_distinct_key(_, nil, _, _), do: {:ok, nil}

  defp previous_distinct_key(active, previous, purpose, constructor) do
    active_key = active[purpose]
    previous_key = previous[purpose]

    if :crypto.hash_equals(active_key, previous_key) do
      {:ok, nil}
    else
      constructor.(previous_key)
    end
  end

  defp ring(purpose, active, previous) do
    slot = {:active, active.kid, active[purpose], active.mint, active.verify}

    previous_slot =
      if is_nil(previous),
        do: [],
        else: [{:verify_only, previous.kid, previous[purpose], previous.verify}]

    Keyring.new(purpose, [slot | previous_slot])
  end
end

defimpl Inspect, for: DatadeftAuth.AWS.AuthSecrets do
  def inspect(_, _), do: "#DatadeftAuth.AWS.AuthSecrets<redacted>"
end
