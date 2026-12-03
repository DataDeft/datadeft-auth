defmodule DatadeftAuth.Token.Branca do
  @moduledoc """
  Bounded Branca primitives compatible with the Rust token core.

  Low-level cryptographic authentication only: decode does NOT check freshness,
  purpose, key windows, account or session validity. Never authorize with its
  result alone. Cookie helpers must impose those checks.

  Inputs and outputs contain secrets; do not log or inspect them. Encoding uses
  an independent OS-backed CSPRNG nonce per call.
  """
  alias DatadeftAuth.Token.Base62

  # Pin the OTP-backed JOSE backend. Do not dispatch through or change the
  # consuming application's global JOSE provider configuration.
  @aead :jose_xchacha20_poly1305_crypto
  @version 0xBA
  @key_bytes 32
  @nonce_bytes 24
  @header_bytes 29
  @tag_bytes 16
  @max_payload 1024
  @max_sealed @tag_bytes + @max_payload
  # Rust's pre-decrypt cap: Base62 expansion of header, payload and tag, rounded up.
  # Decode's cap only bounds work: an oversized token fails like any malformed one.
  @base62_expansion :math.log(256) / :math.log(62)
  @max_token ceil((@header_bytes + @max_payload + @tag_bytes) * @base62_expansion)

  @doc false
  def max_token_chars(payload_bytes),
    do: ceil((@header_bytes + payload_bytes + @tag_bytes) * @base62_expansion)

  @spec encode(binary(), binary(), non_neg_integer()) ::
          {:ok, binary()} | {:error, :invalid_input | :unavailable}
  def encode(payload, key, timestamp)
      when is_binary(payload) and byte_size(payload) <= @max_payload and is_binary(key) and
             byte_size(key) == @key_bytes and is_integer(timestamp) and
             timestamp in 0..4_294_967_295 do
    nonce = :crypto.strong_rand_bytes(@nonce_bytes)
    header = <<@version, timestamp::32, nonce::binary>>

    {ciphertext, <<_::binary-size(@tag_bytes)>> = tag} =
      @aead.encrypt(payload, header, nonce, key)

    {:ok, Base62.encode(header <> ciphertext <> tag)}
  rescue
    _ -> {:error, :unavailable}
  end

  def encode(_, _, _), do: {:error, :invalid_input}

  @spec decode(binary(), binary()) ::
          {:ok, {non_neg_integer(), binary(), binary()}}
          | {:error, :invalid_token | :unavailable}
  def decode(<<"0", _::binary>>, _), do: {:error, :invalid_token}

  def decode(token, key)
      when is_binary(token) and byte_size(token) <= @max_token and is_binary(key) and
             byte_size(key) == @key_bytes do
    with {:ok, blob} <- Base62.decode(token),
         <<@version, timestamp::32, nonce::binary-size(@nonce_bytes), sealed::binary>> <- blob,
         size when size in @tag_bytes..@max_sealed <- byte_size(sealed) do
      <<ciphertext::binary-size(size - @tag_bytes), tag::binary-size(@tag_bytes)>> = sealed
      header = binary_part(blob, 0, @header_bytes)
      open(ciphertext, tag, header, nonce, key, timestamp)
    else
      _ -> {:error, :invalid_token}
    end
  end

  def decode(_, _), do: {:error, :invalid_token}

  defp open(ciphertext, tag, header, nonce, key, timestamp) do
    case @aead.decrypt(ciphertext, tag, header, nonce, key) do
      payload when is_binary(payload) -> {:ok, {timestamp, nonce, payload}}
      :error -> {:error, :invalid_token}
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  end
end
