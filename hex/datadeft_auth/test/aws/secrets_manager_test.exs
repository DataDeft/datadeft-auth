defmodule DatadeftAuth.AWS.SecretsManagerTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.{AuthSecrets, Client, SecretsManager}
  alias DatadeftAuth.PoW.ProofCookie
  alias DatadeftAuth.Test.AwsCredentials
  alias DatadeftAuth.Token.Keyring

  @now 1_783_598_400
  @tid String.duplicate("ab", 32)

  test "fetches Rust's document shape and uses previous root to verify, never to mint" do
    active = document("active", 11)
    previous = document("previous", 33)

    client =
      client(fn
        %{"SecretId" => "synthetic-auth", "VersionStage" => "AWSCURRENT"} ->
          {:document, active}

        %{"SecretId" => "synthetic-auth", "VersionStage" => "AWSPREVIOUS"} ->
          {:document, previous}
      end)

    {:ok, current} = SecretsManager.reference("synthetic-auth")
    {:ok, old} = SecretsManager.reference("synthetic-auth", {:stage, "AWSPREVIOUS"})
    assert {:ok, documents} = SecretsManager.fetch_auth_secret_documents(client, current, old)
    assert SecretsManager.active_json(documents) == Jason.encode!(active)
    assert SecretsManager.previous_json(documents) == Jason.encode!(previous)
    assert inspect(documents) =~ "redacted"

    assert_received {:secrets, "https://secretsmanager.eu-central-1.amazonaws.com/",
                     current_headers, _}

    assert current_headers["x-amz-target"] == "secretsmanager.GetSecretValue"
    assert current_headers["content-type"] == "application/x-amz-json-1.1"
    assert current_headers["authorization"] =~ "/eu-central-1/secretsmanager/aws4_request"
    assert_received {:secrets, _, _, _}
    refute_received {:secrets, _, _, _}

    assert {:ok, loaded} = SecretsManager.load(documents)
    assert loaded.previous_lookup_hmac_key && loaded.previous_storage_hmac_key
    assert loaded.previous_pow_challenge_secret
    assert Keyring.purpose(loaded.confirm_keyring) == :confirm
    assert Keyring.purpose(loaded.session_keyring) == :session
    assert inspect(loaded) =~ "redacted"

    {:ok, old_keys} = AuthSecrets.from_json(Jason.encode!(previous))
    {:ok, minted} = ProofCookie.mint(old_keys.pow_proof_keyring, @tid, 3, @now)

    assert {:ok, %ProofCookie{solve_class: 3}} =
             ProofCookie.verify(
               loaded.pow_proof_keyring,
               ProofCookie.cookie_value(minted),
               @now,
               10_800
             )

    {:ok, new_proof} = ProofCookie.mint(loaded.pow_proof_keyring, @tid, nil, @now)
    assert "v1.active." <> _ = ProofCookie.cookie_value(new_proof)
  end

  test "only a missing AWSPREVIOUS from the same name is optional" do
    client =
      client(fn
        %{"VersionStage" => "AWSCURRENT"} ->
          {:document, document("active", 11)}

        %{"SecretId" => "denied", "VersionStage" => "AWSPREVIOUS"} ->
          {:error, "AccessDeniedException"}

        _ ->
          {:error, "ResourceNotFoundException"}
      end)

    {:ok, current} = SecretsManager.reference("synthetic-auth")
    {:ok, absent} = SecretsManager.reference("synthetic-auth", {:stage, "AWSPREVIOUS"})
    assert {:ok, docs} = SecretsManager.fetch_auth_secret_documents(client, current, absent)
    assert SecretsManager.previous_json(docs) == nil

    for {name, version} <- [
          {"other", {:stage, "AWSPREVIOUS"}},
          {"denied", {:stage, "AWSPREVIOUS"}},
          {"synthetic-auth", {:version_id, "synthetic-version"}}
        ] do
      {:ok, previous} = SecretsManager.reference(name, version)

      assert {:error, :unavailable} =
               SecretsManager.resolve_auth_secrets(client, current, previous)
    end

    assert {:error, :invalid_config} = SecretsManager.reference("ref\r\n")
  end

  test "rejects reused, noncanonical, missing, duplicate and too-short-lived roots" do
    doc = document("active", 11)

    for invalid <- [
          %{doc | "storage_hmac_b64" => doc["magic_link_lookup_hmac_b64"]},
          %{
            doc
            | "session_cookie_root_b64" =>
                String.trim_trailing(doc["session_cookie_root_b64"], "=")
          },
          %{doc | "storage_hmac_b64" => Base.encode64(:binary.copy(<<12>>, 31))},
          %{doc | "storage_hmac_b64" => String.duplicate("A", 42) <> "B="},
          Map.delete(doc, "pow_proof_cookie_root_b64"),
          Map.delete(doc, "mint_until_unix"),
          %{doc | "mint_until_unix" => 0},
          %{doc | "verify_until_unix" => @now + 123},
          %{doc | "kid" => "longer-than-twelve"}
        ] do
      assert {:error, :internal} = AuthSecrets.from_json(Jason.encode!(invalid))
    end

    duplicate = String.replace_prefix(Jason.encode!(doc), "{", ~s({"kid":"duplicate",))
    assert {:error, :internal} = AuthSecrets.from_json(duplicate)
    assert {:error, :internal} = AuthSecrets.from_json(Jason.encode!(doc), "null")

    {:ok, unchanged} =
      AuthSecrets.from_json(Jason.encode!(doc), Jason.encode!(%{doc | "kid" => "previous"}))

    assert unchanged.previous_lookup_hmac_key == nil
    assert unchanged.previous_storage_hmac_key == nil
    assert unchanged.previous_pow_challenge_secret == nil

    # Keyring never sees the previous mint time, so this is its only window check.
    previous = %{
      document("previous", 31)
      | "mint_until_unix" => @now + 50,
        "verify_until_unix" => @now + 10
    }

    assert {:error, :internal} =
             AuthSecrets.from_json(Jason.encode!(doc), Jason.encode!(previous))
  end

  test "accepts a document at the size limit and rejects one byte more" do
    json = Jason.encode!(document("active", 11))
    at_limit = json <> :binary.copy(" ", 65_536 - byte_size(json))

    assert {:ok, _} = AuthSecrets.from_json(at_limit)
    assert {:error, :internal} = AuthSecrets.from_json(at_limit <> " ")
  end

  test "rejects identical known duplicates and ignores unknown duplicates" do
    json = Jason.encode!(document("active", 11))
    repeated_kid = String.replace_prefix(json, "{", ~s({"kid":"active",))
    assert {:error, :internal} = AuthSecrets.from_json(repeated_kid)

    repeated_app_field = String.replace_prefix(json, "{", ~s({"app_field":null,))
    assert {:ok, expected} = AuthSecrets.from_json(json)
    assert AuthSecrets.from_json(repeated_app_field) == {:ok, expected}
  end

  defp document(kid, byte) do
    %{
      "kid" => kid,
      "mint_until_unix" => @now + 1,
      "verify_until_unix" => @now + 2_592_001,
      "magic_link_lookup_hmac_b64" => root(byte),
      "storage_hmac_b64" => root(byte + 1),
      "session_cookie_root_b64" => root(byte + 2),
      "magic_link_confirm_cookie_root_b64" => root(byte + 3),
      "pow_challenge_secret_b64" => root(byte + 4),
      "pow_proof_cookie_root_b64" => root(byte + 5),
      "app_field" => "ignored"
    }
  end

  defp root(byte), do: Base.encode64(:binary.copy(<<byte>>, 32))

  defp client(response) do
    transport = fn url, headers, body ->
      request = Jason.decode!(body)
      send(self(), {:secrets, url, Map.new(headers), request})

      case response.(request) do
        {:document, doc} ->
          {:ok, 200, [], Jason.encode!(%{"SecretString" => Jason.encode!(doc)})}

        {:error, type} ->
          {:ok, 400, [], Jason.encode!(%{"__type" => type, "message" => "not safe to expose"})}
      end
    end

    {:ok, client} =
      Client.new("eu-central-1", AwsCredentials.start(),
        transport: transport,
        clock: fn -> ~U[2026-07-09 12:00:00Z] end
      )

    client
  end
end
