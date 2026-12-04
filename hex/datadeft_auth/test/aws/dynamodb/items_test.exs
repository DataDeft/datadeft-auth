defmodule DatadeftAuth.AWS.DynamoDB.ItemsTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.AWS.DynamoDB.Items
  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.UserId

  test "numeric decoding matches Rust u64 parsing without accepting floats or overflow" do
    for {encoded, expected} <- [
          {"0", 0},
          {"+1", 1},
          {"0001", 1},
          {"18446744073709551615", 18_446_744_073_709_551_615}
        ] do
      assert Items.optional_u64(%{"value" => %{"N" => encoded}}, "value") == {:ok, expected}
    end

    for value <-
          ["-0", "-1", "1.0", "1e2", " 1", "1 ", "", "+", "++1", "+-1", "+ 1", "1_000"] ++
            ["18446744073709551616"] do
      assert Items.optional_u64(%{"value" => %{"N" => value}}, "value") == {:error, :internal}
    end
  end

  test "stored identities require a single string tag and canonical values" do
    id = "usr-" <> String.duplicate("ab", 16)
    email = "user@example.test"

    assert {:ok, %UserId{value: ^id}} =
             Items.required_user_id(%{"user_id" => %{"S" => id}})

    assert {:ok, %Email{value: ^email}} =
             Items.required_normalized_email(%{"email_normalized" => %{"S" => email}})

    for {read, field, value, malformed} <- [
          {&Items.required_user_id/1, "user_id", id, "usr_" <> String.duplicate("ab", 16)},
          {&Items.required_normalized_email/1, "email_normalized", email, "User@example.test"}
        ] do
      assert read.(%{}) == {:error, :internal}

      for attribute <- [
            %{"N" => "1"},
            %{"S" => value, "N" => "1"},
            %{"S" => <<255>>},
            %{"S" => malformed}
          ] do
        assert read.(%{field => attribute}) == {:error, :internal}
      end
    end
  end

  test "absent optional values differ from corrupt tagged attributes" do
    assert Items.optional_u64(%{}, "value") == {:ok, nil}
    assert Items.optional_string(%{}, "value") == {:ok, nil}
    assert Items.required_string(%{}, "value") == {:error, :internal}
    assert Items.required_bool(%{}, "value") == {:error, :internal}

    for attribute <- [
          %{"NULL" => true},
          %{"S" => "value", "N" => "1"},
          %{"S" => <<255>>},
          %{"N" => 1},
          nil
        ] do
      assert Items.optional_string(%{"value" => attribute}, "value") == {:error, :internal}
      assert Items.optional_u64(%{"value" => attribute}, "value") == {:error, :internal}
      assert Items.required_bool(%{"value" => attribute}, "value") == {:error, :internal}
    end
  end
end
