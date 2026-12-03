defmodule DatadeftAuth.Token.BrancaTest do
  use ExUnit.Case, async: true
  alias DatadeftAuth.Token.{Base62, Branca}

  @key :binary.copy(<<0x42>>, 32)

  test "bounded binary payloads round-trip with authenticated time and fresh OS nonces" do
    for payload <- [<<>>, <<0, 255, 128>>, :binary.copy(<<1>>, 1024)] do
      assert {:ok, first} = Branca.encode(payload, @key, 123)
      assert {:ok, second} = Branca.encode(payload, @key, 123)
      assert {:ok, {123, nonce, ^payload}} = Branca.decode(first, @key)
      assert byte_size(nonce) == 24
      assert {:ok, {123, other_nonce, ^payload}} = Branca.decode(second, @key)
      refute :crypto.hash_equals(nonce, other_nonce)
    end
  end

  test "max_token_chars/1 gives 1437 characters for the largest payload" do
    assert Branca.max_token_chars(1024) == 1437
    assert {:ok, token} = Branca.encode(:binary.copy(<<1>>, 1024), @key, 123)
    assert byte_size(token) <= 1437
  end

  test "rejects tampered headers, ciphertext, wrong keys and noncanonical spellings" do
    {:ok, token} = Branca.encode("synthetic payload", @key, 0)
    {:ok, blob} = Base62.decode(token)

    for position <- [0, 1, 5, 29, byte_size(blob) - 1] do
      <<before::binary-size(position), byte, after_bytes::binary>> = blob
      changed = before <> <<Bitwise.bxor(byte, 1)>> <> after_bytes
      assert Branca.decode(Base62.encode(changed), @key) == {:error, :invalid_token}
    end

    assert Branca.decode(token, :binary.copy(<<0x43>>, 32)) == {:error, :invalid_token}
    assert Branca.decode("0" <> token, @key) == {:error, :invalid_token}
  end

  test "invalid inputs fail with fixed atoms" do
    for {data, key, timestamp} <- [
          {:binary.copy(<<0>>, 1025), @key, 0},
          {<<>>, <<>>, 0},
          {nil, @key, 0},
          {<<>>, @key, -1},
          {<<>>, @key, 4_294_967_296},
          {<<>>, nil, 0}
        ] do
      assert Branca.encode(data, key, timestamp) == {:error, :invalid_input}
    end

    for {token, key} <- [
          {String.duplicate("a", 1438), @key},
          {nil, @key},
          {<<255>>, @key},
          {"", @key},
          {Base62.encode(<<0xBA, 0::32, 0::192, 0::120>>), @key},
          {"a", nil},
          {"a", <<>>}
        ] do
      assert Branca.decode(token, key) == {:error, :invalid_token}
    end
  end

  @tag :repository
  test "decodes and rejects every applicable official Rust Branca vector" do
    path =
      Path.expand(
        "../../../../crates/datadeft-auth-token-core/tests/fixtures/branca_test.json",
        __DIR__
      )

    vectors = path |> File.read!() |> Jason.decode!()

    for group <- vectors["testGroups"], vector <- group["tests"] do
      key = Base.decode16!(vector["key"], case: :mixed)

      if vector["isValid"] do
        payload = Base.decode16!(vector["msg"], case: :mixed)
        timestamp = vector["timestamp"]
        assert {:ok, {^timestamp, nonce, ^payload}} = Branca.decode(vector["token"], key)
        assert byte_size(nonce) == 24
      else
        assert Branca.decode(vector["token"], key) == {:error, :invalid_token}
      end
    end
  end
end
