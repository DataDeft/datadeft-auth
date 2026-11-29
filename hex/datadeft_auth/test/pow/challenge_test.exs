defmodule DatadeftAuth.PoW.ChallengeTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.PoW.{Challenge, Hash, Secret}

  @now 1_783_598_400_000
  @chg "c92da1677dc682632c77af723ed48d6ccd288ac1d99f68fcef2ff430433fd6f8"
  @tag_golden "6d0e8bec7c1c4f0e3c1391ca873df6ffb67eddc32b641ae1cddd39b7c18287a6"
  @sol "007060c2f73f6b7ce87ad3eccac9692a27449d0f012b607359cac1fd8a96d716"
  @key :binary.list_to_bin(Enum.to_list(0..31))
  @entropy :binary.list_to_bin(Enum.to_list(0..15))

  setup do
    {:ok, secret} = Secret.new(@key)
    %{secret: secret}
  end

  test "Rust's challenge golden and the original worker solution", %{secret: secret} do
    assert {:ok,
            %{"dif" => 3, "chg" => @chg, "tim" => "2026-07-09T12:00:00Z", "tag" => @tag_golden}} =
             Challenge.mint(secret, 3, @now, @entropy)

    assert {:ok, solution} = solution(secret)

    assert {:ok, %{mint_to_verify_ms: 123, tid: tid}} =
             Challenge.verify(secret, solution, @now + 123, 120, 2)

    assert byte_size(tid) == 64
  end

  test "millisecond formatting removes only trailing fractional zeros", %{secret: secret} do
    for {offset, suffix} <- [{1, ".001Z"}, {10, ".01Z"}, {100, ".1Z"}, {123, ".123Z"}] do
      assert {:ok, %{"tim" => "2026-07-09T12:00:00" <> ^suffix}} =
               Challenge.mint(secret, 1, @now + offset, @entropy)
    end

    assert {:error, :invalid_timestamp} =
             Challenge.mint(secret, 1, 253_402_300_800_000, @entropy)
  end

  test "freshness and skew are inclusive and future solves have unknown timing", %{secret: secret} do
    {:ok, solution} = solution(secret)

    assert {:ok, %{mint_to_verify_ms: 120_000}} =
             Challenge.verify(secret, solution, @now + 120_000, 120, 2)

    assert {:error, :expired} = Challenge.verify(secret, solution, @now + 120_001, 120, 2)

    assert {:ok, %{mint_to_verify_ms: nil}} =
             Challenge.verify(secret, solution, @now - 60_000, 120, 2)

    assert {:error, :future_timestamp} =
             Challenge.verify(secret, solution, @now - 60_001, 120, 2)

    assert {:error, :future_timestamp} = Challenge.verify(secret, solution, @now - 1, 120, 2, 0)
  end

  test "bad shapes, tampering, mismatched work, and zero difficulty fail closed", %{
    secret: secret
  } do
    {:ok, solution} = solution(secret)
    {:ok, zero} = Challenge.mint(secret, 0, @now, @entropy)
    zero = Map.merge(zero, Map.take(solution, ["sol", "non"]))

    for {body, error} <- [
          {%{solution | "dif" => 1}, :invalid_tag},
          {%{solution | "tag" => String.upcase(solution["tag"])}, :invalid_tag},
          {%{solution | "non" => "90"}, :invalid_solution},
          {%{solution | "tim" => :binary.copy("x", 33)}, :invalid_timestamp},
          {%{solution | "non" => <<255>>}, :invalid_solution},
          {%{solution | "non" => :binary.copy("1", 21)}, :invalid_solution},
          {zero, :difficulty_too_low}
        ] do
      assert {:error, ^error} = Challenge.verify(secret, body, @now, 120, 0)
    end

    assert {:error, :difficulty_too_low} = Challenge.verify(secret, solution, @now, 120, 3)
    assert {:error, :invalid_max_age} = Challenge.verify(secret, solution, @now, 601, 0)
    assert {:error, :clock_skew_too_large} = Challenge.verify(secret, solution, @now, 120, 0, 301)
  end

  test "authenticated RFC3339 variants accepted by Rust retain millisecond precision", %{
    secret: secret
  } do
    {:ok, solution} = solution(secret)
    offset = sign_time(solution, "2026-07-09 11:30:00.0009-00:30")
    leap = sign_time(solution, "2026-06-30T23:59:60z")
    {:ok, month_end, _} = DateTime.from_iso8601("2026-07-01T00:00:00Z")
    month_end = DateTime.to_unix(month_end, :millisecond)

    assert {:ok, %{mint_to_verify_ms: 1}} = Challenge.verify(secret, offset, @now + 1, 120, 2)
    assert {:ok, %{mint_to_verify_ms: 1}} = Challenge.verify(secret, leap, month_end, 120, 2)

    for tim <- ["2026-06-29T23:59:60Z", "2026-06-30T12:00:60Z", "2026-06-30T23:59:60+01:00"] do
      assert {:error, :invalid_timestamp} =
               Challenge.verify(secret, sign_time(solution, tim), month_end, 120, 2)
    end
  end

  test "BLAKE3 accepts only bounded binary inputs and matches the Rust digest" do
    assert Hash.hex("") ==
             {:ok, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"}

    longest = :binary.list_to_bin(Enum.to_list(0..67))

    assert Hash.hex(longest) ==
             {:ok, "8720b909015d7a29af3dd7a06f78729449f07bbcb56df6954c032c0920491406"}

    assert {:error, :unavailable} = Hash.hex(:not_a_binary)
    assert {:error, :unavailable} = Hash.hex(longest <> <<0>>)
  end

  defp solution(secret) do
    with {:ok, challenge} <- Challenge.mint(secret, 2, @now, @entropy) do
      {:ok, Map.merge(challenge, %{"sol" => @sol, "non" => "89"})}
    end
  end

  defp sign_time(solution, tim) do
    %{"chg" => chg, "dif" => dif} = solution

    message =
      <<"pow-tag-v1", 0, byte_size(chg)::16, chg::binary, dif, byte_size(tim)::16, tim::binary>>

    tag = :crypto.mac(:hmac, :sha256, @key, message) |> Base.encode16(case: :lower)
    %{solution | "tim" => tim, "tag" => tag}
  end
end
