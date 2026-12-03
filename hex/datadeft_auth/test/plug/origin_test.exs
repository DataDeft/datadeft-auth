defmodule DatadeftAuth.Plug.OriginTest do
  use ExUnit.Case, async: true

  alias DatadeftAuth.Plug.Origin

  test "applies the same host and scheme rules with or without a port" do
    for port <- ["", ":8443"] do
      assert Origin.valid?("https://login.example.test" <> port, false)
      assert Origin.valid?("https://127.0.0.1" <> port, false)
      assert Origin.valid?("http://localhost" <> port, true)
      assert Origin.valid?("http://127.0.0.1" <> port, true)

      refute Origin.valid?("https://login.example.test" <> port, true)
      refute Origin.valid?("http://localhost" <> port, false)
      refute Origin.valid?("http://login.example.test" <> port, true)
      refute Origin.valid?("https://127.00.0.1" <> port, false)
      refute Origin.valid?("https://login..example.test" <> port, false)
    end
  end

  test "an explicit port must be canonical, in range, and non-default for the scheme" do
    assert Origin.valid?("https://login.example.test:1", false)
    assert Origin.valid?("https://login.example.test:65535", false)
    assert Origin.valid?("https://login.example.test:80", false)
    assert Origin.valid?("http://localhost:443", true)

    for port <- ["", "0", "0443", "443", "65536"] do
      refute Origin.valid?("https://login.example.test:" <> port, false)
    end

    refute Origin.valid?("http://localhost:80", true)
  end
end
