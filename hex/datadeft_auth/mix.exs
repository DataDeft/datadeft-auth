defmodule DatadeftAuth.MixProject do
  use Mix.Project

  # x-release-please-start-version
  @version "0.7.1"
  # x-release-please-end

  def project do
    [
      app: :datadeft_auth,
      version: @version,
      elixir: "~> 1.16",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: if(Mix.env() == :test, do: ["lib", "test/support"], else: ["lib"]),
      deps: [
        {:rustler, "== 0.38.0", runtime: false},
        {:jason, "~> 1.4"},
        {:aws_signature, "~> 0.4.3", optional: true},
        {:plug, "~> 1.20 and >= 1.20.4", optional: true}
      ],
      aliases: [
        "hex.build": [&require_source_bundle/1, "hex.build"],
        "hex.publish": [&require_source_bundle/1, "hex.publish"]
      ],
      description: "Native Elixir authentication compatible with datadeft-auth Rust.",
      package: [
        licenses: ["MIT"],
        links: %{"GitHub" => "https://github.com/DataDeft/datadeft-auth"},
        files: [
          "lib",
          "mix.exs",
          "*.md",
          "LICENSE",
          "native/Cargo.toml",
          "native/Cargo.lock",
          "native/datadeft_auth_nif/Cargo.toml",
          "native/datadeft_auth_nif/src",
          "native/datadeft-auth-token-core/Cargo.toml",
          "native/datadeft-auth-token-core/README.md",
          "native/datadeft-auth-token-core/LICENSE",
          "native/datadeft-auth-token-core/src"
        ]
      ]
    ]
  end

  def application do
    [extra_applications: [:crypto, :inets, :ssl, :public_key]]
  end

  defp require_source_bundle(_) do
    unless File.regular?("native/Cargo.lock") and
             File.regular?("native/datadeft-auth-token-core/src/lib.rs") do
      Mix.raise("Use `mise run hex-package` from the repository root to stage native sources.")
    end
  end
end
