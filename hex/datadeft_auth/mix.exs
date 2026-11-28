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
      description: "Native Elixir authentication compatible with datadeft-auth Rust.",
      package: [licenses: ["MIT"], files: ["lib", "mix.exs", "README.md", "LICENSE"]]
    ]
  end

  def application do
    [extra_applications: [:crypto, :inets, :ssl, :public_key]]
  end
end
