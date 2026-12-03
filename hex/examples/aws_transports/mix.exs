defmodule AwsTransports.MixProject do
  use Mix.Project

  def project do
    [
      app: :aws_transports,
      version: "0.1.0",
      elixir: "~> 1.16",
      deps: [
        {:datadeft_auth, path: "../../datadeft_auth"},
        {:aws_signature, "~> 0.4.3"},
        {:finch, "~> 0.25.0"},
        {:aws, "== 1.0.16", only: :test, runtime: false}
      ]
    ]
  end
end
