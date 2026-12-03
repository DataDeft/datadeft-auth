defmodule DatadeftAuth.AWS.Region do
  @moduledoc false

  # Region names and endpoint hosts, shared by the signed client and the SSO
  # credential source. China regions use the amazonaws.com.cn domain.

  def valid?(region) when is_binary(region) and byte_size(region) in 6..32,
    do: Regex.match?(~r/\A[a-z]{2}(?:-[a-z0-9]+)+-[1-9][0-9]*\z/, region)

  def valid?(_), do: false

  def host(service, "cn-" <> _ = region), do: service <> "." <> region <> ".amazonaws.com.cn"
  def host(service, region), do: service <> "." <> region <> ".amazonaws.com"
end
