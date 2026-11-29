defmodule DatadeftAuth.PoW.Hash do
  @moduledoc false

  # The longest canonical preimage is Time=<24 bytes>:Nonce=<32 lowercase hex>.
  def hex(input) when is_binary(input) and byte_size(input) <= 68 do
    <<_::256>> = digest = B3.hash(input)
    {:ok, Base.encode16(digest, case: :lower)}
  rescue
    _ -> {:error, :unavailable}
  end

  def hex(_), do: {:error, :unavailable}
end
