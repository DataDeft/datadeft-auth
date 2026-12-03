defmodule DatadeftAuth.Plug.Refusal do
  @moduledoc false

  def bad_request, do: ~s({"error":"bad_request","message":"Invalid request."})

  def unavailable,
    do:
      ~s({"error":"unavailable","message":"The service is temporarily unavailable. Try again later."})
end
