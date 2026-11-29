key = :crypto.strong_rand_bytes(32)

with {:ok, token} <- DatadeftAuth.Token.Branca.encode("synthetic release smoke", key, 123),
     {:ok, {123, nonce, "synthetic release smoke"}} <- DatadeftAuth.Token.Branca.decode(token, key),
     true <- byte_size(nonce) == 24,
     {:ok, digest} <- DatadeftAuth.Native.blake3_hash(""),
     true <-
       Base.encode16(digest, case: :lower) ==
         "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" do
  :ok
else
  _ -> System.halt(1)
end
