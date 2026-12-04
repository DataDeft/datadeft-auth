defmodule DatadeftAuth.AWS.DynamoDB.Items do
  @moduledoc false

  alias DatadeftAuth.MagicLink.Core.Email
  alias DatadeftAuth.MagicLink.Service.UserId

  @u64_max 18_446_744_073_709_551_615

  # Every client call adds the table and normalizes the result to the fixed
  # adapter errors; callers that need transaction cancellations call directly.
  def request(store, operation, input) do
    {module, state} = store.client

    case module.request(state, operation, Map.put(input, "TableName", store.table)) do
      {:ok, output} when is_map(output) -> {:ok, output}
      {:error, :unavailable} -> {:error, :unavailable}
      {:error, :conditional_write_failed} -> {:error, :conditional_write_failed}
      _ -> {:error, :internal}
    end
  end

  # Items.request/3 drops cancellation reasons, so transactions pass them
  # through for the caller to classify. Each action names its own table.
  def transact(store, input) do
    {module, state} = store.client

    case module.request(state, "TransactWriteItems", input) do
      {:ok, output} when is_map(output) -> :ok
      {:error, {:transaction_canceled, _}} = canceled -> canceled
      {:error, :unavailable} -> {:error, :unavailable}
      _ -> {:error, :internal}
    end
  end

  def action(store, kind, fields), do: %{kind => Map.put(fields, "TableName", store.table)}

  def put_new(store, item),
    do:
      action(store, "Put", %{"Item" => item, "ConditionExpression" => "attribute_not_exists(pk)"})

  def string(value), do: %{"S" => value}
  def number(value), do: %{"N" => Integer.to_string(value)}
  def u64?(value), do: is_integer(value) and value >= 0 and value <= @u64_max
  def saturating_add(left, right), do: min(left + right, @u64_max)

  def required_string(item, name) do
    case optional_string(item, name) do
      {:ok, value} when not is_nil(value) -> {:ok, value}
      _ -> {:error, :internal}
    end
  end

  def required_user_id(item) do
    with {:ok, raw} <- required_string(item, "user_id"),
         {:ok, id} <- UserId.parse(raw) do
      {:ok, id}
    else
      _ -> {:error, :internal}
    end
  end

  def required_normalized_email(item) do
    with {:ok, raw} <- required_string(item, "email_normalized"),
         {:ok, email} <- Email.from_normalized(raw) do
      {:ok, email}
    else
      _ -> {:error, :internal}
    end
  end

  def optional_string(item, name) do
    case Map.fetch(item, name) do
      :error ->
        {:ok, nil}

      {:ok, %{"S" => value} = attribute} when is_binary(value) and map_size(attribute) == 1 ->
        if String.valid?(value), do: {:ok, value}, else: {:error, :internal}

      _ ->
        {:error, :internal}
    end
  end

  def required_bool(item, name) do
    case Map.fetch(item, name) do
      {:ok, %{"BOOL" => value} = attribute} when is_boolean(value) and map_size(attribute) == 1 ->
        {:ok, value}

      _ ->
        {:error, :internal}
    end
  end

  def required_u64(item, name) do
    case optional_u64(item, name) do
      {:ok, value} when not is_nil(value) -> {:ok, value}
      _ -> {:error, :internal}
    end
  end

  def optional_u64(item, name) do
    case Map.fetch(item, name) do
      :error ->
        {:ok, nil}

      {:ok, %{"N" => value} = attribute} when is_binary(value) and map_size(attribute) == 1 ->
        parse_u64(value)

      _ ->
        {:error, :internal}
    end
  end

  # Rust u64::from_str accepts a leading + and leading zeroes, but no
  # whitespace, minus, decimal point, exponent, overflow or trailing text.
  defp parse_u64("+" <> digits), do: unsigned(digits)
  defp parse_u64(digits), do: unsigned(digits)

  defp unsigned(<<digit, _::binary>> = digits) when digit in ?0..?9 do
    case Integer.parse(digits) do
      {integer, ""} when integer <= @u64_max -> {:ok, integer}
      _ -> {:error, :internal}
    end
  end

  defp unsigned(_), do: {:error, :internal}
end
