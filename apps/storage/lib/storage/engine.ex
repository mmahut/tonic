defmodule Storage.Engine do
  @type db :: term()
  @type snapshot :: term()
  @type key :: binary()
  @type value :: binary()
  @type batch_op :: {:put, key(), value()} | {:delete, key()}
  @type range_opts :: [
          prefix: binary(),
          end_key: binary(),
          limit: pos_integer()
        ]

  @callback open(path :: String.t(), opts :: keyword()) :: {:ok, db()} | {:error, term()}
  @callback close(db()) :: :ok | {:error, term()}
  @callback get(db(), key()) :: {:ok, value()} | :not_found | {:error, term()}
  @callback put(db(), key(), value(), opts :: keyword()) :: :ok | {:error, term()}
  @callback delete(db(), key(), opts :: keyword()) :: :ok | {:error, term()}
  @callback atomic_batch(db(), [batch_op()], opts :: keyword()) :: :ok | {:error, term()}
  @callback range_iter(db(), start_key :: key() | nil, opts :: range_opts()) ::
              {:ok, [{key(), value()}]} | {:error, term()}
  @callback range_fold(
              db(),
              start_key :: key() | nil,
              acc :: term(),
              fun :: ({key(), value()}, term() -> term()),
              opts :: range_opts()
            ) :: {:ok, term()} | {:error, term()}
  @callback snapshot(db()) :: {:ok, snapshot()} | {:error, term()}
  @callback snapshot_get(db(), snapshot(), key()) ::
              {:ok, value()} | :not_found | {:error, term()}
  @callback snapshot_range_iter(db(), snapshot(), start_key :: key() | nil, opts :: range_opts()) ::
              {:ok, [{key(), value()}]} | {:error, term()}
  @callback snapshot_range_fold(
              db(),
              snapshot(),
              start_key :: key() | nil,
              acc :: term(),
              fun :: ({key(), value()}, term() -> term()),
              opts :: range_opts()
            ) :: {:ok, term()} | {:error, term()}
  @callback release_snapshot(snapshot()) :: :ok | {:error, term()}
  @callback checkpoint(db(), dest_path :: String.t()) :: :ok | {:error, term()}
end
