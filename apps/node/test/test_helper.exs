test_pool_lock_dir =
  Path.join(System.tmp_dir!(), "tonic-test-pool-locks-#{System.unique_integer([:positive])}")

System.put_env("TONIC_POOL_LOCK_DIR", test_pool_lock_dir)
ExUnit.after_suite(fn _ -> File.rm_rf!(test_pool_lock_dir) end)
ExUnit.start()
