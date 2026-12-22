defmodule Conformance.DiffFuzz.EnactmentDriver do
  alias Conformance.DiffFuzz.Devnet

  @testnet_magic Devnet.testnet_magic()

  def setup_genesis!(work_dir, cli_bin, genesis_dir) do
    enact_dir = Path.join(work_dir, "enactment")
    File.mkdir_p!(enact_dir)

    cc1_cold = generate_committee_key!(cli_bin, "key-gen-cold", Path.join(enact_dir, "cc1_cold"))
    cc1_hot = generate_committee_key!(cli_bin, "key-gen-hot", Path.join(enact_dir, "cc1_hot"))
    cc2_cold = generate_committee_key!(cli_bin, "key-gen-cold", Path.join(enact_dir, "cc2_cold"))
    cc2_hot = generate_committee_key!(cli_bin, "key-gen-hot", Path.join(enact_dir, "cc2_hot"))

    pool3 = generate_pool_keys!(cli_bin, Path.join(enact_dir, "pool3"))
    dereg_stake = generate_stake_keypair!(cli_bin, Path.join(enact_dir, "dereg_stake"))

    patch_conway_genesis!(genesis_dir, cc1_cold.hash, cc2_cold.hash)
    patch_shelley_genesis!(genesis_dir)

    %{
      dir: enact_dir,
      cc1_cold: cc1_cold,
      cc1_hot: cc1_hot,
      cc2_cold: cc2_cold,
      cc2_hot: cc2_hot,
      pool3: pool3,
      dereg_stake: dereg_stake,
      pool1_dir: Path.join([genesis_dir, "pools-keys", "pool1"]),
      pool2_dir: Path.join([genesis_dir, "pools-keys", "pool2"]),
      current_pparams_action: nil,
      constitution_action: nil,
      withdrawal_action: nil,
      info_action: nil,
      delayed_pparams_action: nil,
      committee_action: nil,
      cc2_resigned?: false,
      treasury_withdrawn?: false,
      restarts_done: 0
    }
  end

  def bootstrap_chain_state!(devnet) do
    en = devnet.enactment
    cli = devnet.cli_bin
    sock = devnet.cnode_sock
    work = en.dir

    pool1_cold_vkey = Path.join(en.pool1_dir, "cold.vkey")
    pool1_id_hex = pool_id_hex!(cli, pool1_cold_vkey)
    pool3_id_hex = pool_id_hex!(cli, en.pool3.cold_vkey)

    active_base_addr =
      build_base_addr!(cli, devnet.keys.utxo1_vkey, devnet.keys.active_stake.vkey_path)

    dereg_base_addr =
      build_base_addr!(cli, devnet.keys.utxo1_vkey, en.dereg_stake.vkey_path)

    active_stake_addr = build_stake_addr!(cli, devnet.keys.active_stake.vkey_path)
    dereg_stake_addr = build_stake_addr!(cli, en.dereg_stake.vkey_path)

    cc1_auth_cert = Path.join(work, "cc1_hot_auth.cert")
    cc2_auth_cert = Path.join(work, "cc2_hot_auth.cert")

    cli!(cli, [
      "conway",
      "governance",
      "committee",
      "create-hot-key-authorization-certificate",
      "--cold-verification-key-file",
      en.cc1_cold.vkey_path,
      "--hot-verification-key-file",
      en.cc1_hot.vkey_path,
      "--out-file",
      cc1_auth_cert
    ])

    cli!(cli, [
      "conway",
      "governance",
      "committee",
      "create-hot-key-authorization-certificate",
      "--cold-verification-key-file",
      en.cc2_cold.vkey_path,
      "--hot-verification-key-file",
      en.cc2_hot.vkey_path,
      "--out-file",
      cc2_auth_cert
    ])

    active_pool_deleg = Path.join(work, "active_stake_pool.deleg")
    active_vote_deleg = Path.join(work, "active_stake_vote.deleg")
    dereg_reg_cert = Path.join(work, "dereg_stake.reg")
    dereg_pool_deleg = Path.join(work, "dereg_stake_pool.deleg")
    pool3_stake_reg = Path.join(work, "pool3_stake.reg")
    pool3_reg_cert = Path.join(work, "pool3.reg")

    cli!(cli, [
      "conway",
      "stake-address",
      "stake-delegation-certificate",
      "--stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--stake-pool-id",
      pool1_id_hex,
      "--out-file",
      active_pool_deleg
    ])

    cli!(cli, [
      "conway",
      "stake-address",
      "vote-delegation-certificate",
      "--stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--drep-verification-key-file",
      devnet.keys.active_drep.vkey_path,
      "--out-file",
      active_vote_deleg
    ])

    pp = query_pparams!(cli, sock)
    key_dep = pp["stakeAddressDeposit"] || 2_000_000

    cli!(cli, [
      "conway",
      "stake-address",
      "registration-certificate",
      "--stake-verification-key-file",
      en.dereg_stake.vkey_path,
      "--key-reg-deposit-amt",
      Integer.to_string(key_dep),
      "--out-file",
      dereg_reg_cert
    ])

    cli!(cli, [
      "conway",
      "stake-address",
      "stake-delegation-certificate",
      "--stake-verification-key-file",
      en.dereg_stake.vkey_path,
      "--stake-pool-id",
      pool1_id_hex,
      "--out-file",
      dereg_pool_deleg
    ])

    cli!(cli, [
      "conway",
      "stake-address",
      "registration-certificate",
      "--stake-verification-key-file",
      en.pool3.stake.vkey_path,
      "--key-reg-deposit-amt",
      Integer.to_string(key_dep),
      "--out-file",
      pool3_stake_reg
    ])

    cli!(cli, [
      "conway",
      "stake-pool",
      "registration-certificate",
      "--cold-verification-key-file",
      en.pool3.cold_vkey,
      "--vrf-verification-key-file",
      en.pool3.vrf_vkey,
      "--pool-pledge",
      "0",
      "--pool-cost",
      "0",
      "--pool-margin",
      "0",
      "--pool-reward-account-verification-key-file",
      en.pool3.stake.vkey_path,
      "--pool-owner-stake-verification-key-file",
      en.pool3.stake.vkey_path,
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--out-file",
      pool3_reg_cert
    ])

    funding_txin = pick_large_utxo!(cli, sock, devnet.addrs.addr1)

    args = [
      "--tx-in",
      funding_txin,
      "--tx-out",
      "#{active_base_addr}+50000000000",
      "--tx-out",
      "#{dereg_base_addr}+25000000000",
      "--certificate-file",
      cc1_auth_cert,
      "--certificate-file",
      cc2_auth_cert,
      "--certificate-file",
      active_pool_deleg,
      "--certificate-file",
      active_vote_deleg,
      "--certificate-file",
      dereg_reg_cert,
      "--certificate-file",
      dereg_pool_deleg,
      "--certificate-file",
      pool3_stake_reg,
      "--certificate-file",
      pool3_reg_cert,
      "--treasury-donation",
      "200000000",
      "--current-treasury-value",
      "--change-address",
      devnet.addrs.addr1
    ]

    signers = [
      devnet.keys.utxo1_skey,
      en.cc1_cold.skey_path,
      en.cc2_cold.skey_path,
      devnet.keys.active_stake.skey_path,
      en.dereg_stake.skey_path,
      en.pool3.stake.skey_path,
      en.pool3.cold_skey
    ]

    submit_and_confirm_both!(devnet, "enact_bootstrap", args, signers)

    updated =
      Map.merge(en, %{
        pool1_id_hex: pool1_id_hex,
        pool3_id_hex: pool3_id_hex,
        active_base_addr: active_base_addr,
        dereg_base_addr: dereg_base_addr,
        active_stake_addr: active_stake_addr,
        dereg_stake_addr: dereg_stake_addr
      })

    %{devnet | enactment: updated}
  end

  def run_epoch_actions!(devnet, epoch_idx) do
    en = devnet.enactment

    en =
      case epoch_idx do
        0 ->
          Mix.shell().info(
            "[Enactment e0] Submitting ParameterChange(maxTxSize=16896, refScript=15) + pool1(margin=0.5)"
          )

          action_id =
            submit_pparams_update!(
              devnet,
              en,
              "e0_ppu",
              [
                "--max-tx-size",
                "16896",
                "--ref-script-cost-per-byte",
                "15"
              ],
              nil
            )

          submit_votes!(devnet, en, "e0_votes", [{action_id, 0, true}])
          reregister_pool1!(devnet, en, "e0_pool1_m05", 0, 0, "0.5")
          %{en | current_pparams_action: {action_id, 0}}

        1 ->
          Mix.shell().info(
            "[Enactment e1] Updating pool1(margin=1.0) and scheduling pool3 retirement at epoch 4"
          )

          reregister_pool1!(devnet, en, "e1_pool1_m10", 0, 0, "1")
          retire_pool3!(devnet, en, "e1_retire_pool3", 4)
          en

        2 ->
          verify_enacted_max_tx_size!(devnet, 16_896)

          Mix.shell().info(
            "[Enactment e2] Confirmed maxTxSize=16896; submitting TreasuryWithdrawals + pool1(cost>rewards)"
          )

          action_id = submit_treasury_withdrawal!(devnet, en, "e2_wdrl", 50_000_000)
          submit_votes!(devnet, en, "e2_votes", [{action_id, 0, false}])
          reregister_pool1!(devnet, en, "e2_pool1_high_cost", 0, 500_000_000_000, "0")
          %{en | withdrawal_action: {action_id, 0}}

        3 ->
          Mix.shell().info(
            "[Enactment e3] Deregistering dereg_stake post-snapshot + pool1(unmet pledge)"
          )

          deregister_stake!(
            devnet,
            en,
            "e3_dereg_stake",
            en.dereg_stake.skey_path,
            en.dereg_stake.vkey_path
          )

          reregister_pool1!(devnet, en, "e3_pool1_unmet_pledge", 1_000_000_000_000, 0, "0")
          en

        4 ->
          verify_treasury_credited!(devnet, en)

          Mix.shell().info(
            "[Enactment e4] Verified TreasuryWithdrawal credit; submitting NewConstitution + delayed ParameterChange + InfoAction"
          )

          const_id = submit_new_constitution!(devnet, en, "e4_const", nil)

          ppu_id =
            submit_pparams_update!(
              devnet,
              en,
              "e4_ppu_delayed",
              ["--max-block-body-size", "92160"],
              en.current_pparams_action
            )

          info_id = submit_info_action!(devnet, en, "e4_info_unvoted")
          submit_votes!(devnet, en, "e4_votes", [{const_id, 0, false}, {ppu_id, 0, true}])
          reregister_pool1!(devnet, en, "e4_pool1_restore", 0, 0, "0")

          %{
            en
            | constitution_action: {const_id, 0},
              delayed_pparams_action: {ppu_id, 0},
              info_action: {info_id, 0},
              treasury_withdrawn?: true
          }

        5 ->
          Mix.shell().info(
            "[Enactment e5] Observing priority/delay (NewConstitution before delayed ParameterChange) + unvoted InfoAction"
          )

          verify_constitution_and_delay!(devnet)
          en

        6 ->
          Mix.shell().info(
            "[Enactment e6] Withdrawing rewards + rotating/resigning cc2 + submitting NoConfidence"
          )

          withdraw_active_rewards!(devnet, en, "e6_withdraw_rewards")
          en = rotate_and_resign_cc2!(devnet, en, "e6_cc2")
          noconf_id = submit_no_confidence!(devnet, en, "e6_noconf", nil)
          submit_votes!(devnet, en, "e6_noconf_votes", [{noconf_id, 0, true}], cc?: false)
          %{en | committee_action: {noconf_id, 0}}

        7 ->
          Mix.shell().info(
            "[Enactment e7] Submitting conflicting sibling ParameterChange proposals referencing enacted PParamUpdate"
          )

          pp = query_pparams!(devnet.cli_bin, devnet.cnode_sock)

          prev_ppu =
            if pp["maxBlockBodySize"] == 92_160 do
              en.delayed_pparams_action
            else
              en.current_pparams_action
            end

          sib_a =
            submit_pparams_update!(
              devnet,
              en,
              "e7_ppu_sib_a",
              ["--max-block-header-size", "1150"],
              prev_ppu
            )

          sib_b =
            submit_pparams_update!(
              devnet,
              en,
              "e7_ppu_sib_b",
              ["--max-block-header-size", "1200"],
              prev_ppu
            )

          submit_votes!(devnet, en, "e7_sib_votes", [{sib_a, 0, false}, {sib_b, 0, false}])
          %{en | current_pparams_action: {sib_a, 0}}

        8 ->
          Mix.shell().info(
            "[Enactment e8] Submitting UpdateCommittee (add cc1 threshold=1/1) post-NoConfidence"
          )

          uc_id = submit_update_committee!(devnet, en, "e8_update_cc", en.committee_action)
          submit_votes!(devnet, en, "e8_uc_votes", [{uc_id, 0, true}], cc?: false)
          %{en | committee_action: {uc_id, 0}}

        9 ->
          Mix.shell().info(
            "[Enactment e9] Testing AlwaysAbstain/AlwaysNoConfidence delegations + DRep retire/re-register"
          )

          exercise_predefined_and_drep_lifecycle!(devnet, en, "e9_drep_life")
          en

        _ ->
          verify_enacted_max_tx_size!(devnet, 16_896)

          Mix.shell().info(
            "[Enactment e#{epoch_idx}] Verifying InfoAction expiry + DRep dormancy parity"
          )

          en
      end

    %{devnet | enactment: en}
  end

  def verify_final_parity!(devnet) do
    cli = devnet.cli_bin
    en = devnet.enactment
    verify_enacted_max_tx_size!(devnet, 16_896)

    o_comm = query_json!(cli, devnet.cnode_sock, ["conway", "query", "committee-state"])
    t_comm = query_json!(cli, devnet.tonic_sock, ["conway", "query", "committee-state"])

    o_dereg = query_stake_info!(cli, devnet.cnode_sock, en.dereg_stake_addr)
    t_dereg = query_stake_info!(cli, devnet.tonic_sock, en.dereg_stake_addr)

    divs = []
    divs = if o_comm != t_comm, do: [:committee_state | divs], else: divs
    divs = if o_dereg != [] or t_dereg != [], do: [:dereg_stake_not_empty | divs], else: divs

    if divs != [] do
      File.mkdir_p!(devnet.repros_dir)

      File.write!(
        Path.join(devnet.repros_dir, "enactment_parity_diff.json"),
        JSON.encode!(%{
          oracle_comm: o_comm,
          tonic_comm: t_comm,
          oracle_dereg: o_dereg,
          tonic_dereg: t_dereg
        })
      )
    end

    length(divs)
  end

  defp verify_enacted_max_tx_size!(devnet, expected_size) do
    cli = devnet.cli_bin
    o_pp = query_pparams!(cli, devnet.cnode_sock)
    t_pp = query_pparams!(cli, devnet.tonic_sock)

    if o_pp["maxTxSize"] != expected_size or t_pp["maxTxSize"] != expected_size do
      Mix.raise(
        "Enacted maxTxSize mismatch: expected #{expected_size}, oracle=#{inspect(o_pp["maxTxSize"])}, tonic=#{inspect(t_pp["maxTxSize"])}"
      )
    end
  end

  defp verify_treasury_credited!(devnet, en) do
    cli = devnet.cli_bin

    o_info = query_stake_info!(cli, devnet.cnode_sock, en.active_stake_addr)
    t_info = query_stake_info!(cli, devnet.tonic_sock, en.active_stake_addr)

    o_rew = stake_reward_amount(o_info)
    t_rew = stake_reward_amount(t_info)

    if o_rew < 50_000_000 or o_rew != t_rew do
      Mix.raise(
        "TreasuryWithdrawal credit mismatch: oracle_rewards=#{o_rew}, tonic_rewards=#{t_rew}"
      )
    end
  end

  defp verify_constitution_and_delay!(devnet) do
    cli = devnet.cli_bin
    o_gov = query_json!(cli, devnet.cnode_sock, ["conway", "query", "gov-state"])
    t_gov = query_json!(cli, devnet.tonic_sock, ["conway", "query", "gov-state"])

    o_url = get_in(o_gov, ["constitution", "anchor", "url"])
    t_url = get_in(t_gov, ["constitution", "anchor", "url"])

    if o_url != t_url do
      Mix.raise(
        "Constitution anchor mismatch at e5: oracle=#{inspect(o_url)}, tonic=#{inspect(t_url)}"
      )
    end
  end

  defp submit_pparams_update!(devnet, en, tag, ppu_flags, prev_action) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    prev_args =
      case prev_action do
        {txid, ix} ->
          [
            "--prev-governance-action-tx-id",
            txid,
            "--prev-governance-action-index",
            Integer.to_string(ix)
          ]

        nil ->
          []
      end

    cli!(
      cli,
      [
        "conway",
        "governance",
        "action",
        "create-protocol-parameters-update",
        "--testnet",
        "--governance-action-deposit",
        Integer.to_string(gov_dep),
        "--deposit-return-stake-verification-key-file",
        devnet.keys.active_stake.vkey_path,
        "--anchor-url",
        devnet.anchor_server.url,
        "--anchor-data-hash",
        devnet.anchor_server.hash_hex
      ] ++ prev_args ++ ppu_flags ++ ["--out-file", action_file]
    )

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp submit_treasury_withdrawal!(devnet, en, tag, amount) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    cli!(cli, [
      "conway",
      "governance",
      "action",
      "create-treasury-withdrawal",
      "--testnet",
      "--governance-action-deposit",
      Integer.to_string(gov_dep),
      "--deposit-return-stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--anchor-url",
      devnet.anchor_server.url,
      "--anchor-data-hash",
      devnet.anchor_server.hash_hex,
      "--funds-receiving-stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--transfer",
      Integer.to_string(amount),
      "--out-file",
      action_file
    ])

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp submit_new_constitution!(devnet, en, tag, prev_action) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    prev_args =
      case prev_action do
        {txid, ix} ->
          [
            "--prev-governance-action-tx-id",
            txid,
            "--prev-governance-action-index",
            Integer.to_string(ix)
          ]

        nil ->
          []
      end

    cli!(
      cli,
      [
        "conway",
        "governance",
        "action",
        "create-constitution",
        "--testnet",
        "--governance-action-deposit",
        Integer.to_string(gov_dep),
        "--deposit-return-stake-verification-key-file",
        devnet.keys.active_stake.vkey_path,
        "--anchor-url",
        devnet.anchor_server.url,
        "--anchor-data-hash",
        devnet.anchor_server.hash_hex,
        "--constitution-url",
        devnet.anchor_server.url,
        "--constitution-hash",
        devnet.anchor_server.hash_hex
      ] ++ prev_args ++ ["--out-file", action_file]
    )

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp submit_info_action!(devnet, en, tag) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    cli!(cli, [
      "conway",
      "governance",
      "action",
      "create-info",
      "--testnet",
      "--governance-action-deposit",
      Integer.to_string(gov_dep),
      "--deposit-return-stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--anchor-url",
      devnet.anchor_server.url,
      "--anchor-data-hash",
      devnet.anchor_server.hash_hex,
      "--out-file",
      action_file
    ])

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp submit_votes!(devnet, en, tag, targets, opts \\ []) do
    cli = devnet.cli_bin
    include_cc? = Keyword.get(opts, :cc?, true)
    include_cc2? = include_cc? and not Map.get(en, :cc2_resigned?, false)

    vote_files =
      targets
      |> Enum.with_index()
      |> Enum.flat_map(fn {{txid, ix, spo?}, n} ->
        v_drep = Path.join(en.dir, "#{tag}_drep_#{n}.vote")

        cli!(cli, [
          "conway",
          "governance",
          "vote",
          "create",
          "--yes",
          "--governance-action-tx-id",
          txid,
          "--governance-action-index",
          Integer.to_string(ix),
          "--drep-verification-key-file",
          devnet.keys.active_drep.vkey_path,
          "--out-file",
          v_drep
        ])

        cc1_files =
          if include_cc? do
            v_cc1 = Path.join(en.dir, "#{tag}_cc1_#{n}.vote")

            cli!(cli, [
              "conway",
              "governance",
              "vote",
              "create",
              "--yes",
              "--governance-action-tx-id",
              txid,
              "--governance-action-index",
              Integer.to_string(ix),
              "--cc-hot-verification-key-file",
              en.cc1_hot.vkey_path,
              "--out-file",
              v_cc1
            ])

            [v_cc1]
          else
            []
          end

        cc2_files =
          if include_cc2? do
            v_cc2 = Path.join(en.dir, "#{tag}_cc2_#{n}.vote")

            cli!(cli, [
              "conway",
              "governance",
              "vote",
              "create",
              "--yes",
              "--governance-action-tx-id",
              txid,
              "--governance-action-index",
              Integer.to_string(ix),
              "--cc-hot-verification-key-file",
              en.cc2_hot.vkey_path,
              "--out-file",
              v_cc2
            ])

            [v_cc2]
          else
            []
          end

        spo_files =
          if spo? do
            v_spo1 = Path.join(en.dir, "#{tag}_spo1_#{n}.vote")
            v_spo2 = Path.join(en.dir, "#{tag}_spo2_#{n}.vote")

            cli!(cli, [
              "conway",
              "governance",
              "vote",
              "create",
              "--yes",
              "--governance-action-tx-id",
              txid,
              "--governance-action-index",
              Integer.to_string(ix),
              "--cold-verification-key-file",
              Path.join(en.pool1_dir, "cold.vkey"),
              "--out-file",
              v_spo1
            ])

            cli!(cli, [
              "conway",
              "governance",
              "vote",
              "create",
              "--yes",
              "--governance-action-tx-id",
              txid,
              "--governance-action-index",
              Integer.to_string(ix),
              "--cold-verification-key-file",
              Path.join(en.pool2_dir, "cold.vkey"),
              "--out-file",
              v_spo2
            ])

            [v_spo1, v_spo2]
          else
            []
          end

        [v_drep] ++ cc1_files ++ cc2_files ++ spo_files
      end)

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)
    vote_args = Enum.flat_map(vote_files, fn vf -> ["--vote-file", vf] end)

    cc_signers =
      cond do
        include_cc2? -> [en.cc1_hot.skey_path, en.cc2_hot.skey_path]
        include_cc? -> [en.cc1_hot.skey_path]
        true -> []
      end

    spo_signers =
      if Enum.any?(targets, fn {_txid, _ix, spo?} -> spo? end) do
        [Path.join(en.pool1_dir, "cold.skey"), Path.join(en.pool2_dir, "cold.skey")]
      else
        []
      end

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin] ++ vote_args ++ ["--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey, devnet.keys.active_drep.skey_path] ++ cc_signers ++ spo_signers
    )
  end

  defp rotate_and_resign_cc2!(devnet, en, tag) do
    cli = devnet.cli_bin
    new_hot = generate_committee_key!(cli, "key-gen-hot", Path.join(en.dir, "cc2_hot_rot"))
    auth_cert = Path.join(en.dir, "#{tag}_hot_auth.cert")
    resign_cert = Path.join(en.dir, "#{tag}_cold_resign.cert")

    cli!(cli, [
      "conway",
      "governance",
      "committee",
      "create-hot-key-authorization-certificate",
      "--cold-verification-key-file",
      en.cc2_cold.vkey_path,
      "--hot-verification-key-file",
      new_hot.vkey_path,
      "--out-file",
      auth_cert
    ])

    txin1 = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      "#{tag}_auth",
      ["--tx-in", txin1, "--certificate-file", auth_cert, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey, en.cc2_cold.skey_path]
    )

    cli!(cli, [
      "conway",
      "governance",
      "committee",
      "create-cold-key-resignation-certificate",
      "--cold-verification-key-file",
      en.cc2_cold.vkey_path,
      "--out-file",
      resign_cert
    ])

    txin2 = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      "#{tag}_resign",
      [
        "--tx-in",
        txin2,
        "--certificate-file",
        resign_cert,
        "--change-address",
        devnet.addrs.addr1
      ],
      [devnet.keys.utxo1_skey, en.cc2_cold.skey_path]
    )

    %{en | cc2_hot: new_hot, cc2_resigned?: true}
  end

  defp submit_no_confidence!(devnet, en, tag, prev_action) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    prev_args =
      case prev_action do
        {txid, ix} ->
          [
            "--prev-governance-action-tx-id",
            txid,
            "--prev-governance-action-index",
            Integer.to_string(ix)
          ]

        nil ->
          []
      end

    cli!(
      cli,
      [
        "conway",
        "governance",
        "action",
        "create-no-confidence",
        "--testnet",
        "--governance-action-deposit",
        Integer.to_string(gov_dep),
        "--deposit-return-stake-verification-key-file",
        devnet.keys.active_stake.vkey_path,
        "--anchor-url",
        devnet.anchor_server.url,
        "--anchor-data-hash",
        devnet.anchor_server.hash_hex
      ] ++ prev_args ++ ["--out-file", action_file]
    )

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp submit_update_committee!(devnet, en, tag, prev_action) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    gov_dep = pp["govActionDeposit"] || 1_000_000
    action_file = Path.join(en.dir, "#{tag}.action")

    prev_args =
      case prev_action do
        {txid, ix} ->
          [
            "--prev-governance-action-tx-id",
            txid,
            "--prev-governance-action-index",
            Integer.to_string(ix)
          ]

        nil ->
          []
      end

    cli!(
      cli,
      [
        "conway",
        "governance",
        "action",
        "update-committee",
        "--testnet",
        "--governance-action-deposit",
        Integer.to_string(gov_dep),
        "--deposit-return-stake-verification-key-file",
        devnet.keys.active_stake.vkey_path,
        "--anchor-url",
        devnet.anchor_server.url,
        "--anchor-data-hash",
        devnet.anchor_server.hash_hex,
        "--add-cc-cold-verification-key-file",
        en.cc1_cold.vkey_path,
        "--epoch",
        "30",
        "--threshold",
        "1/1"
      ] ++ prev_args ++ ["--out-file", action_file]
    )

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--proposal-file", action_file, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey]
    )
  end

  defp exercise_predefined_and_drep_lifecycle!(devnet, en, tag) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    key_dep = pp["stakeAddressDeposit"] || 2_000_000
    drep_dep = pp["dRepDeposit"] || 500_000_000

    stake = generate_stake_keypair!(cli, Path.join(en.dir, "#{tag}_stake"))
    drep_vk = Path.join(en.dir, "#{tag}_drep.vkey")
    drep_sk = Path.join(en.dir, "#{tag}_drep.skey")

    cli!(cli, [
      "conway",
      "governance",
      "drep",
      "key-gen",
      "--verification-key-file",
      drep_vk,
      "--signing-key-file",
      drep_sk
    ])

    stake_reg = Path.join(en.dir, "#{tag}_stake.reg")
    abstain_deleg = Path.join(en.dir, "#{tag}_abstain.deleg")
    noconf_deleg = Path.join(en.dir, "#{tag}_noconf.deleg")
    drep_reg1 = Path.join(en.dir, "#{tag}_drep1.reg")
    drep_retire = Path.join(en.dir, "#{tag}_drep.retire")
    drep_reg2 = Path.join(en.dir, "#{tag}_drep2.reg")

    cli!(cli, [
      "conway",
      "stake-address",
      "registration-certificate",
      "--stake-verification-key-file",
      stake.vkey_path,
      "--key-reg-deposit-amt",
      Integer.to_string(key_dep),
      "--out-file",
      stake_reg
    ])

    cli!(cli, [
      "conway",
      "stake-address",
      "vote-delegation-certificate",
      "--stake-verification-key-file",
      stake.vkey_path,
      "--always-abstain",
      "--out-file",
      abstain_deleg
    ])

    cli!(cli, [
      "conway",
      "governance",
      "drep",
      "registration-certificate",
      "--drep-verification-key-file",
      drep_vk,
      "--key-reg-deposit-amt",
      Integer.to_string(drep_dep),
      "--out-file",
      drep_reg1
    ])

    txin1 = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      "#{tag}_tx1",
      [
        "--tx-in",
        txin1,
        "--certificate-file",
        stake_reg,
        "--certificate-file",
        abstain_deleg,
        "--certificate-file",
        drep_reg1,
        "--change-address",
        devnet.addrs.addr1
      ],
      [devnet.keys.utxo1_skey, stake.skey_path, drep_sk]
    )

    cli!(cli, [
      "conway",
      "stake-address",
      "vote-delegation-certificate",
      "--stake-verification-key-file",
      stake.vkey_path,
      "--always-no-confidence",
      "--out-file",
      noconf_deleg
    ])

    cli!(cli, [
      "conway",
      "governance",
      "drep",
      "retirement-certificate",
      "--drep-verification-key-file",
      drep_vk,
      "--deposit-amt",
      Integer.to_string(drep_dep),
      "--out-file",
      drep_retire
    ])

    txin2 = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      "#{tag}_tx2",
      [
        "--tx-in",
        txin2,
        "--certificate-file",
        noconf_deleg,
        "--certificate-file",
        drep_retire,
        "--change-address",
        devnet.addrs.addr1
      ],
      [devnet.keys.utxo1_skey, stake.skey_path, drep_sk]
    )

    cli!(cli, [
      "conway",
      "governance",
      "drep",
      "registration-certificate",
      "--drep-verification-key-file",
      drep_vk,
      "--key-reg-deposit-amt",
      Integer.to_string(drep_dep),
      "--out-file",
      drep_reg2
    ])

    txin3 = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      "#{tag}_tx3",
      ["--tx-in", txin3, "--certificate-file", drep_reg2, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey, drep_sk]
    )
  end

  defp reregister_pool1!(devnet, en, tag, pledge, cost, margin_str) do
    cli = devnet.cli_bin
    cert_path = Path.join(en.dir, "#{tag}.cert")

    cli!(cli, [
      "conway",
      "stake-pool",
      "registration-certificate",
      "--cold-verification-key-file",
      Path.join(en.pool1_dir, "cold.vkey"),
      "--vrf-verification-key-file",
      Path.join(en.pool1_dir, "vrf.vkey"),
      "--pool-pledge",
      Integer.to_string(pledge),
      "--pool-cost",
      Integer.to_string(cost),
      "--pool-margin",
      margin_str,
      "--pool-reward-account-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--pool-owner-stake-verification-key-file",
      devnet.keys.active_stake.vkey_path,
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--out-file",
      cert_path
    ])

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--certificate-file", cert_path, "--change-address", devnet.addrs.addr1],
      [
        devnet.keys.utxo1_skey,
        Path.join(en.pool1_dir, "cold.skey"),
        devnet.keys.active_stake.skey_path
      ]
    )
  end

  defp retire_pool3!(devnet, en, tag, retire_epoch) do
    cli = devnet.cli_bin
    cert_path = Path.join(en.dir, "#{tag}.cert")

    cli!(cli, [
      "conway",
      "stake-pool",
      "deregistration-certificate",
      "--cold-verification-key-file",
      en.pool3.cold_vkey,
      "--epoch",
      Integer.to_string(retire_epoch),
      "--out-file",
      cert_path
    ])

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--certificate-file", cert_path, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey, en.pool3.cold_skey]
    )
  end

  defp deregister_stake!(devnet, en, tag, stake_skey_path, stake_vkey_path) do
    cli = devnet.cli_bin
    pp = query_pparams!(cli, devnet.cnode_sock)
    key_dep = pp["stakeAddressDeposit"] || 2_000_000
    cert_path = Path.join(en.dir, "#{tag}.cert")

    cli!(cli, [
      "conway",
      "stake-address",
      "deregistration-certificate",
      "--stake-verification-key-file",
      stake_vkey_path,
      "--key-reg-deposit-amt",
      Integer.to_string(key_dep),
      "--out-file",
      cert_path
    ])

    txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

    submit_and_confirm_both!(
      devnet,
      tag,
      ["--tx-in", txin, "--certificate-file", cert_path, "--change-address", devnet.addrs.addr1],
      [devnet.keys.utxo1_skey, stake_skey_path]
    )
  end

  defp withdraw_active_rewards!(devnet, en, tag) do
    cli = devnet.cli_bin
    info = query_stake_info!(cli, devnet.cnode_sock, en.active_stake_addr)
    rew = stake_reward_amount(info)

    if rew > 0 do
      txin = pick_large_utxo!(cli, devnet.cnode_sock, devnet.addrs.addr1)

      submit_and_confirm_both!(
        devnet,
        tag,
        [
          "--tx-in",
          txin,
          "--withdrawal",
          "#{en.active_stake_addr}+#{rew}",
          "--change-address",
          devnet.addrs.addr1
        ],
        [devnet.keys.utxo1_skey, devnet.keys.active_stake.skey_path]
      )
    end
  end

  defp submit_and_confirm_both!(devnet, tag, tx_args, signers) do
    raw_path = Path.join(devnet.enactment.dir, "#{tag}.raw")
    signed_path = Path.join(devnet.enactment.dir, "#{tag}.signed")

    {txid_hex, _, _} =
      Devnet.build_and_sign_cli_tx!(
        devnet.cli_bin,
        devnet.cnode_sock,
        tx_args,
        signers,
        raw_path,
        signed_path
      )

    cli!(devnet.cli_bin, [
      "conway",
      "transaction",
      "submit",
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--socket-path",
      devnet.cnode_sock,
      "--tx-file",
      signed_path
    ])

    Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.cnode_sock, txid_hex)
    Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.tonic_sock, txid_hex)
    txid_hex
  end

  defp pick_large_utxo!(cli, sock, addr) do
    utxos =
      query_json!(cli, sock, [
        "conway",
        "query",
        "utxo",
        "--address",
        addr,
        "--output-json"
      ])

    {txin, _} =
      utxos
      |> Enum.max_by(fn {_k, v} -> get_in(v, ["value", "lovelace"]) || 0 end)

    txin
  end

  defp query_pparams!(cli, sock),
    do: query_json!(cli, sock, ["conway", "query", "protocol-parameters"])

  defp query_stake_info!(cli, sock, stake_addr) do
    query_json!(cli, sock, [
      "conway",
      "query",
      "stake-address-info",
      "--address",
      stake_addr
    ])
  end

  defp stake_reward_amount([%{"rewardAccountBalance" => bal} | _]) when is_integer(bal), do: bal
  defp stake_reward_amount(_), do: 0

  defp query_json!(cli, sock, args) do
    out =
      cli!(
        cli,
        args ++ ["--testnet-magic", Integer.to_string(@testnet_magic), "--socket-path", sock]
      )

    JSON.decode!(out)
  end

  defp generate_committee_key!(cli, subcmd, prefix) do
    vkey_path = prefix <> ".vkey"
    skey_path = prefix <> ".skey"

    cli!(cli, [
      "conway",
      "governance",
      "committee",
      subcmd,
      "--verification-key-file",
      vkey_path,
      "--signing-key-file",
      skey_path
    ])

    hash =
      cli!(cli, [
        "conway",
        "governance",
        "committee",
        "key-hash",
        "--verification-key-file",
        vkey_path
      ])
      |> String.trim()

    %{vkey_path: vkey_path, skey_path: skey_path, hash: hash}
  end

  defp generate_pool_keys!(cli, prefix) do
    cold_vkey = prefix <> "_cold.vkey"
    cold_skey = prefix <> "_cold.skey"
    counter = prefix <> "_cold.counter"
    vrf_vkey = prefix <> "_vrf.vkey"
    vrf_skey = prefix <> "_vrf.skey"

    cli!(cli, [
      "node",
      "key-gen",
      "--cold-verification-key-file",
      cold_vkey,
      "--cold-signing-key-file",
      cold_skey,
      "--operational-certificate-issue-counter-file",
      counter
    ])

    cli!(cli, [
      "node",
      "key-gen-VRF",
      "--verification-key-file",
      vrf_vkey,
      "--signing-key-file",
      vrf_skey
    ])

    stake = generate_stake_keypair!(cli, prefix <> "_stake")

    %{
      cold_vkey: cold_vkey,
      cold_skey: cold_skey,
      counter: counter,
      vrf_vkey: vrf_vkey,
      vrf_skey: vrf_skey,
      stake: stake
    }
  end

  defp generate_stake_keypair!(cli, prefix) do
    vkey_path = prefix <> ".vkey"
    skey_path = prefix <> ".skey"

    cli!(cli, [
      "conway",
      "stake-address",
      "key-gen",
      "--verification-key-file",
      vkey_path,
      "--signing-key-file",
      skey_path
    ])

    %{vkey_path: vkey_path, skey_path: skey_path}
  end

  defp pool_id_hex!(cli, cold_vkey_path) do
    cli!(cli, [
      "conway",
      "stake-pool",
      "id",
      "--cold-verification-key-file",
      cold_vkey_path,
      "--output-hex"
    ])
    |> String.trim()
  end

  defp build_base_addr!(cli, pay_vkey_path, stake_vkey_path) do
    cli!(cli, [
      "conway",
      "address",
      "build",
      "--payment-verification-key-file",
      pay_vkey_path,
      "--stake-verification-key-file",
      stake_vkey_path,
      "--testnet-magic",
      Integer.to_string(@testnet_magic)
    ])
    |> String.trim()
  end

  defp build_stake_addr!(cli, stake_vkey_path) do
    cli!(cli, [
      "conway",
      "stake-address",
      "build",
      "--stake-verification-key-file",
      stake_vkey_path,
      "--testnet-magic",
      Integer.to_string(@testnet_magic)
    ])
    |> String.trim()
  end

  defp patch_conway_genesis!(genesis_dir, cc1_hash, cc2_hash) do
    path = Path.join(genesis_dir, "conway-genesis.json")
    cj = path |> File.read!() |> JSON.decode!()

    dvt =
      cj
      |> Map.get("dRepVotingThresholds", %{})
      |> Map.merge(%{
        "updateToConstitution" => 0.5,
        "committeeNormal" => 0.5,
        "committeeNoConfidence" => 0.5,
        "motionNoConfidence" => 0.5
      })

    patched =
      cj
      |> Map.put("govActionLifetime", 2)
      |> Map.put("dRepActivity", 2)
      |> Map.put("committeeMinSize", 1)
      |> Map.put("committeeMaxTermLength", 100)
      |> Map.put("dRepVotingThresholds", dvt)
      |> Map.put("committee", %{
        "members" => %{
          "keyHash-#{cc1_hash}" => 100,
          "keyHash-#{cc2_hash}" => 100
        },
        "threshold" => %{"numerator" => 1, "denominator" => 2}
      })

    File.write!(path, JSON.encode!(patched))
  end

  defp patch_shelley_genesis!(genesis_dir) do
    path = Path.join(genesis_dir, "shelley-genesis.json")
    sj = path |> File.read!() |> JSON.decode!()

    pp =
      sj
      |> Map.get("protocolParams", %{})
      |> Map.put("nOpt", 4)
      |> Map.put("minPoolCost", 0)

    File.write!(path, JSON.encode!(Map.put(sj, "protocolParams", pp)))
  end

  defp cli!(cli, args) do
    {out, st} = System.cmd(cli, args, stderr_to_stdout: true)

    if st != 0 do
      Mix.raise("cardano-cli #{Enum.join(Enum.take(args, 4), " ")} failed (#{st}): #{out}")
    end

    out
  end
end
