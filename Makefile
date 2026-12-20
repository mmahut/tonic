export PATH := $(HOME)/.nix-profile/bin:/nix/var/nix/profiles/default/bin:$(PATH)

ifdef IN_NIX_SHELL
NIX :=
else
NIX := nix develop --command
endif

MILESTONE ?= m1
RELAY_DATA ?= data/preprod
RELAY_LOG ?= $(RELAY_DATA)/relay.log
RELAY_CONFIG ?=
PREPROD_DATA ?= $(RELAY_DATA)
PREPROD_LOG ?= $(PREPROD_DATA)/relay.log
PREPROD_CONFIG ?= $(RELAY_CONFIG)
PREPROD_TOPOLOGY ?= config/preprod-topology.json
PREPROD_PORT ?= 3002
PREPROD_METRICS_PORT ?= 12799
MAINNET_DATA ?= data/mainnet
MAINNET_LOG ?= $(MAINNET_DATA)/relay.log
MAINNET_PRODUCER_LOG ?= $(MAINNET_DATA)/producer.log
MAINNET_CONFIG ?=
MAINNET_TOPOLOGY ?= config/mainnet-topology.json
MAINNET_PORT ?= 3005
MAINNET_METRICS_PORT ?= 12801
MAINNET_HOST ?=
MAINNET_KEYS ?=
MAINNET_PRODUCER_ID ?= 66
MAINNET_CIP0203 ?= 1
MAINNET_EPOCH ?=
SNAPSHOT_DIR ?=
SOAK_REPORT ?=
PREVIEW_DATA ?= data/preview
PREVIEW_LOG ?= $(PREVIEW_DATA)/producer.log
PREVIEW_CONFIG ?=
PREVIEW_TOPOLOGY ?= config/preview-topology.json
PREVIEW_PORT ?= 3003
PREVIEW_METRICS_PORT ?= 12800
PREVIEW_PRODUCER_ID ?= 66
PREVIEW_CIP0203 ?= 1
PREVIEW_RELAY_DATA ?= data/preview-relay
PREVIEW_RELAY_LOG ?= $(PREVIEW_RELAY_DATA)/relay.log
PREVIEW_RELAY_PORT ?= 3004
PREVIEW_RELAY_METRICS_PORT ?= 12803
PREVIEW_SHADOW_DATA ?= data/preview-shadow
PREVIEW_SHADOW_PORT ?= 3013
PREVIEW_SHADOW_METRICS_PORT ?= 12810
PREVIEW_SHADOW_CNODE_PORT ?= 3014
MUSASHI_DATA ?= data/musashi-relay
MUSASHI_LOG ?= $(MUSASHI_DATA)/relay.log
MUSASHI_CONFIG ?= data/musashi/config/config.json
MUSASHI_TOPOLOGY ?= config/musashi-topology.json
MUSASHI_PORT ?= 3015
MUSASHI_METRICS_PORT ?= 12815
ifeq ($(origin MUSASHI_DATA),environment)
MUSASHI_PRODUCER_DATA ?= $(MUSASHI_DATA)
else
MUSASHI_PRODUCER_DATA ?= data/musashi-producer
endif
MUSASHI_PRODUCER_LOG ?= $(MUSASHI_PRODUCER_DATA)/producer.log
MUSASHI_PRODUCER_PORT ?= 3011
MUSASHI_PRODUCER_METRICS_PORT ?= 12811
MUSASHI_KEYS ?=
MUSASHI_PRODUCER_ID ?= 66
MUSASHI_CIP0203 ?= 1
MUSASHI_EPOCH ?=
RELEASE_VERSION ?=
export PREPROD_DATA PREPROD_LOG PREPROD_CONFIG PREPROD_TOPOLOGY PREPROD_PORT PREPROD_METRICS_PORT MAINNET_DATA MAINNET_PRODUCER_LOG MAINNET_CONFIG MAINNET_TOPOLOGY MAINNET_PORT MAINNET_METRICS_PORT MAINNET_HOST MAINNET_KEYS MAINNET_PRODUCER_ID MAINNET_CIP0203 MAINNET_EPOCH PREVIEW_DATA PREVIEW_LOG PREVIEW_CONFIG PREVIEW_TOPOLOGY PREVIEW_PORT PREVIEW_METRICS_PORT PREVIEW_PRODUCER_ID PREVIEW_CIP0203 PREVIEW_RELAY_DATA PREVIEW_RELAY_LOG PREVIEW_RELAY_PORT PREVIEW_RELAY_METRICS_PORT SNAPSHOT_DIR SOAK_REPORT PREVIEW_SHADOW_DATA PREVIEW_SHADOW_PORT PREVIEW_SHADOW_METRICS_PORT PREVIEW_SHADOW_CNODE_PORT MUSASHI_DATA MUSASHI_LOG MUSASHI_CONFIG MUSASHI_TOPOLOGY MUSASHI_PORT MUSASHI_METRICS_PORT MUSASHI_PRODUCER_DATA MUSASHI_PRODUCER_LOG MUSASHI_PRODUCER_PORT MUSASHI_PRODUCER_METRICS_PORT MUSASHI_KEYS MUSASHI_PRODUCER_ID MUSASHI_CIP0203 MUSASHI_EPOCH RELEASE_VERSION

.PHONY: all build release deps compile test format check-format sources conformance fuzz-tx fuzz-plutus fuzz-chain fuzz-soak fuzz-marathon mempool-mirror upstream-conformance validate-reports gate gate-only ci-check clean help oracle-start oracle-stop oracle-status follow-preprod storage-bench run-relay run-preprod-relay run-preview-relay run-musashi-relay musashi-relay musashi-schedule run-musashi-producer musashi-producer mainnet-snapshot run-mainnet-relay mainnet-schedule run-mainnet-producer mainnet-producer preview-snapshot preview-schedule run-preview-producer preview-producer preview-shadow-bootstrap preview-shadow-start preview-shadow-stop preview-shadow-status preview-shadow-verify p2p-soak-start p2p-soak-stop p2p-soak-status p2p-soak-verify

all: build test

build: deps compile

release: deps
	$(NIX) bash scripts/build_release.sh

deps:
	$(NIX) mix deps.get

compile: deps
	$(NIX) mix compile --warnings-as-errors

test: deps
	$(NIX) sh -c 'MIX_ENV=test mix compile --warnings-as-errors && mix test'

format:
	$(NIX) mix format

check-format:
	$(NIX) mix format --check-formatted

sources:
	$(NIX) sh scripts/fetch_sources.sh

conformance:
	$(NIX) mix conformance.run

fuzz-tx:
	$(NIX) mix conformance.fuzz_tx $(FUZZ_ARGS)

fuzz-plutus:
	$(NIX) mix conformance.fuzz_plutus $(FUZZ_ARGS)

fuzz-chain:
	$(NIX) mix conformance.fuzz_chain $(FUZZ_ARGS)

fuzz-soak:
	$(NIX) mix conformance.fuzz_soak $(FUZZ_ARGS)

fuzz-marathon:
	$(NIX) mix conformance.fuzz_marathon $(FUZZ_ARGS)

.PHONY: ndc-pr31 state-parity upstream-conformance
ndc-pr31:
	$(NIX) mix conformance.ndc_pr31

state-parity:
	$(NIX) mix conformance.state_parity $(PARITY_ARGS)

mempool-mirror:
	$(NIX) mix conformance.mempool_mirror $(MIRROR_ARGS)

upstream-conformance:
	$(NIX) mix conformance.upstream_plutus
	$(NIX) mix conformance.cbor_dijkstra
	$(NIX) mix conformance.upstream_ledger

validate-reports:
	$(NIX) python3 scripts/validate_reports.py

gate: conformance validate-reports
	$(NIX) mix gate $(MILESTONE) --output reports/gate-$(MILESTONE).json

gate-only:
	$(NIX) mix gate $(MILESTONE) --output reports/gate-$(MILESTONE).json

ci-check:
	$(NIX) sh scripts/ci_check.sh

oracle-start:
	$(NIX) sh scripts/oracle_preprod.sh start

oracle-stop:
	$(NIX) sh scripts/oracle_preprod.sh stop

oracle-status:
	$(NIX) sh scripts/oracle_preprod.sh status

follow-preprod:
	$(NIX) mix network.follow --topology config/preprod-topology.json --magic 1

storage-bench:
	$(NIX) mix storage.bench --output reports/storage-benchmark-rocksdb.json

run-preprod-relay:
	$(NIX) bash -o pipefail -c 'ulimit -n 65536 2>/dev/null || true; export ERL_CRASH_DUMP_SECONDS=0; export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"; mkdir -p "$(PREPROD_DATA)" && CFG="$(PREPROD_CONFIG)"; if [ -z "$$CFG" ]; then CFG="$$(dirname "$$(which cardano-node)")/../share/cardano-node/preprod/config.json"; fi; set -- --config "$$CFG" --topology "$(PREPROD_TOPOLOGY)" --network preprod --database-path "$(PREPROD_DATA)" --socket-path "$(PREPROD_DATA)/node.socket" --port "$(PREPROD_PORT)" --metrics-port "$(PREPROD_METRICS_PORT)"; if [ -n "$(SNAPSHOT_DIR)" ]; then set -- "$$@" --snapshot-dir "$(SNAPSHOT_DIR)"; fi; SOAK_ARG="$(SOAK_REPORT)"; if [ -z "$$SOAK_ARG" ]; then SOAK_ARG="$(PREPROD_DATA)/m7-relay-soak.json"; fi; set -- "$$@" --soak-report "$$SOAK_ARG"; mix node.run "$$@" 2>&1 | tee -a "$(PREPROD_LOG)"'

run-relay: run-preprod-relay

run-preview-relay:
	$(NIX) bash -o pipefail -c 'ulimit -n 65536 2>/dev/null || true; export ERL_CRASH_DUMP_SECONDS=0; export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"; mkdir -p "$(PREVIEW_RELAY_DATA)" && CFG="$(PREVIEW_CONFIG)"; if [ -z "$$CFG" ]; then CFG="$$(dirname "$$(which cardano-node)")/../share/cardano-node/preview/config.json"; fi; set -- --config "$$CFG" --topology "$(PREVIEW_TOPOLOGY)" --network preview --database-path "$(PREVIEW_RELAY_DATA)" --socket-path "$(PREVIEW_RELAY_DATA)/node.socket" --port "$(PREVIEW_RELAY_PORT)" --metrics-port "$(PREVIEW_RELAY_METRICS_PORT)"; if [ -n "$(SNAPSHOT_DIR)" ]; then set -- "$$@" --snapshot-dir "$(SNAPSHOT_DIR)"; fi; SOAK_ARG="$(SOAK_REPORT)"; if [ -z "$$SOAK_ARG" ]; then SOAK_ARG="$(PREVIEW_RELAY_DATA)/preview-relay-soak.json"; fi; set -- "$$@" --soak-report "$$SOAK_ARG"; mix node.run "$$@" 2>&1 | tee -a "$(PREVIEW_RELAY_LOG)"'

run-musashi-relay:
	$(NIX) bash -o pipefail -c 'ulimit -n 65536 2>/dev/null || true; export ERL_CRASH_DUMP_SECONDS=0; export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"; mkdir -p "$(MUSASHI_DATA)" && set -- --config "$(MUSASHI_CONFIG)" --topology "$(MUSASHI_TOPOLOGY)" --network musashi --database-path "$(MUSASHI_DATA)" --socket-path "$(MUSASHI_DATA)/node.socket" --port "$(MUSASHI_PORT)" --metrics-port "$(MUSASHI_METRICS_PORT)"; if [ -n "$(SNAPSHOT_DIR)" ]; then set -- "$$@" --snapshot-dir "$(SNAPSHOT_DIR)"; fi; SOAK_ARG="$(SOAK_REPORT)"; if [ -z "$$SOAK_ARG" ]; then SOAK_ARG="$(MUSASHI_DATA)/musashi-relay-soak.json"; fi; set -- "$$@" --soak-report "$$SOAK_ARG"; mix node.run "$$@" 2>&1 | tee -a "$(MUSASHI_LOG)"'

musashi-relay: run-musashi-relay

musashi-schedule: compile
	$(NIX) env MUSASHI_DATA="$(MUSASHI_PRODUCER_DATA)" MUSASHI_LOG="$(MUSASHI_PRODUCER_LOG)" MUSASHI_PORT="$(MUSASHI_PRODUCER_PORT)" MUSASHI_METRICS_PORT="$(MUSASHI_PRODUCER_METRICS_PORT)" bash scripts/musashi_producer.sh schedule

run-musashi-producer: compile
	$(NIX) env MUSASHI_DATA="$(MUSASHI_PRODUCER_DATA)" MUSASHI_LOG="$(MUSASHI_PRODUCER_LOG)" MUSASHI_PORT="$(MUSASHI_PRODUCER_PORT)" MUSASHI_METRICS_PORT="$(MUSASHI_PRODUCER_METRICS_PORT)" bash scripts/musashi_producer.sh run

musashi-producer: run-musashi-producer

mainnet-snapshot:
	$(NIX) bash scripts/fetch_mainnet_snapshot.sh

run-mainnet-relay:
	$(NIX) bash -o pipefail -c 'ulimit -n 65536 2>/dev/null || true; export ERL_CRASH_DUMP_SECONDS=0; export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"; mkdir -p "$(MAINNET_DATA)" && CFG="$(MAINNET_CONFIG)"; if [ -z "$$CFG" ]; then CFG="$$(dirname "$$(which cardano-node)")/../share/cardano-node/mainnet/config.json"; fi; set -- --config "$$CFG" --topology "$(MAINNET_TOPOLOGY)" --network mainnet --database-path "$(MAINNET_DATA)" --socket-path "$(MAINNET_DATA)/node.socket" --port "$(MAINNET_PORT)" --metrics-port "$(MAINNET_METRICS_PORT)"; if [ -n "$(SNAPSHOT_DIR)" ]; then set -- "$$@" --snapshot-dir "$(SNAPSHOT_DIR)"; fi; SOAK_ARG="$(SOAK_REPORT)"; if [ -z "$$SOAK_ARG" ]; then SOAK_ARG="$(MAINNET_DATA)/mainnet-relay-soak.json"; fi; set -- "$$@" --soak-report "$$SOAK_ARG"; mix node.run "$$@" 2>&1 | tee -a "$(MAINNET_LOG)"'

mainnet-schedule: compile
	$(NIX) bash scripts/mainnet_producer.sh schedule

run-mainnet-producer: compile
	$(NIX) bash scripts/mainnet_producer.sh run

mainnet-producer: run-mainnet-producer

preview-snapshot:
	$(NIX) bash scripts/fetch_preview_snapshot.sh

preview-schedule: compile
	$(NIX) bash scripts/preview_producer.sh schedule

run-preview-producer: compile
	$(NIX) bash scripts/preview_producer.sh run

preview-producer: run-preview-producer

preview-shadow-bootstrap:
	$(NIX) bash scripts/preview_shadow.sh bootstrap

preview-shadow-start: compile
	$(NIX) bash scripts/preview_shadow.sh start

preview-shadow-stop:
	$(NIX) bash scripts/preview_shadow.sh stop

preview-shadow-status:
	$(NIX) bash scripts/preview_shadow.sh status

preview-shadow-verify:
	$(NIX) bash scripts/preview_shadow.sh verify

p2p-soak-start: compile
	$(NIX) bash scripts/p2p_soak.sh start

p2p-soak-stop:
	$(NIX) bash scripts/p2p_soak.sh stop

p2p-soak-status:
	$(NIX) bash scripts/p2p_soak.sh status

p2p-soak-verify:
	$(NIX) bash scripts/p2p_soak.sh verify

help:
	@printf "Tonic Makefile targets:\n\n"
	@printf "Build & Test:\n"
	@printf "  make all                       Fetch deps, compile, and run all tests\n"
	@printf "  make build                     Fetch deps and compile\n"
	@printf "  make release                   Build standalone release tarball in dist/\n"
	@printf "  make deps                      Fetch Mix dependencies\n"
	@printf "  make compile                   Compile with warnings as errors\n"
	@printf "  make test                      Compile test env and run ExUnit suite\n"
	@printf "  make format                    Format Elixir source files\n"
	@printf "  make check-format              Verify Elixir code formatting\n"
	@printf "  make clean                     Remove _build and deps\n"
	@printf "  make help                      Show this help message\n\n"
	@printf "Conformance & Gates:\n"
	@printf "  make sources                   Fetch pinned upstream reference sources\n"
	@printf "  make conformance               Run conformance suites and write reports\n"
	@printf "  make fuzz-tx                   Run differential tx fuzzer\n"
	@printf "  make fuzz-plutus               Run differential Plutus fuzzer\n"
	@printf "  make fuzz-chain                Run differential chain/fork fuzzer\n"
	@printf "  make fuzz-soak                 Run multi-epoch soak parity test\n"
	@printf "  make fuzz-marathon             Run continuous rotating fuzz marathon\n"
	@printf "  make validate-reports          Validate generated JSON reports\n"
	@printf "  make gate MILESTONE=m5         Run conformance, report validation, and milestone gate\n"
	@printf "  make gate-only MILESTONE=m5    Run milestone gate check only\n"
	@printf "  make ci-check                  Run full CI verification script\n"
	@printf "  make storage-bench             Run RocksDB storage benchmark\n\n"
	@printf "Mainnet:\n"
	@printf "  make mainnet-snapshot          Fetch latest mainnet Mithril ancillary snapshot\n"
	@printf "  make run-mainnet-relay         Run mainnet relay soak node\n"
	@printf "  make mainnet-schedule          Print mainnet leader schedule (needs MAINNET_KEYS)\n"
	@printf "  make mainnet-producer          Run mainnet block producer (needs MAINNET_KEYS)\n"
	@printf "  make run-mainnet-producer      Alias for mainnet-producer\n\n"
	@printf "Preprod:\n"
	@printf "  make oracle-start              Start local preprod cardano-node oracle\n"
	@printf "  make oracle-stop               Stop local preprod cardano-node oracle\n"
	@printf "  make oracle-status             Check local preprod cardano-node oracle status\n"
	@printf "  make follow-preprod            Follow preprod headers/blocks from topology peers\n"
	@printf "  make run-preprod-relay         Run preprod relay soak node\n"
	@printf "  make run-relay                 Alias for run-preprod-relay\n\n"
	@printf "Preview:\n"
	@printf "  make preview-snapshot          Fetch latest preview Mithril ancillary snapshot\n"
	@printf "  make run-preview-relay         Run preview relay soak node\n"
	@printf "  make preview-schedule          Print preview leader schedule\n"
	@printf "  make preview-producer          Run preview block producer\n"
	@printf "  make run-preview-producer      Alias for preview-producer\n"
	@printf "  make preview-shadow-bootstrap  Bootstrap isolated preview shadow-forge env\n"
	@printf "  make preview-shadow-start      Start isolated preview shadow-forge test\n"
	@printf "  make preview-shadow-stop       Stop isolated preview shadow-forge test\n"
	@printf "  make preview-shadow-status     Check preview shadow-forge status\n"
	@printf "  make preview-shadow-verify     Verify preview shadow-forge results\n"
	@printf "  make p2p-soak-start            Start live preview P2P & PeerSharing soak node\n"
	@printf "  make p2p-soak-stop             Stop live preview P2P soak node\n"
	@printf "  make p2p-soak-status           Check live preview P2P soak metrics\n"
	@printf "  make p2p-soak-verify           Monitor P2P soak connections & verify PeerSharing\n\n"
	@printf "Musashi (Leios):\n"
	@printf "  make musashi-relay             Run Musashi Dijkstra/Leios relay node\n"
	@printf "  make musashi-schedule          Print Musashi leader schedule\n"
	@printf "  make musashi-producer          Run Musashi Dijkstra/Leios block producer\n"
	@printf "  make run-musashi-producer      Alias for musashi-producer\n\n"
	@printf "Common Variables:\n"
	@printf "  MAINNET_KEYS=/path/to/keys     Path containing kes.skey, vrf.skey, opcert.cert\n"
	@printf "  MAINNET_TOPOLOGY=path.json     Topology JSON (required for mainnet-producer)\n"
	@printf "  MAINNET_CONFIG=config.json     Node config JSON (default: Nix mainnet config)\n"
	@printf "  MAINNET_DATA=data/mainnet      Mainnet DB/socket dir (PORT=3005, METRICS_PORT=12801)\n"
	@printf "  MAINNET_HOST=127.0.0.1         Listen override (producer defaults to 127.0.0.1)\n"
	@printf "  MAINNET_EPOCH=673              Target epoch for mainnet-schedule\n"
	@printf "  MAINNET_PRODUCER_ID=66         CIP-0203 producer ID (MAINNET_CIP0203=1 for payload)\n"
	@printf "  SNAPSHOT_DIR=/path/to/snap     Explicit Mithril ledger snapshot directory\n"
	@printf "  MILESTONE=m5                   Target milestone for gate / gate-only\n"
	@printf "  IN_NIX_SHELL=1                 Skip nix develop wrapper (for non-Nix hosts)\n"

clean:
	rm -rf _build deps
