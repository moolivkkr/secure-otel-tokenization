OCB_VERSION   := v0.163.0
CONTRIB_VER   := v0.163.0
BUILD         := $(CURDIR)/_build
REDACT        := components/processor/patternredactprocessor
ENGINE        := internal/patternengine

.PHONY: perf-matrix bench-matrix live-keyoutage test bench bench-processors test-integration compare compare-binary compare-onepass build-cyber-otel-dev build-gateway-dev identity-agent live-athenz live-rotation loadgen load-e2e idperf perf-gate build-redact-dev telemetrygen smoke-redact-dev detokenizer smoke-tokenize-dev kmslocal ztslocal kms-e2e build-lakehouse-dev lakehouse-e2e lakehouse-test lakehouse-programs

test:
	cd $(ENGINE) && go test -race -cover ./...
	cd $(REDACT) && go test -race -cover ./...

bench:
	cd $(ENGINE) && go test -run '^$$' -bench . -benchmem .

# NFR-PERF-03 latency gate (p99 <= 10us per 1 KiB value, 200 rules); run on the reference host class.
perf-gate:
	cd $(ENGINE) && PERF_GATE=1 go test -count=1 -run TestNFRPerf03 -v .

# Dev-only collector: plain OTLP on loopback -> patternredact -> debug. Never shipped (FR-DIST-04).
build-redact-dev:
	mkdir -p $(BUILD)
	cd distributions/redact-dev && go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config manifest.yaml

telemetrygen:
	GOBIN=$(BUILD) go install github.com/open-telemetry/opentelemetry-collector-contrib/cmd/telemetrygen@$(CONTRIB_VER)

smoke-redact-dev: build-redact-dev telemetrygen
	scripts/smoke-redact-dev.sh

detokenizer:
	cd services/detokenizer && go build -o $(BUILD)/detokenizer .

smoke-tokenize-dev: build-redact-dev telemetrygen detokenizer
	scripts/smoke-tokenize-dev.sh

# Local AWS KMS (wire-compatible) for development and kms-e2e. Never for production.
kmslocal:
	cd internal/kmskeys && go build -o $(BUILD)/kmslocal ./cmd/kmslocal

# Local Athenz ZTS with its instance providers and CAs, for user-login, identity-agent and the detokenizer
# in athenz mode. Never for production. Configuration: services/detokenizer/cmd/ztslocal/example.yaml.
ztslocal:
	cd services/detokenizer && go build -o $(BUILD)/ztslocal ./cmd/ztslocal

# End to end with reveal keys in KMS: KMS_MODE=local (default, kmslocal) or KMS_MODE=aws (profiles).
kms-e2e: kmslocal detokenizer build-redact-dev telemetrygen
	scripts/kms-e2e-local.sh

# patternredact vs tokenize vs both, on identical 100-record batches of ~1 KiB logs.
bench-processors:
	cd test/perf && go test -run '^$$' -bench . -benchmem -benchtime 2s -count 3 .

# Exhaustive tokenize/redact suite: golden corpus, long and dense messages, round-trip property.
test-integration:
	cd test/integration && go test -race -count=1 -v -run 'Golden|Long|Dense|Property|Deterministic' .

# None vs upstream redactionprocessor vs patternredact vs tokenize, same 5 PII rules, identical logs:
# PII leaked, near-miss false positives, reversibility, then throughput.
compare:
	cd test/integration && go test -count=1 -v -run TestCompareProcessors .
	cd test/integration && go test -run '^$$' -bench 'CompareProcessors/[2345]' -benchmem -benchtime 300x -count 3 .

# Same comparison through the real collector binary: OTLP/gRPC in -> processors -> otlp_grpc out.
compare-binary: build-redact-dev
	cd test/integration && COLLECTOR_BIN=$(BUILD)/redact-dev/otelcol-redact-dev go test -count=1 -v -run TestBinaryCompare .

# One tokenize pass (PII tokenize + credentials mask) vs tokenize -> patternredact, same rules and messages.
compare-onepass:
	cd test/integration && go test -count=1 -v -run TestOnePassVsChain .
	cd test/integration && go test -run '^$$' -bench OnePassVsChain -benchtime 300x -count 3 .

# cyber-otel agent dev build (both key providers + debug; never shipped).
build-cyber-otel-dev:
	mkdir -p $(BUILD)
	cd distributions/cyber-otel-dev && go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config manifest.yaml

# The copy in this repository (scripts/sync-identity-platform.sh), or another checkout.
IDENTITY_PLATFORM ?= $(CURDIR)/third_party/identity-platform/identity
identity-agent:
	cd $(IDENTITY_PLATFORM) && go build -o $(BUILD)/identity-agent ./cmd/identity-agent

# Live e2e against the dev Athenz (needs a dev-agent.sh tenant; reaches *.vertix.internal).
live-athenz: build-cyber-otel-dev identity-agent detokenizer telemetrygen
	scripts/live-athenz-local.sh

build-gateway-dev:
	mkdir -p $(BUILD)
	cd distributions/gateway-dev && go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config manifest.yaml

# Rotation under load: cyber-otel -> gateway (workloadauth mTLS + bound token) while the agent
# certificate rotates every ~2 minutes. DURATION/RATE override the 5m x 50 logs/s default.
live-rotation: build-cyber-otel-dev build-gateway-dev identity-agent detokenizer telemetrygen
	scripts/live-rotation-local.sh

# Key-service outage during data-key rotation: nothing masked, every token's key registered.
live-keyoutage: build-cyber-otel-dev identity-agent detokenizer telemetrygen
	scripts/live-keyoutage-local.sh

loadgen:
	cd test/loadgen && go build -o $(BUILD)/loadgen .

# Sustained e2e load matrix (5 configs x sizes x PII counts, DURATION each at RATE rec/s), real
# binaries, live dev Athenz for the auth configs. Results: _build/load-e2e/results.jsonl.
load-e2e: build-cyber-otel-dev build-gateway-dev identity-agent detokenizer loadgen
	scripts/load-e2e.sh

# Time cost of identity and key management, live (bootstrap, refresh, tokens, verify, keys, DEKs,
# reveal, startup). Results: _build/idperf-run/results.jsonl.
idperf: build-cyber-otel-dev identity-agent detokenizer
	cd test/idperf && go build -o $(BUILD)/idperf .
	scripts/idperf-local.sh

# Endpoint resource matrix: none vs basic vs advanced tokenization, agent in a container under a hard
# CPU limit (1/2/4 cores), loads, sizes, valid PII and decoys. Needs Docker. Results:
# _build/perf/results.jsonl. Override DURATION, CONFIGS or PLAN_FILE (see the script).
perf-matrix:
	scripts/perf-matrix.sh

# In-process ns/record for basic vs advanced across size, PII and decoys per record.
bench-matrix:
	cd test/perf && go test -run '^$$' -bench Matrix -benchtime 1s -count 3 .

# Lakehouse (lakehouse/README.md): log files -> tokenize -> S3 -> Iceberg -> SELECT detok(...) in Spark.
build-lakehouse-dev:
	mkdir -p $(BUILD)
	cd distributions/lakehouse-dev && go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config manifest.yaml

# The five programs that the demo and lakehouse-e2e run.
lakehouse-programs: build-lakehouse-dev detokenizer kmslocal ztslocal identity-agent

# Both datasets end to end with reveal keys in kmslocal; needs Docker. ROWS=3000 SEED=42 KEEP=1 to vary.
lakehouse-e2e: lakehouse-programs
	lakehouse/test/e2e.sh

# Datasets against their samples, and the generated Databricks SQL against detok.py. No Docker.
lakehouse-test:
	/usr/bin/python3 -B lakehouse/samples/endpoint/check.py
	/usr/bin/python3 -B lakehouse/samples/payments/check.py
	/usr/bin/python3 -B lakehouse/databricks/build_functions.py --check
