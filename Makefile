OCB_VERSION   := v0.163.0
CONTRIB_VER   := v0.163.0
BUILD         := $(CURDIR)/_build
REDACT        := components/processor/patternredactprocessor

.PHONY: test bench perf-gate build-redact-dev telemetrygen smoke-redact-dev

test:
	cd $(REDACT) && go test -race -cover ./...

bench:
	cd $(REDACT) && go test -run '^$$' -bench . -benchmem ./internal/engine

# NFR-PERF-03 latency gate (p99 <= 10us per 1 KiB value, 200 rules); run on the reference host class.
perf-gate:
	cd $(REDACT) && PERF_GATE=1 go test -count=1 -run TestNFRPerf03 -v ./internal/engine

# Dev-only collector: plain OTLP on loopback -> patternredact -> debug. Never shipped (FR-DIST-04).
build-redact-dev:
	mkdir -p $(BUILD)
	cd distributions/redact-dev && go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config manifest.yaml

telemetrygen:
	GOBIN=$(BUILD) go install github.com/open-telemetry/opentelemetry-collector-contrib/cmd/telemetrygen@$(CONTRIB_VER)

smoke-redact-dev: build-redact-dev telemetrygen
	scripts/smoke-redact-dev.sh
