BENCH_OUT ?= benchmark.out
BENCH_TIME ?= 2s

.PHONY: all
all: test

.PHONY: fmt
fmt:
	go vet ./...
	go fmt ./...

.PHONY: fix
fix: fmt
	go fix ./...

.PHONY: clean
clean:
	rm -f coverprofile.out "$(BENCH_OUT)" "$(BENCH_OUT)".tmp.*

.PHONY: test
test: fmt
	golangci-lint run ./...
	ginkgo run -cover ./...

.PHONY: validate
validate: fix test

.PHONY: benchmark
benchmark:
	@bash -o pipefail -c 'tmp=$$(mktemp "$(BENCH_OUT).tmp.XXXXXX") && trap "rm -f \"$$tmp\"" EXIT && go test -run="^$$" -bench=. -benchmem -benchtime="$(BENCH_TIME)" ./pkg/testing | grep -E "^(goos:|goarch:|pkg:|cpu:|Benchmark|PASS|ok)" | tee "$$tmp" && chmod "$$(printf "%04o" $$((0666 & ~8#$$(umask))))" "$$tmp" && mv -f "$$tmp" "$(BENCH_OUT)"'

.PHONY: benchmark-report
benchmark-report:
	@if [ ! -f "$(BENCH_OUT)" ]; then $(MAKE) benchmark; fi
	@awk '\
		/^goos:/   { goos = $$2 } \
		/^goarch:/ { goarch = $$2 } \
		/^cpu:/    { sub(/^cpu:[ \t]*/, ""); cpu = $$0 } \
		/^Benchmark/ { \
			name = $$1; \
			sub(/^BenchmarkSecurityFilterChain\//, "", name); \
			sub(/-[0-9]+$$/, "", name); \
			iters = $$2; \
			ns = $$3 + 0; \
			bytes = $$5 + 0; \
			allocs = $$7 + 0; \
			if (name == "WithoutSecurity") { base = ns } \
			n++; \
			names[n] = name; nss[n] = ns; bytess[n] = bytes; allocss[n] = allocs; \
		} \
		END { \
			printf "\nSecurity Filter Chain Benchmark Report\n"; \
			printf "======================================\n"; \
			if (cpu != "") printf "Environment: %s/%s (%s)\n\n", goos, goarch, cpu; \
			printf "%-40s %11s %12s %13s %10s %10s\n", "Scenario", "ns/op", "Overhead", "req/s", "B/op", "allocs/op"; \
			printf "%-40s %11s %12s %13s %10s %10s\n", "----------------------------------------", "-----------", "------------", "-------------", "----------", "----------"; \
			for (i = 1; i <= n; i++) { \
				rps = (nss[i] > 0) ? 1e9 / nss[i] : 0; \
				if (names[i] == "WithoutSecurity" || base <= 0) { \
					ov = "baseline"; \
				} else { \
					ov = sprintf("+%.1f ns", nss[i] - base); \
				} \
				printf "%-40s %11.1f %12s %13.0f %10d %10d\n", names[i], nss[i], ov, rps, bytess[i], allocss[i]; \
			} \
			printf "\n"; \
		}' "$(BENCH_OUT)"
