GO ?= go
GOLANGCI ?= go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2

.PHONY: check test fmt

check: ## gofmt + vet + golangci-lint (red when anything drifts)
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed in:"; gofmt -l .; exit 1; }
	$(GO) vet ./...
	$(GOLANGCI) run

test: ## go test ./... -race
	$(GO) test ./... -race

fmt:
	gofmt -w .
