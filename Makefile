.PHONY: test lint demo

RUN = go run ./plugin/scripts
R = examples/reports

test:
	test -z "$$(gofmt -l plugin/scripts tests examples/linkcheck/escape/main.go examples/linkcheck/parse/main.go examples/linkcheck/bump/main.go)"
	go vet ./...
	go vet ./tests/testdata/fakegovulncheck
	cd examples/linkcheck/escape && go vet ./...
	cd examples/linkcheck/parse && go vet ./...
	cd examples/linkcheck/bump && go vet ./...
	go test ./...

lint:
	claude plugin validate ./plugin --strict
	claude plugin validate . --strict

# escape -> parse has new findings on purpose, so -fail exits non-zero there,
# and a failed build must be refused.
demo:
	$(RUN) $(R)/escape.json.gz $(R)/parse.json.gz
	$(RUN) $(R)/parse.json.gz $(R)/bump.json.gz
	$(RUN) -fail $(R)/escape.json.gz $(R)/escape-again.json.gz
	! $(RUN) -fail $(R)/escape.json.gz $(R)/parse.json.gz > /dev/null
	! $(RUN) $(R)/escape.json.gz $(R)/failed-build.json
