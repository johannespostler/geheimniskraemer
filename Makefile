.PHONY: build test e2e vet vuln

build:
	go build -o gk .

test:
	go test .
	node --test tests/*.test.mjs

# Needs: npm install && npx playwright install chromium
e2e:
	npx playwright test

vet:
	go vet ./...
	node --check web/app.js
	node --check web/crypto.js

# Known vulnerabilities in the Go dependencies that the code actually reaches.
# The version is pinned (and verified against the Go checksum database); bump
# it by hand now and then.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
