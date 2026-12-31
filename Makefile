.PHONY: build test vet web-build up down cli-sample

build:
	CGO_ENABLED=0 go build -trimpath -o bin/keypath-api ./cmd/api
	CGO_ENABLED=0 go build -trimpath -o bin/keypath-worker ./cmd/worker
	CGO_ENABLED=0 go build -trimpath -o bin/keypath-cli ./cmd/cli

vet:
	go vet ./...

test:
	go test -v ./...

web-build:
	cd web && npm ci && npm run build

up:
	docker compose -f deploy/docker-compose.yml up --build -d

down:
	docker compose -f deploy/docker-compose.yml down

cli-sample:
	go run ./cmd/cli scan www.amazon.in --depth standard
