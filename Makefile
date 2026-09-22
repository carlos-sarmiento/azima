.PHONY: check test e2e release

check:
	test -z "$$(gofmt -l cmd internal test)"
	go vet ./...
	go test -race ./...
	python3 -m unittest discover -s scripts -p 'test_*.py'

test:
	go test ./...

# Boots a QEMU VM (KVM when available) and runs the full USB/IP path.
e2e:
	test/vm/e2e.sh

release:
	bash scripts/package-release.sh
