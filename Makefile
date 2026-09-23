.PHONY: check test e2e kernel kernel-test release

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

# The shipped Kata guest kernel, from the pinned Kata config.
kernel:
	scripts/build-kernel.sh kernel dist/stage-kernel

# Boots the shipped kernel with its drivers, then runs the full e2e on the same
# kernel tree plus the test-only options in kernel/e2e.conf.
kernel-test: kernel
	scripts/build-kernel.sh e2e dist/stage-kernel-e2e
	E2E_MODE=smoke E2E_KERNEL=dist/stage-kernel/vmlinux-azima test/vm/e2e.sh
	E2E_KERNEL=dist/stage-kernel-e2e/vmlinux-azima test/vm/e2e.sh

release:
	bash scripts/package-release.sh
