# Contributing

CrashSight welcomes focused contributions to Linux crash capture, bounded
evidence, recovery, documentation, and the supplied real-process scenarios.

By submitting a contribution, you confirm that you have the right to provide it
and agree that it is licensed under LGPL-2.1-or-later.

This project follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Before opening a pull request

1. Build on an x86_64 Linux host using the prerequisites in `README.md`.
2. Run `sh tests/run_all.sh 1`.
3. Repeat timing, concurrency, retention, and lifecycle changes with
   `sh tests/run_all.sh 10`.
4. Run `git diff --check`.
5. Do not commit generated objects, `vmlinux.h`, evidence, machine-specific
   paths, raw addresses, customer data, credentials, private endpoints, or
   product-specific integrations.
6. Document kernel, libbpf, privilege, resource, privacy, ABI, and cleanup
   implications.

Keep changes small, preserve negative controls, and add real-process coverage
for behavior changes. Do not replace privileged integration checks with mocks.
