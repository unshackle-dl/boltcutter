# boltcutter

The native downloader of [unshackle](https://github.com/unshackle-dl/unshackle), in Rust with BoringSSL.

## Build from source

The build compiles BoringSSL from source. It needs Rust ([rustup](https://rustup.rs/)), CMake 3.22 or newer, a C and C++ compiler, libclang, and NASM on Windows.

- Linux (Debian or Ubuntu): `sudo apt install build-essential cmake libclang-dev`.
- macOS: `xcode-select --install` and `brew install cmake`. The Xcode command line tools give the compiler and libclang.
- Windows: install the Visual Studio Build Tools with the "Desktop development with C++" workload, CMake, LLVM (for libclang) and NASM. Put `cmake` and `nasm` on your `PATH`.

Build the executable:

```shell
cargo build --release
```

The executable is `target/release/boltcutter` (`boltcutter.exe` on Windows). Run `target/release/boltcutter --version` to check it.

To build a wheel, use [maturin](https://www.maturin.rs/):

```shell
uvx maturin build --release --out dist
```

The release workflow builds the Linux wheels with zig, which links against glibc 2.17. The `args` of the Linux rows in `.github/workflows/release.yml` give the maturin options.

If the build stops with `Unable to find libclang`, set `LIBCLANG_PATH` to the folder that holds `libclang.so` (`libclang.dll` on Windows, `libclang.dylib` on macOS). When that folder is not the libclang of your system, a build without zig also needs `BINDGEN_EXTRA_CLANG_ARGS` set to `-I<llvm>/lib/clang/<version>/include` of the same LLVM. Without it, the build stops with `'stddef.h' file not found`. Do not set `BINDGEN_EXTRA_CLANG_ARGS` for a zig build: there, it stops the build with `unknown type name 'uint8_t'`.

## Bench

`bash bench/run.sh <binary> [<other binary> ...]` starts five loopback origins (ports 18080-18083 and 18443) and
compares the binaries on six workloads, interleaved.

`bash bench/run.sh --e2e <unshackle checkout> <binary> [<old binary> <old checkout>]` times the same origins through
unshackle 8.0.0 or newer: the binary, and the old binary through the old checkout, in interleaved rounds. It needs uv and a synced environment in the first checkout; the old checkout runs in that
environment. Each checkout must speak the job protocol of its binary.

`python3 bench/bench.py <binary> <url base> <segments> <size> <workers> [runs] [extra job json]` runs one job and
prints the median MB/s and CPU seconds per GB. Segment i is `<url base>/seg<i>.mp4`. It sends the job fields of the
job protocol of the binary, so an old binary and a new one take the same command.

`bash bench/cdn.sh start` starts nginx as a CDN edge: 19080 HTTP/1.1, 19443 TLS HTTP/1.1, 19444 TLS HTTP/2 and 19445 TLS
HTTP/1.1 at 5 MB/s per connection. `/<64k|256k|1m|4m|12m|2g>/<name>` answers a file of that size, with ranges, so
`https://127.0.0.1:19443/64k` is a URL base for bench.py. `NGINX_BIN` names the nginx binary (nginx on PATH by default),
`BIND` the listen address (127.0.0.1) and `CDN_DIR` the folder of its files (/dev/shm/boltcutter-cdn).
`bash bench/cdn.sh stop` stops it.

`bash bench/shaped.sh <rtt ms> <gbit> <size> <segments> <workers> <binary> [<binary> ...]` runs bench.py over a shaped
link: the bench origin and boltcutter in two network namespaces, the origin side at the given rate through a buffer of
one bandwidth-delay product, and the client side with the given delay. It needs unprivileged user namespaces, iproute2
and tc, and no root.

To bench a real network, start the edge on a second machine with `BIND=0.0.0.0 bash bench/cdn.sh start` and give
bench.py its address, such as `https://10.0.0.2:19443/4m`. Loopback numbers measure CPU and the cost of each request;
a second machine adds the network card and the round trip.

Each form needs Linux, Python 3, openssl and the libclang variables above. `ROUNDS` and `RUNS` set the rounds and the
runs per round, `JSON` names a file for every run, and `BENCH_DIR` names the folder for the downloads (up to 1 GiB per
batch; a temporary folder by default).

## Release

1. Set the new version in `Cargo.toml`, run `cargo update --workspace`, and commit both files.
2. Push the commit to `main`. The `release` workflow runs the tests and builds the five wheels. When all five builds pass and no release `v<version>` exists, it publishes that release with the five wheels. After a failed build, re-run the failed jobs.
3. In unshackle, change the version in the five dependency lines, then run `uv lock`.

A push to `main` that keeps a released version runs the tests and the builds, and publishes nothing. A pull request also publishes nothing.

## Licence

GPL-3.0, the same as unshackle. See [LICENSE](LICENSE).
