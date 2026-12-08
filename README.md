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
unshackle: the Python downloader against the binary, and against the old binary through the old checkout, in
interleaved rounds. It needs uv and a synced environment in the first checkout; the old checkout runs in that
environment. Each checkout must speak the job protocol of its binary.

Both forms need Linux, Python 3, openssl and the libclang variables above. `ROUNDS` and `RUNS` set the rounds and the
runs per round, `JSON` names a file for every run, and `BENCH_DIR` names the folder for the downloads (up to 1 GiB per
batch; a temporary folder by default).

## Release

1. Set the new version in `Cargo.toml`, run `cargo update --workspace`, and commit both files.
2. Push the commit to `main`. The `release` workflow runs the tests and builds the five wheels. When all five builds pass and no release `v<version>` exists, it publishes that release with the five wheels. After a failed build, re-run the failed jobs.
3. In unshackle, change the version and the sha256 in the five dependency lines, then run `uv lock`.

A push to `main` that keeps a released version runs the tests and the builds, and publishes nothing. A pull request also publishes nothing.

## Licence

GPL-3.0, the same as unshackle. See [LICENSE](LICENSE).
