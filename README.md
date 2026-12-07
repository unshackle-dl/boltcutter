# boltcutter

boltcutter is the native downloader of [unshackle](https://github.com/unshackle-dl/unshackle). It downloads the segments of a track outside the Python process, with the TLS fingerprint of a browser.

unshackle runs boltcutter as a subprocess when its native downloader is on (`--native-downloader`). It writes one JSON job line to the stdin of boltcutter and reads JSON-line events from its stdout. The job protocol is in `unshackle/core/downloaders/helper.py` of unshackle. `boltcutter --protocol` prints the protocol version, and unshackle uses only a binary that prints its own version.

## Version

The version is in `Cargo.toml`, and the wheel takes it from there. boltcutter stays at 0.x until it does all that the Python downloader of unshackle does. Version 1.0.0 comes when unshackle removes its Python downloader.

## Wheels

Each GitHub release has five wheels. A wheel holds only the `boltcutter` executable and no Python code. It installs the executable into the `bin` (or `Scripts`) folder of the environment. The wheels are not on PyPI. unshackle gets them with one direct URL for each platform, and the environment markers select one wheel:

| Wheel | Marker |
| --- | --- |
| `boltcutter-<version>-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` | `sys_platform == 'linux' and platform_machine == 'x86_64'` |
| `boltcutter-<version>-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl` | `sys_platform == 'linux' and platform_machine == 'aarch64'` |
| `boltcutter-<version>-py3-none-win_amd64.whl` | `sys_platform == 'win32' and platform_machine == 'AMD64'` |
| `boltcutter-<version>-py3-none-macosx_11_0_x86_64.whl` | `sys_platform == 'darwin' and platform_machine == 'x86_64'` |
| `boltcutter-<version>-py3-none-macosx_11_0_arm64.whl` | `sys_platform == 'darwin' and platform_machine == 'arm64'` |

The Linux wheels need glibc 2.17 or newer. The macOS wheels need macOS 11 or newer. A dependency line in `pyproject.toml` of unshackle looks like this:

```toml
"boltcutter @ https://github.com/unshackle-dl/boltcutter/releases/download/v0.1.0/boltcutter-0.1.0-py3-none-win_amd64.whl ; sys_platform == 'win32' and platform_machine == 'AMD64'",
```

## Build from source

The build compiles BoringSSL from source. It needs Rust ([rustup](https://rustup.rs/)), CMake 3.22 or newer, a C and C++ compiler, libclang, and NASM on Windows.

- Linux (Debian or Ubuntu): `sudo apt install build-essential cmake libclang-dev`.
- macOS: `xcode-select --install` and `brew install cmake`. The Xcode command line tools give the compiler and libclang.
- Windows: install the Visual Studio Build Tools with the "Desktop development with C++" workload, CMake, LLVM (for libclang) and NASM. Put `cmake` and `nasm` on your `PATH`.

Build the executable:

```shell
cargo build --release
```

The executable is `target/release/boltcutter` (`boltcutter.exe` on Windows). Run `target/release/boltcutter --protocol` to check it.

To build a wheel, use [maturin](https://www.maturin.rs/):

```shell
uvx maturin build --release --out dist
```

The release workflow builds the Linux wheels with zig, which links against glibc 2.17. The `args` of the Linux rows in `.github/workflows/release.yml` give the maturin options.

If the build stops with `Unable to find libclang`, set `LIBCLANG_PATH` to the folder that holds `libclang.so` (`libclang.dll` on Windows, `libclang.dylib` on macOS). When that folder is not the libclang of your system, a build without zig also needs `BINDGEN_EXTRA_CLANG_ARGS` set to `-I<llvm>/lib/clang/<version>/include` of the same LLVM. Without it, the build stops with `'stddef.h' file not found`. Do not set `BINDGEN_EXTRA_CLANG_ARGS` for a zig build: there, it stops the build with `unknown type name 'uint8_t'`.

## Sync from unshackle

Until the code moves here, the source comes from `tools/dl-helper` of unshackle. `scripts/sync.sh` copies it from an unshackle checkout, renames it to boltcutter, keeps the version of this repository and updates `Cargo.lock`:

```shell
scripts/sync.sh ../unshackle feat/native-downloader
```

## Release

1. Set the new version in `Cargo.toml`, run `cargo update --workspace`, and commit both files.
2. Publish a GitHub release with the tag `v<version>`. The `release` workflow builds the five wheels and attaches them to the release. It attaches them only when all five builds pass, and a build fails when the version in `Cargo.toml` is not the version of the tag. After a failed build, re-run the failed jobs until all five builds pass. To build the wheels of a tag again, run `gh workflow run release.yml -f tag=v<version>`.
3. In unshackle, change the version in the five dependency lines.

A push to `main` and a pull request run the tests and the five builds, but do not attach the wheels.

## Licence

GPL-3.0, the same as unshackle. See [LICENSE](LICENSE).
