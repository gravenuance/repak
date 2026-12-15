# Changelog

This fork of [trumank/repak](https://github.com/trumank/repak) diverged from upstream at 355b5f6
(0.2.3). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- `repak_cli --help` names the program `repak` on Windows too, not `repak.exe`, so it matches the
  README.

## [0.3.0] - 2026-12-03

### Added
- Marvel Rivals paks: a `PakVariant` mechanism with Marvel Rivals support, writing encrypted
  entries padded to 16 bytes per compressed block as the game does. `repak_cli --variant
  marvel-rivals` takes the game's profile key and reverses its 4-byte words for the pak.
- Write-side encryption of the pak index.
- Legacy pak compression read as `ECompressionFlags`, with Oodle support.
- `PakBuilder::oodle` lets the host supply the Oodle decompressor.
- C bindings (`repak_bind`, a cdylib) and a C# wrapper (`repak_cs`) with tests. The bindings load
  Oodle only from the DLL that `REPAK_OODLE_DLL` names, never from the network. The C# wrapper
  reports failures as `IOException` and its `Compression` enum includes LZ4.

### Changed
- **Breaking:** `Error::OodleUnavailable` carries the Oodle getter's error text
  (`OodleUnavailable(String)`), so a `match` on the unit variant no longer compiles.
- Dependencies updated to their latest majors (aes 0.9, sha1/sha2 0.11, zstd 0.14, lz4_flex 0.14,
  strum 0.28, base64 0.23, itertools 0.15).

### Fixed
- Legacy compression flag 0x04 maps to Oodle, not Zstd.
- Index, path-hash and full-directory index buffers are hashed after padding, not before.
- An out-of-range non-encoded entry returns an error instead of panicking.

### Security
- lz4_flex, rustls, rustls-webpki and bytes updated to patched versions.

[Unreleased]: https://github.com/gravenuance/repak/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/gravenuance/repak/compare/v0.2.3...v0.3.0
