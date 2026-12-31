# LunaPack

![LunaPack](LunaPack.png)

[![mooncakes](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fmooncakes.io%2Fapi%2Fv0%2Fmodules%2Friantr%2FLunaPack&query=%24.version&label=mooncakes&prefix=v)](https://mooncakes.io/docs/riantr/LunaPack)
[![release](https://img.shields.io/github/v/release/riantr/LunaPack)](https://github.com/riantr/LunaPack/releases)
[![license](https://img.shields.io/github/license/riantr/LunaPack)](LICENSE)

**LunaPack** is an application-distribution packer written in
[MoonBit](https://www.moonbitlang.com/). It bundles an application executable
together with the files it needs into a single distributable file, and unpacks
it again on the target machine with integrity checking.

The result is a **self-extracting bundle** — the trick a WinRAR or 7-Zip
self-extracting archive uses — with three properties the usual archiver does
not offer: every entry carries a SHA-256 checksum and an MD5 fingerprint, the
entries can be **encrypted** to a public key or to a passphrase, and the
produced file **behaves like the program it carries** — its arguments and its
exit code are the ones of the bundled program, and a program that draws a
window is started without a console window standing next to it.

One container, two front ends: a native binary that is built for the platform
it runs on, and a WebAssembly build that `moonx` runs from the Mooncakes
registry. The package has **no dependencies**, so nothing has to be resolved
when it is fetched.

Repository: [github.com/riantr/LunaPack](https://github.com/riantr/LunaPack)

## Features

* A bundle that is the program, not a wrapper around it

  The archive is appended to the LunaPack launcher, so the produced file *is*
  the launcher — and the launcher is the program the user starts. The
  arguments of the bundle are the arguments of the bundled program, the exit
  code is its exit code, and a bundle that was started by a double-click takes
  its own console window away before a program that draws a window starts, so
  the application is alone on the desktop. A copy of the executable would not
  do this; a plain archiver cannot do it at all.

* A virtual bundle that runs without unpacking

  On Windows x64, `--virtual` adds a virtual layer to the v7 archive: a virtual
  root, typed registry seeds and a map from each archive entry to the path the
  program sees. The bundle carries `lpvirt.dll` as a checksummed entry, and
  `lpvhost.exe` maps that image and the program in memory, seeds the virtual
  filesystem and registry, installs the hooks and runs the program. Nothing is
  extracted to a cache, and a checksum change in any entry — including the
  runtime — is refused before the program starts. See
  [Virtual bundles](#virtual-bundles-windows-x64).

  This is a **Tier A preview**: the fixtures that cover it pass, and the three
  resolution/I/O limits that used to be pinned here — CRT stdio, `SearchPathW`
  and cmd.exe path normalisation — are closed by L2.6/L2.7/L2.8, summarised in
  [what changed in 0.1.28](#what-changed-in-0128). From
  [0.1.29](#what-changed-in-0129) on, a bundle can also be signed.

* The libraries of the program are found and carried

  A Windows program is the executable **and** the libraries it loads, and the
  names of those libraries are written in the import table of the executable.
  LunaPack reads that table — and the tables of the libraries in it — and
  carries the libraries that sit next to the program, so a bundle of a program
  with its DLLs needs nothing but the program and the output path. See
  [The dependencies of the program](#the-dependencies-of-the-program).

* Every entry is checksummed, and every entry is fingerprinted

  The SHA-256 checksum of an entry is computed over the **original** content,
  so it validates the data the user actually gets and not the compressed form.
  The MD5 fingerprint of the same content is carried next to it, because the
  MD5 is what the platform tooling shows, and a user who wants to compare the
  file with what their file manager reports has nothing to compare against
  otherwise. The fingerprint of the **produced** file is reported as well, and
  it is computed while the file is written, so a 300 MB package is never read
  back for it.

* Compression that is a choice, not a default

  `--compression-method` picks `none`, `gzip`, `lz4` or `auto`. `auto` compresses
  every entry with gzip but keeps the raw bytes when gzip would make the entry
  bigger. The **LZ4 implementation lives in this package**, because the
  MoonBit toolchain ships none, and what it produces is a standard `.lz4`
  frame: the `lz4` tool decompresses it and this package decompresses what
  that tool produces. The frames are checked against the values the format
  publishes, not against the tool — see [Verification](#verification).

* Encryption to a public key, or to a passphrase

  The mechanism is the one of the reference implementation this package
  follows: a key is established with the recipient, HKDF-SHA512 turns it into
  the key of the package, and every entry is sealed on its own with
  ChaCha20-Poly1305 under a key and a nonce derived for it. The additional
  data of an entry holds its place in the package and its name, so neither can
  be changed without the seal breaking. A check in the manifest tells a wrong
  key from a damaged package.

* Every primitive is implemented here, and checked against its vector

  SHA-512, HMAC, HKDF, PBKDF2, ChaCha20, Poly1305, X25519 and Ed25519 — the
  toolchain ships none of them. Each one is checked against the vector that its
  standard publishes (FIPS 180-4, RFC 4231, RFC 5869, RFC 8439, RFC 7748,
  RFC 8032), and the derivation is checked against the reference implementation
  itself: the master key, the key and the nonce of a record, and the sealed
  record are compared byte for byte with the values the reference produces.

* A package that says what it is, and a host that can prove it

  The manifest of a package carries the SHA-256 of its own bytes, and a sealed
  package carries a MAC of it as well, so a manifest that was changed is
  refused instead of being obeyed. A damaged package is refused rather than
  taken for something else, the package is written in one piece so a crash
  cannot leave half of one behind, and the program of a bundle is checked
  before it is started.

  The one thing a package cannot settle by itself is whether it is the package
  the publisher meant, because the digest inside it is not a secret. The host
  settles it: `lunapack sign` writes a detached Ed25519 signature next to the
  package and `lunapack verify --signature` checks it, or the host publishes
  the digest and `lunapack verify --expected-sha256` checks that.

* An icon that survives the round trip

  When the application carries an icon, the bundle gets it as well, so Explorer
  shows the application's own icon instead of the launcher's. The icon is read
  from the application executable with a small PE reader and written into the
  bundle with the Windows resource API, which creates the resource section the
  launcher does not have. All icon sizes are copied, so the bundle looks right
  at every zoom level.

* Install scripts that run on the platform they were written for

  The script body is stored verbatim in the manifest together with the
  platform it targets, which is inferred from the file extension. At unpack
  time the script matching the host platform runs and a script for a different
  platform is skipped, so one package can safely be unpacked anywhere.

* An offline license the host signs

  `lunapack license issue` signs a short text with Ed25519, and
  `lunapack license verify` checks it with the public key; no server is
  contacted. The signature covers every field, so a license whose subject,
  term, machine binding or features was edited is refused, and every refusal
  says why. See [Licensing](#licensing).

* One format, two front ends

  The same library and the same container behind `lunapack` (a native binary)
  and `moonx riantr/LunaPack@latest` (the WebAssembly build on the
  registry). The archive is found from the tail of the file in both cases, so
  `verify`, `info` and `unpack` work on a bundle exactly as they work on a
  plain package.

## What you get

The module is a library **and** an executable, so "what you get" is a set of
data structures, reports and one command line. Concretely:

| You call | You get back | Shape |
|---|---|---|
| `@LunaPack.pack(dir, pkg, opts)` | the package, written | `Unit` (the manifest is in the file) |
| `@LunaPack.bundle(exe, out, dirs, opts, launcher)` | the self-extracting single file | `Unit` |
| `@LunaPack.unpack(pkg, dest, run_scripts, key)` | the tree, extracted and verified | `Unit` |
| `@LunaPack.verify(pkg, key)` | whether every entry is intact | `Bool` |
| `@LunaPack.read_package_manifest(pkg)` | the manifest of a package | `Manifest` |
| `@LunaPack.probe_archive(path)` | the offset of the archive and its manifest | `(Int64, Manifest)?` |
| `@LunaPack.verify_extracted_dir(pkg, dir)` | whether the files in `dir` still match the package | `Bool` |
| `@LunaPack.new_pack_options(...)` | the options of a package | `PackOptions` |
| `@LunaPack.new_script(platform, body)` | an install script | `Script` |
| `@LunaPack.recover_encryption(info, key, passphrase)` | the key of a sealed package | `PackageKey` |
| `@LunaPack.x25519_public_key(secret)` | the public key of a secret key | `Bytes` |
| `@LunaPack.ed25519_public_key(seed)` | the public key of a signing seed | `Bytes` |
| `@LunaPack.ed25519_sign(seed, message)` | a signature of a message | `Bytes` |
| `@LunaPack.ed25519_verify(public, message, signature)` | whether a signature holds | `Bool` |
| `@LunaPack.public_key_pair(secret)` | the two public keys of a secret key | `PublicKeyPair` |
| `@LunaPack.ed25519_seed(secret)` | the signing seed of a secret key | `Bytes` |
| `@LunaPack.save_public_key_pair(path, encryption, signing)` | the public key file of a pair | `Unit` |
| `@LunaPack.load_public_key(path)` | the encryption public key of a file | `Bytes` |
| `@LunaPack.load_signing_public_key(path)` | the signing public key of a file | `Bytes` |
| `@LunaPack.sign_package(pkg, secret)` | the signature of a package | `PackageSignature` |
| `@LunaPack.verify_package_signature(pkg, sig, public)` | whether the signature holds | `Bool` |
| `@LunaPack.verify_package_digest(pkg, digest)` | whether the package has that digest | `Bool` |
| `@LunaPack.manifest_digest(offset, length, bytes)` | the digest of a manifest | `Bytes` |
| `@LunaPack.manifest_mac(key, offset, length, bytes)` | the MAC of a manifest | `Bytes` |
| `@LunaPack.new_license(...)` | a license ready to be signed | `License` |
| `@LunaPack.license_sign(lic, secret)` | the signed license, or None | `License?` |
| `@LunaPack.license_to_text(lic)` | a license as a text | `String` |
| `@LunaPack.license_from_text(text)` | the license in a text | `License?` |
| `@LunaPack.license_verify(lic, public, machine, now)` | whether it holds, and why | `LicenseCheck` |
| `@LunaPack.license_has_feature(check, name)` | whether an accepted license grants a label | `Bool` |
| `@LunaPack.machine_id_of(parts)` | the identifier built from parts the host supplies | `String` |
| `@LunaPack.local_machine_id()` | the identifier of this installation | `String` |

Every one of those is an explicit data value or a plain function: there is no
hidden global state, and the same inputs give the same bytes — which is why
`moon test` can assert on them and why the end-to-end suite can compare a
bundle with its own payload byte for byte.

## Install

```sh
moon add riantr/LunaPack@0.1.32
```

That is a **module** dependency, and it belongs in the consumer's `moon.mod`.
`moon add` writes it for you, so the file ends up holding:

```toml
import {
  "riantr/LunaPack@0.1.32",
}
```

The library is the package `riantr/LunaPack`, and the **package** import
belongs in the consumer's `moon.pkg`:

```moonbit nocheck
///|
import {
  "riantr/LunaPack" @lib,
}
```

The two blocks look alike and are not the same thing. `moon.mod` names a
*module* and pins the version it resolved; `moon.pkg` names a *package* inside
a module and takes **no version at all**. A version in a `moon.pkg` import is
not a newer spelling — it is an import the toolchain cannot find.

For the same reason there is no `@latest`: the version is parsed as semver, so
`latest`, `^0.1.32`, `>=0.1.32`, `0.1` and `v0.1.32` are all rejected. A bare
`moon add riantr/LunaPack` resolves the newest release and pins the concrete
version it found — that is the "latest" this toolchain has.

The package can be given a shorter name, which is the closest thing here to
Python's `from x import y as z`:

```moonbit nocheck
///|
import {
  "riantr/LunaPack" @lp,
}
```

so that the call is `@lp.pack(...)`. The alias belongs to the **package**, not
to a file: every file in that package sees it, and an import statement inside
a `.mbt` file is rejected outright — *"Invalid import declaration here. Move
this declaration to `moon.pkg`."*

The module is published as **one package that is both the library and the
executable**: the root package `riantr/LunaPack` carries the whole public API
*and* the entry point, so the registry stores the prebuilt WebAssembly module
under the module's own name and the coordinate that runs it is the short
`riantr/LunaPack@latest`. There is no second package to name.

The module carries **no dependencies**: everything it needs comes with the
MoonBit toolchain, so the published module carries none either and nothing has
to be resolved when it is fetched.

### What the release was checked on

`moon 0.1.20261119` (core `0.10.22+124d61d05`) — the toolchain every number in
this file was measured on.

The workflow installs the toolchain from the official install script, which
serves the **current** release, so the runner's version moves with it. That is
the toolchain this release was **verified** against, not a tested **minimum**:
no older toolchain has been exercised here, and quoting a lower bound nobody
ran would be a claim, not a fact.

That moving target is not theoretical. `moonbitlang/core/async/process`
changed its output API between those two generations: `redirect_to_file()`
used to return a `&ProcessOutput` trait object and now returns a
`SharedProcessOutput`, while `spawn_orphan()` now expects a `ProcessOutput`
enum variant instead. The first 0.1.18 tag failed on every runner for exactly
this reason. The Studio launcher was rewritten to use only the arguments the
two signatures share, so the published source compiles on either toolchain.

It happened again while 0.1.28 was being prepared, on a two-day gap:
`@http.get_stream` took a `ClientConnection` on 0.1.20261117 and takes a
`Proxy` on 0.1.20261119, so the source that passed every gate on the older
toolchain did not compile on the newer one. The download now describes the
proxy to `@http` instead of opening the connection itself (see below).

### Current state on master (2026-11-27, `8b6d190`)

The released tag is `v0.1.31`; the numbers below come from the eight commits
after that tag and CI run `45970403038`, where all eight jobs were green.

- Root `moon test --target native`: **213/213**; the runtime module: **50/50**.
- `scripts/verify_virtual_bundle.ps1`: **73 invariants passed** in CI. All nine
  `scripts/verify_*.ps1` gates now run in CI; the static-analysis gate passes
  **12/12**.
- Static-analysis baseline in `scripts/static_analysis_baseline.json`: MSA
  0.5.0 — 74 files, 0 actionable, **803 notices, 2164 unchecked**; LunaFlow
  0.1.28 with `--max-functions 5000` — 74 files, **1245 functions**, dead=1,
  **taint_sinks=87**, abstract=75, vcs=0/0/0. The rise over the older baselines
  quoted in the release notes below is explained by the L2.6–L2.8 hooks
  (`vfs.mbt` +5, `runtime_wbtest.mbt` +7, `thunks.mbt` +1 notices).
- The hook table has **65 slots** (58 Win32 + 7 ntdll). L2.6, L2.7 and L2.8 are
  closed, and a child `cmd.exe /c type` reads a virtual file end to end. Tier B
  is still not satisfied: x86 is a toolchain NO-GO and several APIs remain
  unhooked.
- The L7 blocking items were closed by the 2026-11-24 decision: the 360
  `.9D11` verdict drift on produced bundles was classified as a third-party
  false positive. It is still disclosed, but it is no longer a release blocker.

### What changed in 0.1.32

Six of these came from the report of a project that packages a 187 MiB
CEF application for a GitHub Release, and two from the questions that
report raised.

- **A checksum of the output, written where the build says.**
  `--checksum-file <file>` writes the SHA-256 of the file that `pack` and
  `bundle` produced, in the shape `sha256sum -c` reads, so a release carries
  its checksum without a script of its own: the command that made the file
  writes it next to the command that uploads it.
- **`verify --remote-url <url>`.** The URL is the package: the bytes are
  downloaded and verified, so a download that arrived damaged is refused by
  the same checks as a package that was. Redirects are followed (a GitHub
  Release answers a download with one), and the flag needs a native
  runtime - the WebAssembly build refuses it rather than failing on the
  first byte.
- **`--version-file <file>`.** The version is read from a `moon.mod` style
  file, so a build does not lift it out by hand before it packs. A file
  without a version field is an error: a version that quietly became 0.1.0
  is worse than one that stops the command.
- **`--icon-verify`.** The icon of the bundle is read back out of the written
  file and compared with the resource of the application, so a bundle whose
  icon did not arrive is refused at the command line that made it. An
  application whose icon cannot be read says so instead of reporting a
  success over nothing.
- **A first start says where the payload went.** A bundle that unpacks the
  payload prints the cache folder and that it can be deleted any time, which
  answers the question every user asks about a folder they did not make.
- **The compression chapter says when a bundle is bigger than a zip.**
  Measured on one and the same payload: a zip deflate level 9 lands at 187
  MiB, a bundle `--compression-method lz4` at 247 MiB - two reasons (LZ4
  does no entropy coding, and the launcher is an executable in front of the
  archive) and the cheap way to decide, which is to build both and keep the
  smaller.
- **The virtual layer is marked as a preview.** `--help` marks the flags of
  `--virtual` with it, and this file says the same where the layer is
  described: the fixtures pass, and the limits of the I/O layer are the ones
  to read before the layer is shipped as a stable release.
- **`moonx` and large payloads.** The WebAssembly build reads the whole
  package through the JavaScript shim: minutes, not seconds, for a payload
  of hundreds of MiB. The bundling chapter says so, and points at the
  native binary for a payload that big.

Gates on this tree: `moon check --target native` 0 errors, `moon test --target
native` 213/213, and every new flag verified on a real binary - the checksum
against `Get-FileHash`, the remote verify against an intact and a truncated
download, the icon against an application with and without a readable icon,
and the version against `moon.mod`.
- **Studio moves to Proton 0.12.2.** All three Studio modules and the
  `build-studio` job now pin `proton`/`proton_contract`/`proton_client`/
  `proton_rabbita`/`proton_cli` 0.12.2; `warren` stays at 0.4.5. The 0.1.32
  release failed in CI at "Install the locked Studio tools": the newest
  toolchain on the runner refused `proton_cli@0.10.0` (the module's `is-main`
  metadata no longer satisfies the install check), while 0.12.2 installs and
  builds cleanly - locally and, with this change, on the runner. All three
  Studio modules type-check against the new pins (209, 81 and 2 tasks, 0
  errors).
- **Studio's Input area follows The Enigma Protector.** The input and output
  fields now read like the packer windows they came from: a ``same as input''
  check keeps the output on the input path, a ``no backup file'' feature and
  an ``extract product information from file resources'' feature are shown and
  marked with the cross rather than hidden, and Name/Version moved into the
  ``Product Information'' box on the Input tab. The horizontal tab strip is
  now the **navigation tree of The Enigma Protector**: pages grouped as
  SETTINGS, VIRTUAL BOX, STORAGE and OPTIONS, the showing page highlighted,
  group headings that fold their pages away, and the groups this tool does
  not have - REGISTRATION FEATURES, CHECK-UP, PROTECTION FEATURES, TRIAL
  CONTROL - shown and marked with the cross. The virtual pages carry the
  same `preview` label the virtual flags have in `--help`, and the menu bar
  gains a `Tools` menu that jumps to Process output, Compression and the
  help topic. The
  footer says which help topic the current page maps to. Two follow-ups come
  with the Proton update:
  the ``before_dev'' hook in `proton.project.json` is now the `program`/`args`
  object Proton 0.12.2 reads (`before_build` stays a command line), and the
  hook is also what unblocked a local `proton_cli build` of this tree.

### What changed in 0.1.31

- **Studio moves to Proton 0.10.0.** All three Studio modules and the
  `build-studio` job now pin `proton`/`proton_contract`/`proton_client`/
  `proton_rabbita`/`proton_cli` 0.10.0; `warren` stays at 0.4.5. The 0.9.1 CLI
  installer failed while compiling `proton_cefsetup@0.9.1` on `moon
  0.1.20261119`; 0.10.0 installs cleanly on the same toolchain and reports
  `proton_cli 0.10.0`. Studio modules type-check and pure tests pass
  (backend 15/15, frontend 5/5).
- **This tag retries `build-studio`.** The 0.1.30 release had seven assets and
  no Studio zip because the pinned 0.9.1 CLI could not be installed. The
  optional job now runs with the working 0.10.0 toolchain; if it still fails,
  the release notes name the missing asset instead of claiming it shipped.

### What changed in 0.1.30

- **Studio is pinned to Proton 0.9.1.** The three Studio modules and the
  `build-studio` job now use `proton`/`proton_contract`/`proton_client`/
  `proton_rabbita`/`proton_cli` 0.9.1; `warren` stays at 0.4.5. All three
  Studio modules type-check against the new version and the pure tests pass
  (backend 15/15, frontend 5/5).
- **This tag is also a live check of `build-studio`.** The CLI installer could
  not be validated on the developer machine: with `moon 0.1.20261119`,
  `moon install moonbit-community/proton_cli@0.9.1` fails while compiling
  `proton_cefsetup@0.9.1` because `read_into` now wants `MutArrayView[Byte]`.
  The CI job is optional, so a failure there leaves the CLI release intact and
  the notes name the missing Studio zip instead of claiming it shipped.

### What changed in 0.1.29

- **A virtual bundle can be signed (L7.2a).** An Authenticode signature is
  appended after the last byte of the file, which is exactly where the archive
  footer used to be, so every reader — `lpvhost.exe`, the mapped runtime,
  `unpack`, `verify`, `info`, and an ordinary launcher probing its own file —
  read the last 24 bytes, found a certificate table there instead of a footer,
  and answered *"this file carries no LunaPack virtual bundle"*. Each of them
  now starts at the end and walks backwards to the last footer that closes an
  archive that is really there: `manifest_offset >= 8`, `manifest_length > 0`,
  both inside the file, and the archive start carrying the marker as well.
  Bytes after that footer are not part of the archive, which is what leaves room
  for a signature. The CLI reads in 64 KiB windows from the end, so a large file
  is not read whole and a footer cannot hide on a window boundary. Measured: a
  1002091-byte bundle signed with a code-signing certificate made on this
  machine becomes 1003520 bytes, the last byte the signer changed sits at offset
  437 — the PE headers, not the archive — and the signed bundle passes every
  mapped-program assertion. 4096 zero bytes appended also run; 100 bytes cut off
  are refused. The end-to-end gate grew from 45 invariants to **55** at that
  release (it is **73** on current master) to hold
  that: the signed copy and its run, a forged footer that must be skipped rather
  than believed, and a truncated bundle that must still be refused. Its new
  checks were run against the `lpvirt.dll` built before the change first, where
  they failed, and pass after it.

- **Two AV engines are measured, not one (L7.2).** Both engines were calibrated
  first with the EICAR string, and both removed it within six seconds — Huorong
  into quarantine, 360 by deleting the file — so a quiet run afterwards means
  something. On 2026-11-23 both left `lpvhost.exe`, `lpvirt.dll`, a signed and an
  unsigned virtual bundle and `mini_target.exe` alone, and 360 blocked
  `ntdll_target.exe` and `com_consumer.exe` as
  `HEUR/QVM202.0.992D.Malware.Gen` — a fact about those two test fixtures.
  **On 2026-11-24 the second engine began deleting virtual bundles produced by
  the CLI**, as `HEUR/QVM202.0.9D11.Malware.Gen`, while other bundles written by
  the same binary in the same minute survived; the paths and MD5s are recorded
  in `runtime/tests/corpus/AV_RETEST.md`. That is a regression of the shipping
  artefact and it is **open**. Controls run on 2026-11-24 narrow it to a verdict
  drift on the bundle class, not on this change: bundles built with the
  **released 0.1.28 `lpvirt.dll` and `lpvhost.exe`** were deleted just like the
  current ones; a plain SFX carrying `lpvirt.dll` as an ordinary file payload
  was deleted while a plain SFX without it survived; and all six members of
  three matched signed/unsigned pairs were deleted, so an Authenticode
  signature does not clear it. This release therefore claims no engine's
  silence for the bundle it produces, and the gate fails on the detection
  instead of passing. 360 keeps no quarantine directory to count, so the gate
  reads its real-time protection log and asserts that no new record names a
  path inside this repository. **Status now:** by the 2026-11-24 decision the
  `.9D11` detections were classified as a third-party verdict drift rather than
  a code regression; the finding is still disclosed above, but it no longer
  blocks a release.

- **Release assets are now built in CI, including Studio (L7.5).**
  `release.yml` gained a `build-studio` job that installs the locked
  `proton_cli` 0.9.1 / `warren` 0.4.5 tools on a clean `windows-latest` runner,
  prepares CEF, packages the Studio workspace and uploads the zip under the
  name `--GUI` downloads. It is optional, so a failure leaves the CLI and
  runtime release intact and the notes name the missing asset. The earlier
  local packaging failure (`Access is denied` writing `chrome_elf.dll`) was
  reproduced with both engines' logs clean and is a machine-specific problem,
  not a reason to omit the asset from every release.

- **The static-analysis numbers became a gate (L7.3).**
  `scripts/verify_static_analysis.ps1` runs both analyzers over a staged copy of
  the 74 git-tracked `.mbt` files at pinned coordinates and compares the counts
  with `scripts/static_analysis_baseline.json`: actionable findings must be
  zero, and no count may rise without the rise being attributed. Staging is the
  point — the same tree measured 270 files with 21 actionable findings while
  `_build` source copies and `studio/.mooncakes` were present, and 83 files with
  none once they were not. The baseline behind that release was
  `moonbit_static_analysis` 0.5.0 (74 files, 0 actionable, 793 notices, 2133
  unchecked) and LunaFlow 0.1.28 with `--max-functions 5000` (`dead_code=1`,
  `taint_sinks=84`, `abstract_findings=75`, `vcs=0/0/0` over 1216 functions);
  the current baseline is the one in [Current state](#current-state-on-master-2026-11-27-8b6d190).
  The much smaller `taint_sinks` figure quoted in earlier notes was the
  analyzer's default 150-function cap, not a result: `--max-functions=5000` in
  the `--flag=value` form is accepted and silently ignored, which is why the
  gate passes it as two arguments and asserts that more than 150 functions were
  analysed.

### What changed in 0.1.28

- **The archive format is v7.** A new optional `virtual` section in the manifest
  carries the virtual root, the main program's virtual path, the virtual temp
  directory, a `(path, entry)` map for each file and typed registry seeds.
  `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD` and `REG_BINARY` keep their type instead
  of becoming text. A v6 manifest with no `virtual` key still reads as a plain
  package; only a virtual bundle requires the new launcher.

- **`bundle --virtual` produces a single self-contained file.** Bare `--virtual`
  uses `C:\virt`; `--virtual-root`, `--virtual-temp` and `--registry <file>` refine
  the layer. `--no-virtual` keeps the old unpacking path. The packer refuses
  encryption, LZ4 and an automatic launcher for a virtual bundle, and an
  ordinary launcher refuses one instead of silently unpacking it.

- **`lpvhost.exe` is the virtual launcher.** It is built next to `lpvirt.dll`
  by `scripts/build_runtime_windows.ps1` and attached to releases alongside it.
  The runtime DLL is packed as a reserved, checksummed entry; the launcher maps
  it in memory, calls its CRT attach and `moonbit_init`, then runs the whole
  bundle pipeline from inside the DLL so no MoonBit object crosses the boundary.
  The mapped program runs on a worker thread, where the runtime's
  `ExitProcess`→`ExitThread` redirect cannot end the launcher prematurely.

- **The end-to-end gate is `scripts/verify_virtual_bundle.ps1`.** It packs a
  fixture with the shipping CLI, deletes the fixture, runs the bundle, checks
  every mapped-program assertion, checks that a byte flip is refused by
  checksum, checks `--no-virtual`, checks that no payload appears in the working
  directory or `%TEMP%`, and repeats the Huorong count (16 → 16 on this
  machine). The root suite was **211 tests** at that release (213 on current
  master).

- **Studio can edit the virtual layer (L6.4).** The Virtual tab enables the
  layer, sets the root and temp directory, picks `lpvhost.exe` and `lpvirt.dll`,
  and edits the typed registry seeds as JSON. Studio writes the seeds to a
  short-lived `--registry` file for the CLI and stores virtual bundles without
  compression, since LZ4 and encryption are refused in this mode.

- **A child process stays inside the layer (L4.7).** The mechanism existed
  before, but only in the C test host: the shipping host never registered itself
  as the bootstrap, never looked for a child command and never imported the
  parent's state, so every child a packaged program started came from the real
  file system with no hooks on it. `run_bundle` now registers itself for every
  generation and branches on `LUNAPACK_CHILD_CMD`; the child imports the
  parent's virtual tree and registry hive, takes the image from the tree or from
  disk, maps it and hooks it, and the grandchild repeats it, so the chain has no
  depth limit. `lpApplicationName` wins over the command line's first token when
  a caller passes both and they disagree — that case was following the wrong
  image.

- **CI runs that gate on every push (L7.1).** A `virtual-bundle` job builds the
  release CLI, builds the runtime and its fixtures, and runs
  `scripts/verify_virtual_bundle.ps1` under Windows PowerShell 5.1. At that
  release `windows-latest` reported 40 passing assertions out of 41, with the
  Huorong comparison printing `SKIP` because the runner has no such engine.
  The current gate reports `ALL 73 VIRTUAL BUNDLE INVARIANTS PASSED`; all nine
  verifier scripts now run in CI.

- **The proxy is described to `@http`, not dialled by hand.** The core change
  above turned `get_stream`'s third parameter from a `ClientConnection` into a
  `Proxy`, so `download_proxy` returns `@http.Proxy?` and builds
  `Proxy::Proxy(url)`; a value with no `scheme://` still means "no proxy, go
  direct". The `NO_PROXY` and loopback bypass logic is unchanged and tested; the
  tunnel itself is not covered by an automated test.

- **What this release does not claim.** `--virtual` remains a **Tier A preview**.
  Three resolution/I/O limits used to be pinned here and are now closed: L2.6
  hooked `SearchPathW`/`SearchPathA`, L2.7 patched a restricted file-I/O
  whitelist into `msvcrt`/`ucrtbase` (loader and process slots stay real), and
  L2.8 added `GetFullPathNameW`/`A` plus `FindFirstFileExW` so cmd.exe can
  canonicalize and expand a virtual name before opening it.
  `runtime/tests/crt_open.c` reports both `CreateFileW` and `fopen` as OK, and a
  child `cmd.exe /c type` reads the virtual file end to end.

  The Tier B matrix of three real programs is still **not** satisfied: x86 is a
  toolchain NO-GO and the remaining unhooked APIs (e.g. `CreateDirectoryW`,
  `RemoveDirectoryW`, `CreateFileMappingW`) are logged as L2.8 in
  `runtime/tests/corpus/README.md`.
  A passing Tier A fixture is not a passing Tier B program, and this release does
  not present it as one.

### What changed in 0.1.27

- **The gzip entries are packed faster.** The encoder stores the data that
  looks like noise instead of looking for matches in it. On the files of this
  repository and the release binary of it (54 files, 3.5 MB) the packing of
  the entries takes **288 ms instead of 363 ms**, for **0.07% more bytes**:
  the data that is already compressed was not worth the time of looking for
  matches in it.

- **The gzip entries are read into a buffer of the size the manifest
  carries.** The size of an entry is in the manifest, so the stream is read
  into a place of exactly that size instead of one that grows while it is
  read. On the same corpus the reading of the entries takes **19 ms instead
  of 71 ms** — about four times less time. The unpacking of a whole package is
  bound by the file system, so that gain does not show in the time of the
  command.

- **A claim about the size of an entry is not taken for a size.** A deflate
  stream cannot grow beyond a known factor, so a size that the stored bytes
  cannot reach is refused before it becomes an allocation. The length in the
  gzip trailer has to be the length that was asked for, and the stream has to
  hold exactly that many bytes.

- **The CRC-32 of the gzip stream is not checked on the path that reads an
  entry.** The entry carries a MD5 and a SHA-256 of its content, and the
  unpacker checks both of them right after the entry is read, so the CRC would
  be a third check over the same bytes. The length in the trailer is checked,
  because it is what says how long the content is. A damaged entry is refused
  exactly as before, by the checksum of the entry, and the `gzip_decompress`
  of the library still checks the CRC as any gzip reader does.

- The suite grew from 199 to **209 tests**, and the battery of mutations grew
  from 41 to **46**: every guard of the two changes was taken out of the code
  once, and the test that covers it went red. The table under "Every guard
  was taken out once" lists them.

- Nothing else changed: the tool behaves exactly as it behaved in 0.1.26.

### What changed in 0.1.26

- **Three defects of the dependency discovery are fixed.** The discovery reads
  the import table of a Windows program and carries the libraries that sit next
  to it, and three things could go wrong with it:

  * A **folder** named like a library was carried as if it were one. The name in
    an import table says nothing about what is on the disk, so a folder called
    `mylib.dll` was taken for a library and the bundle failed while it was
    made. Only a **file** is carried now.
  * The name of a library was read until the byte that closes it, and a damaged
    image can point at bytes that are **never closed**. Such a name was read as
    the rest of the image. The name in an import table is a file name, and a
    file name is not long: the read stops at **256 bytes** now.
  * A `--Files` written **without a path** was refused with a message about
    the file system instead of about the flag that was wrong. It says that the
    path of `--Files` is empty now, and it says so before anything is written.
    The library refuses it as well, so the message does not depend on the
    front end that was used.

- **The suite leaves no scratch behind.** Every test that needs a folder of its
  own takes it away again when the test is over. Before this, every run of the
  suite left a few hundred folders under the temporary directory of the system,
  and a machine that had run it a few hundred times held tens of thousands of
  them - about 1.5 GB of scratch on the machine this was written on. The suite
  was the leak, not the tool.

- **The releases carry the command line only.** LunaPack Studio is built on
  another machine, so the asset `lunapack-studio-<os>-<arch>.zip` is not
  attached to a release yet. The section "Releases" says so, and `--GUI` says
  that it cannot find a Studio build instead of pretending to have downloaded
  one.

- The suite grew from 191 to **199 tests**, and the battery of mutations grew
  from 33 to 41: every guard of the three fixes and of the cleanup was taken
  out of the code once, and the test that covers it went red. The table under
  "Every guard was taken out once" lists them.

- Nothing else changed: the tool behaves exactly as it behaved in 0.1.25.

### What changed in 0.1.25

- **The in-process runtime is now part of the repository.** The research
  increment towards a memory filesystem and registry virtualization lives in
  [`runtime/`](runtime/README.md) as a **separate, Windows-only MoonBit
  module**: a `foreign_library` with a virtual file system, a virtual registry
  hive, an in-process IAT patcher and twelve Win32 C ABI thunks. A virtual
  file is read from memory, a virtual enumeration lists only memory entries,
  and an HKLM write lands in the in-memory hive without administrator rights;
  anything the runtime does not own falls through to the real API. It is
  separate because its test executables need `advapi32.lib`, and a
  `moon.pkg` link flag has no per-OS switch — putting it in the root module
  would break the Linux and macOS builds. The root CLI source is unchanged
  and still builds for native and Wasm.

- **A manual PE mapper closes the zero-disk gap.** The runtime maps a DLL
  from a byte array: headers and sections are copied, base relocations are
  applied, imports are resolved, protections are set per section rather than
  making the whole image RWX, and the instruction cache is flushed. The demo
  deletes the consumer DLL from disk before mapping it and still runs the
  whole file and registry scenario. It covers x64 PE32+ only; ordinal
  imports, forwarded exports, delay-imports, TLS and SEH are not handled.

- **No process-injection APIs.** There is no `CreateRemoteThread`,
  `VirtualAllocEx`, `WriteProcessMemory` or `OpenProcess` in the runtime. The
  only memory writes are to the IAT of a module the host loaded into its own
  process, made writable with `VirtualProtect` and restored immediately.
  `GetProcAddress` is intercepted as well, so a consumer that resolves its
  APIs at run time is covered. On the one machine tested, the security
  software raised no alert; that is one data point, not a guarantee.

- **CI and release wiring.** `ci.yml` gained a Windows job that builds, tests
  and exercises the runtime, including the zero-disk mode; `release.yml`
  gained an **optional** job that attaches `lpvirt.dll` as an experimental
  asset. Neither the CLI binaries nor the release depend on that job
  succeeding. `scripts/build_runtime_windows.ps1` reproduces the whole build
  locally.

- **What did not change.** No CLI command, container format, launcher or
  cryptographic primitive was touched. The runtime is **not wired into any
  command**: there is no archive format that seeds the virtual filesystem,
  and the host harness is a C test double. The 191 CLI tests still pass and
  the runtime adds 10 of its own. Packing, bundling, unpacking, verifying,
  signing and licensing behave exactly as they did in 0.1.24.

### What changed in 0.1.24

- **An offline license the host signs.** `lunapack license issue` signs a
  short text with Ed25519 and `lunapack license verify` checks it with the
  public key; no server is contacted. Every field of the license — subject,
  term, machine binding, features and serial — is covered by the signature,
  so a license that was edited is refused, and every refusal names its
  reason. `lunapack machine-id` prints the identifier a license can be bound
  to, and a host with a stronger one passes it with `--machine-id`. The
  section "Licensing" has the whole of it, including what it does not do:
  there is no anti-debugging, no obfuscation and no code protection, and a
  program that never asks is not licensed.

- **A license with no features can be read back.** The first implementation
  wrote an empty `features` line that the line reader trimmed to a bare key;
  the parser refused it, so a license issued without `--features` could not
  be verified at all. Empty fields are read now, and the signed payload trims
  every text field so a round trip cannot change the bytes that were signed.
  A field that carries a line break is refused at signing time.

- **The warning counts in this file were updated to what the checks report**
  now — native 1, wasm 11. The numbers quoted at 0.1.20 were 2 and 6, and
  the extra ones are unused Windows launcher stubs, not warnings in the
  library. The licensing module adds none.

- **The suite grew from 179 to 191 tests.** The new ones cover the license
  round trip, its empty-field regression, a changed field, a wrong key, the
  term, the machine binding, malformed license files and field injection.
  Nothing else changed: packing, bundling, unpacking, verifying and signing
  behave exactly as they did in 0.1.23.

### What changed in 0.1.23

- **The libraries of the program are found and carried.** A Windows program is
  not one file: it is the executable and the libraries it loads, and a bundle
  that carried only the executable started and then stopped with
  `STATUS_DLL_NOT_FOUND` (`0xC0000135`). The names of those libraries are
  written in the **import table** of the executable, and LunaPack reads that
  table now — and the delay-load directory with it, and the tables of the
  libraries in turn. The libraries that sit next to the program are carried
  next to it in the bundle, which is where the program looks for them.

  A bundle is therefore made with the program and the output path alone:

  ```bash
  lunapack --input-exe=./build/myapp.exe --output-exe=./dist/myapp.exe
  ```

  The libraries of the system and the *API sets* (`api-ms-win-…`, whose files
  do not exist at all) are left out, and so is every library that is not next
  to the program: it is either part of the system or one the program finds
  somewhere else, and neither is something a bundle can carry. The list of
  what was found is printed, so that a bundle whose size nobody can explain
  does not happen, and `--no-auto-deps` says that only the files named with
  `--Files` are carried.

  What is **not** found, because nothing in the binary says it: a library the
  program opens with `LoadLibrary` when it runs, and every data file it reads.
  Those are still named with `--Files`.

  The section "The dependencies of the program" has the whole of it.

- **The suite grew from 158 to 179 tests**, and the battery of mutations grew
  from 21 to 33: every guard of the new discovery was taken out of the code
  once, and the test that covers it went red. The table under "Every guard was
  taken out once" lists them.

- Nothing else changed: the tool behaves exactly as it behaved in 0.1.22.

### What changed in 0.1.22

- **The README says how to bundle from another module.** The tool was always
  meant to be run by a build, and `moonx riantr/LunaPack@0.1.22 ...` runs it
  on a machine that has no MoonBit toolchain. What was missing was the recipe
  that wires it into the build of another module: MoonBit has no hook that
  runs on an `import` — a dependency is not allowed to run commands in the
  build of whoever depends on it, and that is on purpose — but it has a `rule`
  in `moon.mod` and a `dev_build` in `moon.pkg`, and a rule can run `moonx`.
  The section "Bundling from another module" has the configuration and the two
  things that have to be kept in mind: a `dev_build` runs *before* the build,
  so the rule has to build the application first, and the version of LunaPack
  has to be named, or every build can pick a different packer.

- Nothing else changed: the tool behaves exactly as it behaved in 0.1.21.

### What changed in 0.1.21

- **A warm start shows a bar.** A bundle that is started a second time does
  not unpack the payload again: it reads the payload back and compares it with
  the package, which is what proves the cache still holds what it belongs to.
  That read-back now tells the caller how far it has come, so a bundle that
  owns a console draws a `verify` bar while it reads the payload back. Before
  this, a warm start drew nothing at all while it read a hundred megabytes
  from the disk, and a start that says nothing looks like a start that hangs.

  Measured on a bundle of 151 files (150 MB) that owns a console: the start
  after the first drew 151 `verify` frames where it had drawn none.

- **The payload of a bundle that cannot be unpacked next to it is cached
  anyway.** The folder next to the executable cannot always be written to, and
  the payload used to go to a folder made by `@fs.tmpdir` — which makes a
  folder of its own on every call and never uses one twice. The cache was
  therefore never reused: every start unpacked the whole payload again, into a
  folder that was thrown away at the end of it. The payload goes to the cache
  of the user instead — `%LOCALAPPDATA%/LunaPack/cache/<hash>/` on Windows,
  `$XDG_CACHE_HOME/lunapack/` or `$HOME/.cache/lunapack/` elsewhere, and
  `LUNAPACK_CACHE_HOME` names the place itself — which is the same on every
  start. The temporary folder of the system is only used when none of them
  can be written to, and then for that one start only.

  Measured on the same bundle, with the folder next to it made unusable: the
  start after the first went from 16.4 s to 4.1 s, and it stopped leaving a
  copy of the payload behind in the temporary folder.

- **A path that cannot be looked at is answered with "no".** `@fs.exists`
  raises when the path cannot be looked at — a file in the way of a folder is
  such a path — and the launcher asked it about the places it was about to
  write to. The answer ended the start. The launcher now goes on to the next
  place instead.

- **The generated interface of the package is up to date.** The 0.1.20
  release shipped the three functions of the launcher auto-download without
  regenerating `pkg.generated.mbti`, so the committed interface still said
  0.1.19. The file is now what `moon info` produces.

### What changed in 0.1.20

- **`--launcher` auto-download.** A self-extracting bundle is a native LunaPack
  executable with the archive appended. When LunaPack runs as Wasm (for example
  under `moonx`) it has no native executable of its own to use as the bundle
  stub, so `bundle` could only produce a non-self-extracting file. `--launcher`
  with no file now downloads the native launcher for the current system from
  this release (`lunapack-<os>-<arch>[.exe]`) and shows a progress bar plus a
  `正在下载 launcher` status line while it works. An explicit path still works
  as before; `LUNAPACK_LAUNCHER_URL` overrides the source for mirrors or
  air-gapped installs, and the download is cached per version.

- **`--studio` alias.** `LunaPack --studio` (and `--Studio`, `--studio=true`,
  `--Studio=true`) now launch LunaPack Studio, mirroring the existing `--GUI`
  / `--gui` spelling variants.

- **Executable bit on POSIX.** The produced self-extracting bundle is now made
  executable on Linux/macOS so it can run on its own.

### What changed in 0.1.19

- **LunaFlow-driven hardening.** The `collect_files` traversal in `pack.mbt`
  used `while true` and was flagged by the static analyzer as a possible
  infinite loop. More importantly, on a real filesystem a symlink cycle would
  actually loop forever. The loop now terminates on an explicit stack-empty
  check and remembers visited directories, so every directory is expanded at
  most once — termination is provable and symlink cycles are broken.

- **Crypto bounds guards.** `md5_compress` and `sha512_compress` now check the
  block length up front (`off + 64` / `off + 128`); a contract violation can
  no longer become an out-of-bounds read. The callers still always pass
  block-aligned offsets.

- **Documented analyzer false positives.** The TAINT-INDEX entries on
  `dirname`/`basename` (`platform.mbt`), `hex_to_bytes` (`hex.mbt`),
  `parse_flags` (`cli.mbt`) and `decimal` (`studio.mbt`) were reviewed: each
  index is bounded by an explicit length guard, so they are not real bugs.
  Comments now say so.

- **Tests and checks.** `moon check --target native` is clean and the full
  suite (150 tests) passes.

### What changed in 0.1.18

- **LunaPack and LunaPack Studio are one product.** There is one version, one
  tag and one GitHub release. Studio is an optional asset of that release, not
  a second package on Mooncakes and not a separately numbered program. The
  `0.1.18` in `moon.mod`, in `CLI_VERSION` and in the Studio window are the
  same number; a whitebox test reads `moon.mod` and refuses to let them drift.

- **`--GUI` opens the graphical front end.** `lunapack --GUI` finds a Studio
  build next to the CLI (or in the versioned cache), downloads
  `lunapack-studio-<os>-<arch>.zip` from this version's release when it is
  missing, and shows a live progress bar while it streams the archive. The
  download is extracted in pure MoonBit - no `unzip`, `tar` or PowerShell is
  needed - and entry names are checked so a crafted archive cannot write
  outside the install directory. `HTTPS_PROXY` / `NO_PROXY` are honoured, and
  loopback mirrors always bypass the proxy.

  ```bash
  lunapack --GUI
  lunapack --GUI --input-file=./myapp.exe --output-file=./myapp-bundle.exe \
           --Files=./assets --Files=./docs --compression-method=lz4
  ```

  The flags are **forwarded, not acted on**: the window opens with those
  fields already filled in. `--cli=<path>` is added automatically so the
  window drives the very LunaPack that started it, even when Studio was
  downloaded into a cache folder far from the checkout. Override the location
  with `LUNAPACK_STUDIO`, the cache with `LUNAPACK_STUDIO_HOME`, or the source
  with `LUNAPACK_STUDIO_URL` (useful for a mirror or an air-gapped install).

- **The flag documentation now matches the parser.** The no-subcommand
  (`moonx riantr/LunaPack@latest ...`) front end reads `--input-exe` /
  `--input-file` and `--output-exe` / `--output-file`. The `bundle`
  **subcommand** reads `-i` / `--input` and `-o` / `--output`. The long
  `-exe` / `-file` spellings pass the unknown-flag check but are ignored by
  `bundle`, which then reports *"bundle requires -i <input_exe> and -o
  <output_exe>"*. This was found by driving a real `bundle` with those flags;
  the examples below now say which form each flag belongs to.

- **Startup arguments are part of the contract.** Studio parses every alias in
  both `--flag value` and `--flag=value` form, including repeatable `--Files`,
  and folds them into its form. Empty forwarded fields keep the defaults; an
  explicit `--cli` is never overwritten by auto-discovery.

- **Two defects found by running the real 188 MB asset.** Windows packers
  write `\` as the separator inside a zip; taken verbatim those names became
  mixed-separator paths and `@fs.mkdir` reported *"The system cannot find the
  path specified"*. Entry names are normalised to `/` before any path is
  built, and a trailing separator no longer turns a directory entry into a
  file. A real 246-file / 419 MB extraction now completes. The other defect
  was a window that inherits the CLI's stdout and keeps a pipe open, so
  `lunapack --GUI | ...` never saw EOF. Redirecting the child's streams into
  `studio.log` fixed it on the development toolchain, but the `@process`
  output API then changed shape (see above) and no `stdout=`/`stderr=`
  argument can be written that compiles on every toolchain. Since this module
  ships as source, portability wins: the streams are inherited and a piped
  invocation reaches EOF when the window is closed.

- The suite grew from 135 to **150 tests** on both the native and the Wasm
  backend. The new cases cover GUI-flag detection, argument forwarding,
  download URL construction, proxy bypass, redirect resolution, Windows zip
  separators, zip-slip rejection and the version/asset-name drift detector.

### What changed in 0.1.17

- **`--files` and `--Files` are the same flag.** This documentation and every
  example write `--Files`, and the parser matched a flag name exactly, so a
  command line that reached for `--files` was refused with `unknown flag
  --files`. It is read as the same flag now, in the `moonx` form and in the
  subcommand form alike, and the two spellings can be mixed in one command
  line: the folders come back in the order they were given, because the values
  are collected in one pass over the arguments rather than as two lists that
  are joined afterwards.
- **Nothing else became case-insensitive.** `--file` is still a mistake and is
  still reported, as is every other near miss. An exact list is what turns a
  misspelled flag into an error instead of a command that quietly does
  something else, and that property is kept: the one flag with two spellings is
  listed twice, deliberately, and the test that lists every flag the tool reads
  now checks both.
- **`--os` is accepted, which it never was.** `build_options` read `--os` and
  this page documented it, but the name was missing from the list of known
  flags, so every command line that set the platform was refused with
  `unknown flag --os`: a package for another platform could not be made at all.
  It was found by putting the flags the tool reads next to the flags the tool
  knows and looking for the difference, and it was the only flag in that gap.
- **A test that failed about once in 256 runs does not any more.** The test
  that changes a signed package wrote `Z` over byte 30 to break the signature.
  Byte 30 is inside the random salt of the manifest block, so one time in 256
  it was already a `Z`, nothing changed, and the signature still held — which
  is what happened to one wasm run of the gate sweep before this release, while
  two runs straight after it passed. The byte is turned into a **different**
  one now instead of into a fixed one.

Two of these changes have their guards in the battery. One test holds the two
spellings of the folder flag, a command line that mixes them, and the
space-separated form of each; the mutation that drops the lowercase spelling
from the collector — leaving it a known flag that contributes no folder, which
is the quiet kind of wrong — turns that test red and only that test. The
platform flag is held by the test that names it, and the mutation that takes
`os` back out of the list of known flags turns it red, together with the test
that lists every flag the tool reads — two witnesses, because a flag that is
read and refused is visible from both sides.

The `--launcher` default is unchanged, and it is worth writing down because it
is the question this release was asked about. On a native build the launcher
defaults to **the executable that is running**, so `--launcher` may be left out
entirely: measured here, `bundle` with `--launcher <the tool itself>` and
`bundle` without it produce **byte-identical** output. Under `moonx` there is no
native executable to default to, and omitting the flag produces a file that
carries the payload but cannot extract itself — the warning and the hint at the
end of `bundle` say exactly that, and the file is still usable with
`lunapack unpack`.

### What changed in 0.1.16

- **The fifteen seconds of the menu now pass.** 0.1.15 counted down by waiting
  one second on the console input handle and reading when the wait said there
  was something. That wait is on the handle, and a console signals the handle
  for **anything at all**: a window that gained focus, a window that was
  resized, the mouse. Measured on this machine: a wait on the input handle of a
  console with no key pressed returns `WAIT_OBJECT_0` in **0–95 ms**, every
  time. The read that followed is `ReadConsoleW`, which in the line-input mode
  of a console waits for a whole line — for ever, when nobody is typing. The
  countdown therefore never counted a second: a double-clicked bundle with a
  cache that is not complete sat on the menu showing `2 in 15 s` and never
  started.
- **The wait is no longer taken for an answer.** What is on the buffer is
  looked at before anything is read: only a `KEY_EVENT` that went **down** and
  carries a **character** is an answer. Everything else — the focus change, the
  resize, the mouse, the key that was let go, the arrow key with no character —
  is taken off the buffer with `ReadConsoleInputW` instead of being read as
  text, because leaving it there would signal the very next wait and no second
  would pass either.
- **The rule is a plain function, so it can be tested without a console.**
  `has_key_press(records, count)` walks the 20-byte `INPUT_RECORD`s and says
  whether one of them can answer a question. The test holds four buffers — a
  focus change, a key going up, an arrow key, and the `2` pressed — and each of
  the four conditions has to hold for the last one to be the answer. The
  mutation that takes the condition out — "anything the console reports is an
  answer", which is exactly what 0.1.15 shipped — turns that test red and only
  that test.

The defect was found by starting a bundle on a console that belonged to it and
reading the screen: after several minutes it still said `2 in 15 s`, and typing
`2` and Enter let it through at once — so the menu itself was usable and only
the "nobody chose" path was dead. With this release the same run counts 15, 14,
13 … 1, prints `2 (nobody chose)`, unpacks behind the two bars and starts the
program.

One limit is worth stating: a key that carries no character is not an answer.
An arrow key or a function key therefore does not move the menu along, and the
countdown keeps going. That is deliberate — the question is `[1/2]` — but it
means the menu is answered by typing a digit and not by pressing whatever key
is nearest.

### What changed in 0.1.15

- **A first start asks what it should do.** A bundle that is double-clicked,
  carries no argument of its own, and has never unpacked its payload prints
  three lines before it does anything:

  ```
  LunaPack: <name> <version>
    [1] install it to a folder
    [2] run it from the folder next to this file
    your choice [1/2], 2 in 15 s:
  ```

  Fifteen seconds without an answer take `2`, and the line then says so —
  `your choice [1/2]: 2 (nobody chose)` — rather than leaving the wait
  unexplained. A bundle that nobody is watching still starts on its own.
- **`1` is the `unpack` path and not a second implementation of it.** It asks
  for a folder, offering `%LOCALAPPDATA%\Programs\<name>` when Enter is
  pressed, and then runs the code `unpack` runs — **the pre and post scripts
  of the package included** — and starts the program from that folder with the
  folder as its working directory. What a bundle installs is therefore what
  `lunapack unpack` produces, and the two cannot drift apart.
- **The menu is only for a person.** It needs all four of: no argument, a
  console the bundle created for itself, **stdin that is a real console**
  (asked of `GetConsoleMode`), and a payload that is not already cached in
  full. A script, a pipe, a start from a terminal and every start after the
  first one go straight to the program, so nothing waits fifteen seconds for
  an answer that cannot come.
- **The unpacking shows a bar.** The line is rewritten in place: a bar of 24
  cells, the percentage, the files done out of the total, the megabytes done
  out of the total, and the name of the entry being written. The whole line,
  its `unpack`/`verify` label included, is `78` characters — cut or padded to
  exactly that, so the tail of the line before it cannot be left on the
  screen. On the path that unpacks next to the bundle there are **two** bars,
  `unpack` and then `verify`, because the payload is read back after it
  arrives; the install path shows the first one.
- **The bar cannot claim more than the whole.** A count of bytes larger than
  the total the manifest gives is clamped at `100%`, so a package whose last
  entry is bigger than the sum of the manifest reads as finished rather than
  as a defect in the unpacking. The mutation that removes the clamp turns the
  test of the bar red.
- **A name the console cannot show is left out.** The entries of a package are
  whatever the packer put in it, so the name at the end of the line is printed
  only when it is plain ASCII; guessing at a code page would turn the bar into
  noise.
- **The bar is written to the console handle, not through a buffer.** The
  launcher calls `WriteFile` on the standard output handle it got from
  `GetStdHandle`, which is what lets it write while a package is being
  unpacked and after a console was handed on. Nothing of this is visible to
  the interface of the package: `progress.mbt` is private, `extract_to`,
  `unpack` and `cache_matches` keep the signatures they had, and a bar is an
  optional argument the launcher passes.

Three limits are worth stating plainly. The install path shows the bar of the
unpacking only: the digest re-read that `unpack` does at the end is silent, so
the last seconds of an install look idle. A first start **from a terminal**
shows no bar either, because that console is the terminal's and the line would
be mixed into the output of the program the bundle is about to start; the bar
belongs to the console the bundle made for itself. And on a platform whose
console belongs to the terminal there is no menu at all —
`ask_install_or_run` answers `2` there, because "install to a folder" is what
`unpack` already does and there is no console to ask on.

### What changed in 0.1.14

- **A double-clicked bundle of an application with a window starts at all.**
  `bundle` used to copy the subsystem of the bundled program onto the launcher,
  so an application that draws a window produced a bundle that says "windowed".
  A windowed program has **no standard streams at all**, and the MoonBit
  runtime does not survive that: the process is gone before the first line of
  `main` runs — no window, no message, and not even a cache folder. That is
  what every double-clicked bundle of a GUI application did, and it is why the
  same file worked from a command line (a console was there) and did nothing at
  all from the desktop. Measured on this machine: the tool's own binary, its
  subsystem field changed to GUI and nothing else, exits with 1 and writes
  nothing when it is started with no standard streams; the same bytes started
  from a console print their usage.
- **The console the bundle is given is taken away instead.** The bundle keeps
  the **console subsystem of the launcher**, which is what makes it start, and
  the launcher takes away the console that comes with it. It asks
  `GetConsoleProcessList` whether the console has only this process on it — the
  console of a terminal has the shell on it as well, and that one is never
  touched, because it is the window the user is typing into — and it does so
  only for a program whose PE header says it draws a window; a console program
  keeps the window its output goes to.
- **The program is started before the console goes away.** `FreeConsole`
  destroys a console that has no other process on it, and after that the
  standard handles of the launcher lead nowhere: a spawn that hands them on
  fails with *"the handle is invalid"*. The launcher therefore starts the
  program with `CreateProcessW` of its own, keeps the process handle, frees the
  console, and waits — so the exit code of the bundle is still the exit code of
  the program, which is the contract the command line depends on.
- **The subsystem of the launcher is no longer rewritten.** `(windowed)` no
  longer appears in the summary of `bundle`, and a non-PE input can no longer
  dictate anything about the bundle. `set_pe_subsystem` and `pe_subsystem_of`
  are unchanged for library users; the launcher reads the subsystem of the
  program it starts.

Two limits are worth stating plainly. While the payload is unpacked on the
first run — **38 s** for the 375 files and 123 MB of the application this was
reproduced with — the console window is visible and empty, and a warm cache
starts in **8 s**. And a failure of a double-clicked bundle is silent, because
the console it would print to is gone by then; a message box for that case is
not in this release.

### What changed in 0.1.13

- **A cache is handed out on what it holds, not on its name.** The payload is
  unpacked into a folder of its own and moved into the place the next run
  looks at, and the move was the one step the launcher never looked at: the
  folder that arrived was named like a complete cache whether all of it
  arrived or only part of it did. The reported cache held **296 of the 376
  files** the package carries — the missing 80 were a contiguous tail — with
  the completion marker in it, and the bundle started the application from
  it. The application then failed to load `Microsoft.WindowsAppRuntime.dll`,
  which was one of the files the move had left behind: a
  `DllNotFoundException` from deep inside an application that has nothing to
  do with unpacking. The folder is **read back after it arrives** now, and a
  folder that does not hold what the package carries is removed rather than
  started. The fall back to a temporary directory — used when no cache can be
  written next to the executable — is read back in the same way; it checked
  the main program only, so a sibling library that did not arrive was never
  noticed, which is the same failure by another road.
- **The module is MIT.** `LICENSE` carried the Apache-2.0 text and `moon.mod`
  carried its identifier. Nothing in this package needs the patent grant or
  the notice file that Apache-2.0 asks for: every primitive is written here
  rather than taken from another project, so there is no third-party notice
  to preserve. The license of a published version cannot be changed after the
  fact, so it takes effect here.

The honest limit of the first one is worth stating. What a unit test can prove
is that **a folder which does not match the package is not handed out** — that
is what the test and the mutation that takes the read-back out cover. Whether a
given host can deliver a folder in part is not something a test reproduces: a
rename that loses most of its contents is an operating-system event, not a code
path. The guard is proven by taking it out; the event it guards against is
argued from the cache that was found, not simulated.

### What changed in 0.1.12

- **A bundle that cannot start says so.** Through `moonx` there is no native
  launcher, so the application itself becomes the stub: the result holds the
  whole payload and cannot unpack itself. The warning that said so was printed
  *before* the summary, where a list of a few hundred checksums hides it, and
  the command still ended with `bundled N files`. It is the last line now, it
  names the file, it says that the file carries the payload but no launcher,
  and it goes to stderr as well as to stdout. This cost a real user an
  afternoon: a 124 MB file that held every dependency and could not start.
- **A bundle that is refused leaves nothing behind.** The archive is written
  before the launcher is looked at, so a launcher that turns out to be missing
  left `*.lunapack-archive.tmp` in the directory that was asked for the
  bundle. The cleanup reaches the archive from the moment it is written.
- **The mutation battery runs on a Windows checkout again.** Its anchors are
  written with LF endings and `.gitattributes` keeps a `.ps1` on CRLF, so every
  anchor that spanned more than one line stopped matching and reported
  `ANCHOR NOT FOUND` — the battery quietly stopped proving anything. The
  comparison is made on one line ending now.

Failing outright when no launcher is available was the other way to go, and it
was not taken: the `moonx` flow is documented above, and a payload-only bundle
is a real deliverable that `unpack` reads. What was wrong was not the
capability but the way it reported itself. A bundle that is meant to be
*started* needs `--launcher`.

### What changed in 0.1.11

- **The native build builds on every platform again.** The Windows-only
  `GetModuleFileNameW` declaration was guarded with `target="native"`, which
  is true on Linux and macOS as well, so the linker looked for a Windows
  symbol there and the release workflow could not build those two binaries.
  The declaration and its caller are guarded with
  `all(target="native", platform="windows")` now; on other platforms the
  launcher keeps the `argv[0]` fallback it had before 0.1.10. The Windows
  build and the Wasm build were never affected, and the container layout
  does not change.

Version 0.1.10 had already reached the registry when the release workflow
reported this, and a published version cannot be replaced, so this is a
patch release. `moonx riantr/LunaPack@latest` resolves to 0.1.11.

### What changed in 0.1.10

- **The command that was typed is the command that runs.** `--input-file` and
  `--output-file` are names for `--input-exe` and `--output-exe` now, and a
  flag the tool does not know is refused instead of being dropped. An empty
  output path is refused as well. Without those three changes an unknown flag
  could scan a whole directory and then fail with a rename to an empty file
  name — which is exactly what a real `moonx riantr/LunaPack@latest` run
  with the two aliases did.
- **A failure says that it failed.** Every command that cannot do what it was
  asked now exits with `1` instead of `0`. The `VERIFY OK` / `VERIFY FAILED` /
  `error: ...` markers on stdout stay, so a script that reads the output keeps
  working.
- **A check that was asked for is a check that is made.** `verify --extracted`
  no longer lets an intact extracted directory hide a damaged package, and
  `unpack` honours `--signature`, `--public-key` and `--expected-sha256`
  before it writes a single file.
- **On Windows the launcher knows which file it is.** It locates itself with
  `GetModuleFileNameW` instead of `argv[0]`, which a caller can forge. A
  bundle carries its own copy of the launcher, so a bundle made before this
  release has to be rebuilt to pick up the fix. On other platforms the
  launcher keeps the `argv[0]` fallback it had before.
- **A package cannot turn off its own integrity.** A format 6 package whose
  integrity marker is missing or damaged is refused rather than downgraded to
  "legacy"; real format 5 packages are still read, with a warning. A non-PE
  file can no longer dictate the subsystem the launcher reads, because the PE
  signature and the header bounds are checked before the field is believed.
- **Malformed input is damage, not a crash.** The LZ4 decoder checks its
  bounds, caps the expansion of a hostile frame and reads the DictID flag from
  the bit the format assigns to it. Windows install scripts get their bare
  file name, so `cmd` does not read the path as a switch, `LUNAPACK_DEST` is
  absolute, and an unreadable `--pre-install` script fails the command instead
  of discarding every other option.

A deep QA pass found these defects. **127 tests pass on the native backend and
on the Wasm backend** now. The container layout does not change, so a package
written by 0.1.9 is still read by 0.1.11, and the other way round.

### What changed in 0.1.9

- **The public key of a pair holds both of its public keys.** A pair serves two
  purposes — the key a package is sealed to, and the key a signature is checked
  with — and the file held only the first of them. `keygen` writes both now,
  and the two are derived from the secret with a label of their own, so the key
  that opens a package is not the key that signs one.
- **The signature of a package holds.** In 0.1.8 the signature was checked
  against the encryption public key, so a signature made with the secret key of
  the pair never held: the feature was published and it did not work. The Linux
  end-to-end suite found it, and the chain that the command line walks is held
  by a unit test now, so it does not depend on a POSIX host to be checked.
- **A damaged package says that it is damaged.** `verify` on a file that
  carries the marker of a package but is not one says so, and a file that
  carries no marker at all says that it is not a package. The two are not the
  same thing, and the wording keeps them apart.

A public key file of the older form — the 32 raw bytes of the encryption key —
still seals a package. It cannot be used to check a signature, and it says so.

### What changed in 0.1.8

- **The manifest carries its own integrity.** Every package now holds a block
  with the SHA-256 of its manifest, and a sealed package holds a MAC of it as
  well. A manifest that was changed is refused, and the reason is named.
- **A damaged package is refused instead of being taken for something else.**
  A file that carries the marker of a package but is not one is an error, not
  a file that is not a package. A bundle that cannot be unpacked does not
  fall back to printing its usage.
- **A package is written in one piece.** The package is written into a file of
  its own, flushed to the disk and only then does it take the place of the
  target. A target that was a whole package is still a whole package after a
  crash, and a file that is written is never half-written.
- **The cache of a bundle is checked on every start, and the program is
  checked before it runs.** A payload that was changed after it was unpacked is
  unpacked again, and a program that does not match the package is not
  started.
- **The paths of the entries are checked.** A path that walks out of the
  destination with `..` is refused before anything is written.
- **Every checksum is computed twice**, and the MD5 is computed as well, so
  that a fault in the machine is not mistaken for a fault in the package.
- **The host can sign a package.** `lunapack sign` writes a detached
  Ed25519 signature next to the package, and `lunapack verify --signature`
  checks it. `lunapack verify --expected-sha256` checks a digest the host
  published. Both are checked before the package is opened.
- **The Ed25519 implementation is new**, and it is checked against vectors
  that another implementation produced, so a signature that is right here is
  right against every other implementation of RFC 8032.

The published surface grows by the signature functions and the Ed25519 ones.
The container layout does not change: the integrity block sits between the last
entry and the manifest, so a package that carries one is still a package that
an older LunaPack can read.

### What changed in 0.1.7

- **The short coordinate runs.** `moonx riantr/LunaPack@latest` resolves and
  starts the tool. The root package `riantr/LunaPack` is now the executable as
  well as the library, so the registry stores the prebuilt WebAssembly module
  under the module's own name and there is no second package to name. Before
  this release the same coordinate failed with *"Prebuilt wasm asset does not
  exist"*, because the entry point lived in a second package.
- **The entry point left `cmd/main`.** The CLI is `cli.mbt` in the root package
  and the `cmd/` directory is gone. A consumer's import path does not change:
  `import { "riantr/LunaPack" @lib }` names the same API, and the generated
  `pkg.generated.mbti` is byte-identical to the one 0.1.6 published.
- **The price of the short coordinate is named, not hidden.** A main package's
  blackbox tests are on a deprecation path and a dependency that imports a main
  package is deprecated. Both are described under *Packages and targets*, with
  the alternative that avoids them.

### What changed in 0.1.6

- **There is a logo.** `LunaPack.png` is what the README shows and what the
  registry's docs page renders; `LunaPack_Logo.png` is the same artwork at
  1024×1024, for anyone who wants the full-resolution file. Both are published
  with the module, and the README's image path is relative, so the registry
  rewrites it to the asset URL.
- **A missing interpreter is named in the error.** The runtime's spawn failure
  says *"The system cannot find the file specified."* and names no file, so a
  missing `sh` read like a defect. The error now says which interpreter was
  missing — `cannot run the interpreter \`sh\`: …` — and the temporary script
  file is removed on that path too, instead of being left in the installation
  directory.
- **The README was restructured** to the shape the sibling
  [`riantr/tesseract`](https://mooncakes.io/docs/riantr/tesseract@0.1.15)
  uses — title, logo, intro, `Features`, `What you get`, `Install`, then the
  technical sections, `Quick Start`, `Example`, `Gates and drift detectors`,
  `Used By` and `Attribution` — because a reader who has seen one of those
  modules should not have to learn a second layout. The technical content is
  the same content; the sections around it are new.

The published surface grows by nothing: the two helpers that carry the change
are private to the package, and `run_install_script` keeps its signature.

### What changed in 0.1.5

- **The single file behaves like the program it carries.** The arguments, the
  exit code, the subsystem and the standard streams of the bundle are the ones
  of the bundled program, so a windowed application does not flash a console
  window and a program that asks a question gets an answer.
- **The end-to-end suite covers the bundle subcommand and the named launcher.**
  A bundle that is made with `--launcher` now starts with the launcher that
  was named — byte for byte — and a launcher that does not exist is refused
  instead of producing a bundle that cannot start.

### Packages and targets

| Package | Kind | Native | Wasm |
|---|---|---:|---:|
| `riantr/LunaPack` | library **and** executable | yes | yes |

There is **one** package. It carries the whole public API *and* the entry
point, which is what lets the coordinate be `riantr/LunaPack@latest`: the
registry stores the prebuilt WebAssembly module per package, and the module's
own name is the package's name.

The package declares `supported_targets = "native+wasm"`, and the module
type-checks on both backends — `moon check --target native` and `moon check
--target wasm` are exit 0 for each. There is no `wasm-gc` target and no `js`
target: a check for those has nothing to do, because no package of the module
claims one.

The checks are not warning-free, and the numbers are in the open rather than in
a footnote: `--target native` reports **1 warning** (the blackbox-test notice
below) and `--target wasm` reports **11** (the same notice, plus Windows-only
helpers in `icon.mbt` and `launcher.mbt` that the WebAssembly backend does not
use, and the UTF-16 import that only the Windows native launcher needs). They
were 2 and 6 at 0.1.20; the extra ones are unused platform stubs the launcher
gained since, not warnings in the library. The licensing module adds none. No
gate runs with `--deny-warn`, and none of the warnings is an error.

The warning is the price of the short coordinate, and it is worth naming
exactly: *"Main package `riantr/LunaPack` uses blackbox-only test inputs
(`_test.mbt` files) … Main packages will stop generating blackbox tests in a
future release."* The blackbox tests of the public API run today, and a
toolchain that stops generating them would take that coverage with it. The
alternative — a library in a non-main package under `src/`, with the root as
the entry point — keeps the tests and the import path of the library safe, at
the price of the library moving to `riantr/LunaPack/src/lunapack`.

## Releases

The binaries of a release are attached to its
[GitHub release page](https://github.com/riantr/LunaPack/releases):

| Asset | Platform |
| --- | --- |
| `lunapack-windows-x86_64.exe` | Windows |
| `lunapack-linux-x86_64` | Linux |
| `lunapack-macos-aarch64` | macOS (Apple Silicon) |
| `lunapack.wasm` | WebAssembly, for `moonx` |
| `lunapack.core` | the compiled package the WebAssembly module needs |
| `lpvirt.dll` | the in-process runtime image for Windows; embedded in virtual bundles and also shipped loose for hosts |
| `lpvhost.exe` | the virtual launcher for Windows; maps a `--virtual` bundle without unpacking it |
| `lunapack-studio-windows-x86_64.zip` | LunaPack Studio for Windows (v0.1.27 and 0.1.29 onward; **not in v0.1.28**) |

The **source of LunaPack Studio lives in [`studio/`](studio/)** in this
repository: a separate MoonBit workspace with a Rabbita frontend, a Proton
native backend and a shared contract package. It is not part of the root
module, so the CLI's own checks, tests and builds do not depend on it. The
Studio window is packaged by `proton_cli package --release` from that
workspace, and its output is attached to the same versioned release as the
CLI. `LUNAPACK_STUDIO` / `LUNAPACK_STUDIO_URL` still override the lookup and
the download source for a local build or a mirror. Assets for other platforms
are named `lunapack-studio-<os>-<arch>.zip` and are added as those builds
exist.

LunaPack and LunaPack Studio are **not two packages**. Studio has no version
of its own and is not published to Mooncakes: it is an optional asset attached
to the same release as the CLI, and the CLI knows which asset to ask for
because both carry the version in `moon.mod`. `lunapack --GUI` downloads it
on first use, so a user who only wants the command line never pays for the
188 MB window and a user who wants the window never has to find a second
download.

The release is built by a GitHub workflow when a version tag such as `v0.1.27`
is pushed; the same tag is published to the Mooncakes registry, so
`moonx riantr/LunaPack@latest` resolves to it. The tag is the source
of truth: the workflow compares it against the version in `moon.mod` before it
builds anything, so a tag and the published module cannot disagree.

The macOS runners are the scarce ones, and a tag that is pushed when none of
them is free leaves the macOS binary unbuilt. The release is made anyway, with
the binaries that were built, and its notes name the one that is missing. A
release that says what it holds is worth more than one that waits for a runner
that may not come.

The release *run* shows red in that case, and the run is not the release: the
job that publishes the release is green and the release page holds the
binaries. The red comes from the macOS leg, which GitHub cancels when it has
waited for a runner for a quarter of an hour. A run that is red because a
runner was not free is a fact about the runners, not about the release.

The registry refuses a version that already exists, and it wants a `0.x.y`
version while it is in its early stage, so the releases are numbered `0.1.0`,
`0.1.1`, `0.1.2`, `0.1.3`, `0.1.4`, `0.1.5` and so on.

### CI-only release assets

Release assets are produced only by `.github/workflows/release.yml`. The
publishing job does not use `GITHUB_TOKEN` for writes: it mints a short-lived
GitHub App token, prunes any asset that the current run did not build, and then
checks every asset's SHA-256, byte size and uploader. A mismatch fails the
job, so an asset uploaded from a laptop cannot sit unnoticed on a release.

Steps 3 and 6 below are already implemented in the workflow. The rest are
one-time GitHub settings that must be made by a repository administrator:

0. Confirm the current baseline: every asset of `v0.1.31` was uploaded by
   `github-actions[bot]` and its digest matched the CI build log. No manual
   asset has been found so far.
1. Remove `Write` / `Maintain` from human accounts and teams on this
   repository; leave `Read` or `Triage`. This is the step that actually blocks
   manual uploads: anyone who still has `Contents: write` can upload an asset
   from a laptop regardless of what the workflow says.
2. Create a dedicated GitHub App (for example `lunapack-release`) with
   repository permissions `Contents: read & write` and `Metadata: read-only`,
   and install it on `riantr/LunaPack` only. Do not give it other permissions.
3. The release job already uses `actions/create-github-app-token@v3` with
   `permission-contents: write`; `GITHUB_TOKEN` is read-only there.
4. Create the `release` environment. Add the App's Client ID as environment
   variable `RELEASE_APP_CLIENT_ID` and its private key as environment secret
   `RELEASE_APP_PRIVATE_KEY`. Enable required reviewers and restrict the
   environment to `v*` tags where your GitHub plan allows it. Also add the
   repository variable `RELEASE_APP_LOGIN` with the App's bot login, for
   example `lunapack-release[bot]`; the daily audit uses it with a read-only
   token and does not need the private key.
5. Add a tag ruleset for `v*` that restricts create, delete and rewrite, with
   only the release App or a small named team allowed to bypass it. This
   controls who can start a release, not who can upload an asset.
6. The `Verify the release` step already compares the digest and size of each
   downloaded artifact against the release asset and requires the uploader to
   be `<app-slug>[bot]`. It also fails if the release contains any asset that
   this run did not build. `.github/workflows/release-audit.yml` runs daily and
   re-checks the uploader of every asset on the latest release, so a file added
   by hand after publishing turns the audit red.

Re-running a tag keeps the existing release but deletes unapproved assets
before uploading the fresh artifacts. That is intentional: a release page
should describe exactly one CI run, not a mixture of runs and manual fixes.

### Publishing to Mooncakes

`moonx` resolves a package from the registry, so the module has to be published
first. The release workflow does that with the registry token it holds as a
secret; locally the commands are:

```bash
moon login                 # once
moon publish --dry-run     # validate
moon publish               # publish riantr/LunaPack
moonx riantr/LunaPack@latest --input-exe=... --output-exe=... --Files=...
```

The module publishes with `supported_targets = "native+wasm"`; `moonx` runs
the Wasm build, which reads and writes the real filesystem through the MoonBit
runtime.

## The bundle

```
myapp.exe  =  [ LunaPack launcher ]  +  [ archive: myapp.exe, res/app.cfg, ... ]
```

Starting it extracts the payload and launches the bundled program:

```
$ ./myapp.exe
LunaPack: starting D:/apps/.lunapack/9c445884d23653fb/myapp.exe
```

A first start that unpacks the payload says where it put it, and that the
folder is not precious:

```
$ ./myapp.exe
LunaPack: the payload is unpacked to D:/apps/.lunapack/9c445884d23653fb - delete that folder any time: the bundle unpacks the payload again when it is needed
LunaPack: starting D:/apps/.lunapack/9c445884d23653fb/myapp.exe
```

The payload is cached in `.lunapack/<hash>/` next to the executable, so the
second start is immediate. Delete that folder to force a fresh extraction.

When that folder cannot be written to — a read-only medium, a folder the user
may not touch — the payload goes to the cache of the user instead:
`%LOCALAPPDATA%/LunaPack/cache/<hash>/` on Windows, `$XDG_CACHE_HOME/lunapack/`
or `$HOME/.cache/lunapack/` elsewhere. `LUNAPACK_CACHE_HOME` names that place
itself and takes precedence over all of them. That folder is the same on every
start, so the payload is unpacked once there too; the temporary folder of the
system is only used when none of them can be written to.

The first start unpacks the payload and then reads it back, and both passes
draw a bar (`unpack`, then `verify`) when the bundle has a console of its own.
A start that finds the cache still reads the whole payload back — that is what
proves the cache still holds what the package carries — and it draws the
`verify` bar while it does so.

Because the launcher does the extraction, the application finds its own
dependencies (`.dll`, `.json`, assets) exactly like it would in its build
folder — a plain copy of the executable would not run at all.

### The dependencies of the program

A Windows program is not one file: it is the executable and the libraries it
loads. A bundle that carries only the executable starts and then stops with
`STATUS_DLL_NOT_FOUND` (`0xC0000135`), and the list of what is missing is
written in the **import table** of the executable.

LunaPack reads that table, and the tables of the libraries in it, and carries
the libraries that sit next to the program:

```bash
# Only the program and the output: the libraries next to the program are
# found and carried as well.
lunapack --input-exe=./build/myapp.exe --output-exe=./dist/myapp.exe
```

The libraries that are carried land at the root of the archive, next to the
program, which is where the program looks for them. The list is printed, so
that a bundle whose size nobody can explain does not happen:

```
discovered 2 dependencies next to the program:
  mylib.dll
  otherlib.dll
```

What is carried:

* the libraries the program imports, and the libraries those libraries import;
* only the ones that are **next to the program**: a library that is not there
  is either part of the system or one the program finds somewhere else, and
  neither is something a bundle can carry;
* not the libraries of the system: the system loads those from its own copy
  whatever the program carries next to itself;
* not the *API sets* (`api-ms-win-…`), whose names the system resolves and
  whose files do not exist at all.

`--no-auto-deps` turns the whole thing off, and then only the files named
with `--Files` are carried.

What is **not** found, because nothing in the binary says it:

* a library the program opens with `LoadLibrary` when it runs;
* every data file it reads — a configuration, a model, an image.

Those are still named with `--Files`, as they always were. What the discovery
saves is the list of DLLs, because that is the part of the dependencies that
is written down in the binary, and the part that is forgotten most often.

> The import table is a **Windows** thing. A program for Linux names its
> libraries in the dynamic section of an ELF image and a program for macOS in
> the load commands of a Mach-O image, and neither is read yet.

### The launcher

The launcher is the program that unpacks the payload and starts the program it
carries. It has to run on the machine the bundle is started on, so it has to be
built for that machine.

By default the running LunaPack binary is used, which is the right choice for a
bundle that is made for the machine that makes it. `--launcher` names a
different one:

```bash
# A bundle for Windows, made with the launcher of the release.
lunapack bundle -i ./myapp.exe -o ./myapp.exe \
  --Files=./build --launcher ./lunapack-windows-x86_64.exe
```

This is what makes a bundle for another operating system possible: the
launcher of that operating system is named, and the bundle runs there.

> The bundle is self-extracting when the launcher is a **native** LunaPack
> binary. The one that runs on this machine is used by default, so a native
> LunaPack always produces a self-extracting file. A bundle produced through
> `moonx` runs on WebAssembly and has no native binary of its own, so it needs
> one named with `--launcher` — see above.
>
> Without one, `moonx` still writes a file that holds the whole payload, and
> that file **does not start on its own**: starting it runs the bundled
> program with none of its files unpacked next to it, which for most programs
> means it fails at once. The two files look identical from the outside —
> same name, same size, a whole payload inside — so the last line that the
> command prints says which of the two was made, and it also goes to stderr.
> A bundle that is only meant to carry a payload can be unpacked with
> `lunapack unpack`; a bundle that is meant to be started needs the launcher.

### Bundling from another module

The tool is meant to be run by a build, not by a person. The shortest way to
run it is `moonx`, which fetches the published module and runs its WebAssembly
build — a machine with no MoonBit toolchain can still pack:

```bash
# The package of the application, as one file. This is the artifact to publish.
moonx riantr/LunaPack@0.1.32 pack -i ./app -o app.appkg

> **Large payloads.** `moonx` runs the WebAssembly build, which reads the
> whole package through the JavaScript shim: fine for a small tree, slow for
> a large one (a 247 MiB bundle is minutes, not seconds, before the first
> file is written). A payload that big is packed with a native binary of
> the release instead - see
> [As a native binary](#as-a-native-binary).

# The self-extracting single file.
moonx riantr/LunaPack@0.1.32 bundle -i ./app.exe -o app.exe --Files=./assets --launcher
```

`--launcher` with no file downloads the native launcher of the current system
and appends it, and that is what makes the result start on its own: the
WebAssembly build has no native stub of its own to append.

MoonBit has no hook that runs on an `import`, so a dependency cannot pack
anything for the module that depends on it. That is deliberate — the
pre-build steps of a package *"are not triggered for security reasons"* when
the package is used as a dependency, so dependencies never run commands in the
build of whoever depends on them. What MoonBit does have is a `rule` in
`moon.mod` and a `dev_build` in `moon.pkg`, and a rule can run `moonx`:

```
# moon.mod
rule(
  name: "lunapack",
  command: "moonx riantr/LunaPack@0.1.32 bundle -i \"$input\" -o \"$output\" --Files=./assets --launcher",
)

# moon.pkg
dev_build(rule: "lunapack", input: "build/app.exe", output: "dist/app.exe")
```

`$input` and `$output` are the two paths of the `dev_build` entry, and the
command runs with the module root as its working directory, so the paths in it
are relative to that root.

Two things have to be kept in mind. The first is that a `dev_build` is a
**pre-build** step: it runs before `moon check`, `moon build` and `moon test`,
so the executable it is handed does not exist yet — a rule that only packs
what is already there packs nothing, and the rule has to build the
application first. The second is that a rule has to name the version of
LunaPack it uses: `@latest` refreshes the registry index on every build, and a
build that can pick a different version of its own packer is not a build that
can be reproduced.

### A single file that behaves like the program

The bundle is not only a container: it is the program, with the files it needs
around it.

- The **arguments** of the bundle are the arguments of the bundled program.
- The **exit code** of the bundle is the exit code of the bundled program.
- The bundle keeps the **console subsystem of the launcher**, because a program
  with no standard streams at all does not survive the start of the runtime on
  Windows. A bundle that was started by a double-click takes that console away
  before it starts a program that draws a window, so a windowed program is
  started without a console window standing next to it, and a console program
  keeps the window its output goes to.
- The **standard input, output and error** are the ones of the bundle, so a
  program that asks a question gets an answer.

```bash
$ ./myapp.exe --version
myapp 2.6.0
$ echo $?
0
```

### The icon

When the application carries an icon, the bundle gets it as well, so Explorer
shows the application's own icon instead of the launcher's:

```
$ lunapack --input-exe=./myapp.exe --output-exe=./myapp.exe --Files=./build
  md5  6b1b1e1f0a2c3d4e5f60718293a4b5c6  myapp.exe
  ...
scanned 392 files
bundled 392 files -> ./myapp.exe (icon copied)
output md5  0f1e2d3c4b5a69788796a5b4c3d2e1f0  myapp.exe
```

This is a Windows feature: an icon is a Windows resource, so on Linux and macOS
the bundle keeps the icon of the launcher. Use `--Files` with the application's
own `.ico` file there, or install the icon separately.

`--icon-verify` reads the icon back out of the written bundle and compares it
with the resource of the application, so a bundle whose icon did not arrive
is refused at the command line that made it:

```bash
lunapack bundle -i myapp.exe -o dist/myapp.exe --icon-verify
icon verified: dist/myapp.exe carries the icon of myapp.exe
```

`lunapack unpack` recognises the appended archive automatically, so the same
file can be verified and extracted again:

```bash
lunapack verify  myapp.exe
lunapack info    myapp.exe
lunapack unpack  -i myapp.exe -o ./out
```

## The package

### The format

The container layout has not changed since v2: the marker names the layout, and
the manifest carries its own `format_version`. The current manifest is version
6, which adds the integrity block. A package written by an older version still
unpacks, because the fingerprint, the encryption and the integrity block are
all optional.

```
+--------------------+  offset 0
| magic "APPKGD02"   |  8 bytes
+--------------------+  offset 8
| entry payloads     |  stored back to back, raw, gzip, lz4 or sealed
+--------------------+
| integrity block    |  40 bytes, or 72 for a sealed package
+--------------------+
| manifest (UTF-8    |
| JSON)              |
+--------------------+
| magic "APPKGD02"   |  8 bytes
| manifest offset    |  8 bytes, little-endian int64
| manifest length    |  8 bytes, little-endian int64
+--------------------+  end of the archive
| signature          |  optional, appended by a signing tool
+--------------------+  end of file
```

A bundle is the same archive appended to an executable. The archive length is
`manifest_offset + manifest_length + 24`, and the footer says where the archive
ends — not where the file ends. A file with a signature carries the signature
after its last byte, so a reader starts at the end and walks backwards to the
last footer whose two numbers place an archive that begins with the marker and
finishes exactly there. Anything after that footer is not part of the archive,
which is what makes it possible to sign a bundle at all: the signature is not
covered by the archive's own checksums, and the archive is not disturbed by
the signature being written.

The integrity block sits between the last entry and the manifest, which keeps
the layout above unchanged: a package that carries one is still a package that
an older LunaPack can read, because the older reader steps over the block and
finds the manifest where it expects it. The block holds a marker, the SHA-256
of the manifest and — for a sealed package — the MAC of the manifest. What it
is for is described under *The integrity of a package*.

The manifest records the package metadata plus one record per entry:

```json
{
  "format_version": 6,
  "name": "myapp",
  "version": "1.4.0",
  "os": "linux",
  "arch": "x86_64",
  "checksum_algo": "sha256",
  "compression": "auto",
  "created_at": "2026-11-04T04:10:20Z",
  "main_program": "myapp.exe",
  "pre_install": { "platform": "posix", "body": "#!/bin/sh\n..." },
  "post_install": null,
  "entries": [
    {
      "path": "res/app.cfg",
      "mode": 420,
      "size": 22500,
      "stored_size": 913,
      "codec": "gzip",
      "checksum": "0a77c24c45d0c61f906862c4706f5dd739166985e8fc5c6344dadd9220507b28",
      "md5": "1520e796ba25554696b3cef6e913cc90",
      "offset": 8
    }
  ]
}
```

- `size` is the original file size, `stored_size` the space it occupies in the
  package.
- `checksum` is the SHA-256 of the **original** content, so it validates the
  data the user actually gets, not the compressed form.
- `md5` is the MD5 fingerprint of the same content. It is a convenience for
  comparing against what the platform tooling shows, not the integrity
  guarantee.
- `mode` holds UNIX permission bits (`0o644` / `0o755`); they are ignored on
  Windows.
- `main_program` names the entry that is the application executable.
- `encryption` says how the package is sealed, and is `null` when it is not
  sealed at all.

### The integrity of a package

A package is a file that anyone can change. The question is not whether the
file can be changed — it can — but **what a change gets you**, and how much of
it the reader notices. LunaPack answers that in layers, and each layer answers
a different question.

| Layer | What it is | What it stops |
|---|---|---|
| SHA-256 of every entry | in the manifest | a payload that was changed or corrupted |
| MD5 of every entry | in the manifest | the same, by a second and independent algorithm |
| SHA-256 of the manifest | in the integrity block | a manifest that was changed in place, a truncated write |
| HMAC-SHA512 of the manifest | in the integrity block of a sealed package | a manifest that was rewritten by whoever holds the file |
| The cache is checked on every start | in the launcher | a payload that was changed after it was unpacked |
| The program is checked before it runs | in the launcher | a program that was changed between the check and the start |
| The cache is read back after it arrives | in the launcher | a payload that only part of a move delivered |
| A damaged package is refused | everywhere | a package that was cut short being taken for something else |
| The paths of the entries are checked | everywhere | a path that writes outside the destination |
| The package is written in one piece | everywhere | a target that is half a package after a crash |
| The checksum is computed twice | in every checker | a fault in the machine that computes it |
| The signature of the host | next to the package | a package that was rewritten from top to bottom |

The honest limit of all of this is worth stating plainly. **The manifest of an
unencrypted package cannot be authenticated by the package itself.** The digest
that goes with it is not a secret, so whoever rewrites the file can compute a
digest that matches the manifest they wrote. What the digest does catch is
corruption, a write that was cut short and a manifest that was changed in
place — which is what a transient fault does.

Format 6 is the format that brought the integrity block, and a package that
says it is format 6 must carry one. A damaged or deliberately broken marker is
refused, not taken for a package of the old format: silently downgrading would
let a one-byte change turn off the check altogether. Packages whose manifest
says format 5 or less are the old ones; they are still read, with a warning
that their manifest was not authenticated.

For the case that nothing inside the file can settle, the host holds the
material:

```bash
# The host signs the package with its secret key.
lunapack sign myapp.appkg --secret-key host.key --output myapp.appkg.sig

# Whoever holds the public key checks the signature.
lunapack verify myapp.appkg --signature myapp.appkg.sig --public-key host.pub
```

The signature is an **Ed25519** one (RFC 8032), so the public key is enough to
check it and the secret key is enough to make it. The same check works with
nothing but a digest, for a channel that publishes one:

```bash
lunapack verify myapp.appkg --expected-sha256 <the digest the host published>
```

A pair of keys serves two purposes, so the public key of a pair holds **both**
of its public keys:

```
lunapack-public-key v1
x25519 751d2616ba1be8341b35f6cf2d73978e2cccecd1decd0f898b421a99618bc35f
ed25519 a8414c851959a5449aad50fe53b9d976028fd3122248cf87331bd0e0a8ea526e
```

The `x25519` line is the key a package is **sealed to**, and the `ed25519` line
is the key a signature is **checked with**. `pack` reads the first and `verify`
reads the second. The two are derived from the same secret with a label of
their own, so the key that opens a package is not the key that signs one, and
a fault in one of them does not hand the other one over. A public key file of
the older form holds the 32 raw bytes of the encryption key alone: it still
seals a package, and it cannot be used to check a signature.

The Ed25519 implementation in this module is checked against vectors that were
produced by an implementation that is not this one, so a signature that is
right here is right against every other implementation of RFC 8032.

What the layers mean for the reader in practice:

- A package that was damaged is **refused**, not taken for a file that is not a
  package. A bundle that cannot be unpacked is not a program without
  arguments.
- A package whose manifest was changed is refused, with the reason named.
- A **sealed** package is refused when the key is wrong, when the manifest was
  changed, and when a key is given for a package that says it is not sealed.
  The key is the claim of the reader that the package is encrypted to them,
  and a package that says the opposite has been changed.
- A path in the manifest that walks out of the destination with `..` is refused
  before anything is written.


### Compression

`--compression-method` picks the codec of the entries:

| Method | What it does |
| --- | --- |
| `none` | store the files as they are |
| `gzip` | gzip every entry |
| `lz4` | LZ4 every entry |
| `auto` | gzip every entry, but keep the raw bytes when gzip would make the entry bigger (the default) |

LZ4 does no entropy coding at all, so it is much faster than gzip while
producing a larger result. That is the trade to make when a package is built
often and unpacked rarely. Measured on an application of 392 files and 332 MB:

| | gzip | LZ4 |
| --- | --- | --- |
| packing | 39 s | **16 s** |
| unpacking | 21 s | **19 s** |
| size of the package | **139 MB** | 175 MB |

The LZ4 implementation lives in this package, because the MoonBit toolchain
ships none. What it produces is a standard `.lz4` frame, so the `lz4` tool
decompresses it, and this package decompresses what that tool produces. The
suite checks the frames against the values the format publishes; it does not
run the `lz4` tool.

#### How the gzip entries are written and read

Two things about the gzip entries are worth stating, because both of them are
about what the tool does **not** do.

**The data that does not compress is not parsed for matches.** The encoder
samples the entry first and stores the data that looks like noise — images,
archives, media — the way it is, instead of looking for matches in bytes that
have none. On the files of this repository and the release binary of it (54
files, 3.5 MB) the packing of the entries takes **288 ms instead of 363 ms**,
for **0.07% more bytes**. The packing of the whole package is about a tenth
faster; the rest of that command is the file system and the checksums.

**An entry is read into a buffer of the size the manifest carries.** The size
of an entry is in the manifest, so the stream is read into a place of exactly
that size instead of into one that grows while it is read. On the same corpus
the reading of the entries takes **19 ms instead of 71 ms** — about four
times less time. The unpacking of the whole package is bound by the file
system, so that gain does not show in the time of the command.

Two guards come with the second one, and both of them are about a claim:

- A **deflate stream cannot grow beyond a known factor**, so a size that the
  stored bytes cannot reach is refused before it becomes an allocation.
- The **length in the gzip trailer** has to be the length that was asked for,
  and the stream has to hold exactly that many bytes. A stream that does not
  is not read.

**The CRC-32 of the gzip stream is not checked on that path.** The entry
carries a MD5 and a SHA-256 of its content, and the unpacker checks both of
them right after the entry is read, so the CRC would be a third check over the
same bytes. The length in the trailer *is* checked, because it is what says
how long the content is. A damaged entry is refused exactly as before — by
the checksum of the entry — and the `gzip_decompress` of the library still
checks the CRC, as any gzip reader does.

#### When a bundle is bigger than a zip

A bundle is the launcher **and** the archive, and the archive is not the
payload: it carries the manifest and the checksum of every entry on top of
the files. Measured on one and the same payload of a CEF desktop application
(already-compressed binaries, 187 MiB of them):

| | size |
| --- | --- |
| a zip, deflate level 9 | 187 MiB |
| a bundle, `--compression-method lz4` | 247 MiB |

Two things make the bundle bigger there. LZ4 does no entropy coding, so on
binaries that are already compressed it gains almost nothing while deflate
still squeezes a few percent out of them; and the launcher is a whole
executable in front of the archive. Both are worth knowing before a release
is compared with a zip of the same payload.

The cheap way to decide is to build both and keep the smaller:

```bash
lunapack pack -i ./app -o app.gzip.appkg --compression-method gzip
lunapack pack -i ./app -o app.lz4.appkg  --compression-method lz4
```

`auto` (the default) gzips every entry and keeps the raw bytes when gzip
would make an entry bigger, which is the right default for a mixed tree; for
a tree of already-compressed files it lands close to `none` either way, and
the size of the bundle is then the size of the payload plus the launcher.

### Encryption

`--encryption-method` seals the entries of a package. There are two methods:

| Method | What it does |
| --- | --- |
| `x25519` | the package is sealed to the owner of a public key; only the owner of the secret key can open it |
| `passphrase` | the package is sealed with a passphrase |

The mechanism is the one of the reference implementation this package follows.
A key is established with the recipient, HKDF-SHA512 turns it into the key of
the package, and every entry is sealed on its own with ChaCha20-Poly1305 under
a key and a nonce that are derived for it. The additional data of an entry
holds its place in the package and its name, so that neither can be changed
without the seal breaking. A check in the manifest tells a wrong key from a
damaged package.

The key exchange is the one part that is different. The reference uses the
sntrup761 KEM, which the toolchain has no counterpart of, so this package uses
X25519 — the curve that the reference itself carries as a part of its own
`sntrup761x25519-sha512` method. An ephemeral key is made for every package, so
the same recipient gets a different shared secret for every package.

```bash
# Make a pair of keys. The public key goes to the machine that seals the
# packages, the secret key to the machine that opens them.
lunapack keygen --public-key recipient.pub --secret-key recipient.key

# Seal a package to the owner of the public key.
lunapack pack -i ./app -o app.appkg \
  --encryption-method x25519 --public-key recipient.pub

# Open it again with the secret key.
lunapack unpack -i app.appkg -o ./out --secret-key recipient.key

# Or with a passphrase.
lunapack pack -i ./app -o app.appkg \
  --encryption-method passphrase --passphrase-file passphrase.txt
lunapack unpack -i app.appkg -o ./out --passphrase-file passphrase.txt
```

The public key of a pair holds both of its public keys, because a pair serves
two purposes: the key a package is sealed to and the key a signature is checked
with. The file is a text, so a person can read what it holds:

```
lunapack-public-key v1
x25519 751d2616ba1be8341b35f6cf2d73978e2cccecd1decd0f898b421a99618bc35f
ed25519 a8414c851959a5449aad50fe53b9d976028fd3122248cf87331bd0e0a8ea526e
```

A secret key that a passphrase protects is the better form: the raw form
leaves the secret key in clear text on disk, and anyone who reads it can open
every package that was ever sealed for it.

```bash
lunapack keygen --public-key recipient.pub --secret-key recipient.key \
  --passphrase-file passphrase.txt
```

The self-extracting bundle finds its key next to itself: the file
`<bundle>.key` for a public key, the file `<bundle>.pass` for a passphrase.
The environment variables `LUNAPACK_SECRET_KEY` and
`LUNAPACK_PASSPHRASE_FILE` name the files instead.

### Install scripts

The script body is stored verbatim inside the manifest together with the
platform it targets. The platform is inferred from the file extension:

| Extension | Target platform |
| --- | --- |
| `.cmd`, `.bat`, `.ps1` | `windows` |
| `.sh` | `posix` (Linux + macOS) |
| anything else | `any` |

At unpack time the script matching the host platform runs; a script for a
different platform is skipped, so one package can safely be unpacked anywhere.
On Windows the script runs through `cmd /c`, on Linux/macOS through `sh`.

The script runs with the destination directory as its working directory and
receives two environment variables:

- `LUNAPACK_DEST` — absolute path of the destination directory
- `LUNAPACK_PHASE` — `pre_install` or `post_install`

Use `--skip-scripts` to unpack without running them.

## Licensing

A package can say what it holds, but it cannot say who is allowed to use it.
That claim has to come from the host. A **license** is a short text the host
signs with Ed25519 and the reader checks with the public key. No server is
contacted, so a machine that never reaches the network can still be checked.

```bash
# The host holds the secret key; the program ships with host.pub.
lunapack license issue --subject "Acme Corp / 2.6" \
  --secret-key host.key --days 30 \
  --features pro,export --serial ACME-001 --output acme.lic

# On the machine that runs the program.
lunapack license verify acme.lic --public-key host.pub
```

```
LICENSE OK
  subject:  Acme Corp / 2.6
  serial:   ACME-001
  features: pro, export
```

The license is a text, like the public key and the detached signature:

```
lunapack-license v1
algorithm ed25519
subject Acme Corp / 2.6
machine *
not-before 0
not-after 1797143394435
features pro,export
serial ACME-001
signature e7d63544d8a929f9f43663...
```

The signature covers **every** line above it, in that order, under a label of
its own. A field that was changed, a field that was added, a license signed
for another purpose and a license made with another key are all refused, and
the refusal names which of them it was:

| Check | What it stops |
| --- | --- |
| Ed25519 over the payload | a license that was edited, or issued by someone else |
| `not-before` / `not-after` | a license used outside the term the host granted |
| `machine` | a license copied to another installation |
| `features` | a program taking a label the license did not grant |

`--machine *` (the default) leaves a license unbound. `--machine <hex>` binds
it to the identifier printed by `lunapack machine-id`, or to one the host
collects itself and passes with `--machine-id`. `--at <ms>` checks at a given
time instead of now, which is how a build tests an expiry without waiting for
it. `--days <n>` and `--not-after <ms>` are the two ways to set a term; a
license with neither is perpetual.

### The honest limits

Two of them are worth stating plainly.

**The machine binding is not a hardware lock.** `local_machine_id` is built
from the host name, the user name, the operating system and the architecture,
because those are what every platform has and what lets the same code compile
for the WebAssembly build. It is stable across starts and it is cheap, and it
is also forgeable: it binds a license to an installation, not to a machine. A
host that needs a stronger binding collects its own identifier — a volume
serial, an SMBIOS UUID — and passes it to `license_verify` or `--machine-id`.
The license only ever holds a digest of one.

**A signature cannot make a program ask.** The library answers whether a
license holds and why, but a program that never calls `license_verify`, or
that ignores the answer, is not licensed in any meaningful sense. There is no
anti-debugging here, no obfuscation and no code protection. What a license
gives you is a check a reader can trust, not a barrier a reader cannot
remove.

## Virtual bundles (Windows x64)

Alongside the packer there is a **separate, Windows-only MoonBit module** in
[`runtime/`](runtime/README.md). It is the engine behind `lunapack bundle
--virtual`: the CLI writes the virtual layer into the v7 manifest, and
`lpvhost.exe` maps the runtime and the program from that same file. No part of
it is compiled into `LunaPack.exe` or the WebAssembly build, and packages made
without `--virtual` keep unpacking exactly as before.

The root module keeps its `native+wasm` shape. The runtime is its own module
because it calls Win32 directly, is a `foreign_library`, and needs
`advapi32.lib` on the linker line — none of which belongs in the
cross-platform CLI or in its Linux and macOS CI jobs.

The layer is a **preview**: its fixtures pass, and the limits of the I/O
layer it rests on ([the runtime's limits](runtime/README.md#limits)) are
the ones to read before a virtual bundle is shipped as a stable release.
`--help` marks the flags of the layer with it.

A virtual bundle is made and run like this:

```powershell
powershell -File scripts\build_runtime_windows.ps1
lunapack bundle -i app.exe -o app-virtual.exe --Files assets `
  --virtual --virtual-root=C:\ --virtual-temp=C:\virt\tmp\ `
  --registry values.json --launcher dist\lpvhost.exe
.\app-virtual.exe
```

The produced file *is* the launcher with an appended archive. It carries
`lpvirt.dll` as a reserved entry, so the runtime that interprets the layer is
verified by the same SHA-256 as every other entry. A plain launcher prints a
refusal instead of unpacking a virtual bundle; `lunapack info` shows the virtual
root, the file count and the registry seed count. The same layer can be edited
from LunaPack Studio's **Virtual** tab: enable the layer, choose `lpvhost.exe`
as the launcher, set the root/temp paths and edit the typed registry seeds as
JSON. The Windows x64 target is a hard boundary: see
[the runtime's limits](runtime/README.md#limits) and the
[toolchain decision](runtime/tests/corpus/X86_DECISION.md).

What it currently does, end to end and in one process:

- an **in-memory filesystem** serves `CreateFileW`, `ReadFile`,
  `GetFileAttributesW`, `GetFileSizeEx`, `FindFirstFileW` and
  `FindNextFileW` from MoonBit maps;
- an **in-memory registry hive** serves `RegOpenKeyExW`,
  `RegQueryValueExW`, `RegSetValueExW` and `RegCloseKey`, so a write to HKLM
  needs no administrator rights and never touches the real registry;
- an **import address table patcher** redirects the Win32, ANSI and ntdll
  entry points listed in the [runtime README](runtime/README.md#exports),
  including `GetProcAddress` so dynamically resolved calls are covered too;
- a **manual PE mapper** maps a consumer DLL from a byte array, so the
  consumer does not have to exist as a file while it runs — headers,
  sections, base relocations, imports and section protections are all done
  in memory;
- **child processes stay inside the layer.** The program's `CreateProcessW`
  is redirected back into the same bundle, the virtual tree travels in a named
  shared section and is imported by the child before it maps its own image, so
  a grandchild follows too. A child the bundle carries is read out of the
  layer; a child that only exists on disk is read from disk and still sees the
  layer. A path that exists in neither is handed to the real API, so an
  ordinary "file not found" still arrives where the caller expects it.

Three limits used to be measured here and are now closed (the assertions were
flipped with them in `scripts/verify_virtual_bundle.ps1`):

- **CRT stdio reaches the layer (L2.7).** `fopen` lives in `msvcrt`/`ucrtbase`,
  which are still system DLLs, but a restricted whitelist now rewrites only
  their file slots and keeps every loader/process slot on the real API. The
  script runs `crt_open.exe`, which opens one virtual file both ways and prints
  `C-open result=OK` next to `win32 result=OK`; the launcher also reports
  `crtmods=2 crtslots=N`.
- **`SearchPathW`/`SearchPathA` are hooked (L2.6).** `cmd.exe` resolves a name
  before starting it; the virtual answer now also fills `lpFilePart` and
  reports the needed length for a short buffer.
- **Canonicalization and expansion are hooked (L2.8).** `GetFullPathNameW`/`A`
  return a virtual path in the form `CreateFileW` accepts, and
  `FindFirstFileExW` enumerates a virtual exact name instead of answering
  `ERROR_PATH_NOT_FOUND` (3). These were the two APIs that kept a child
  `cmd.exe /c type` red after L2.6 and L2.7; the last verifier line is green.
- **A `--virtual` bundle can be signed, and the reader is what makes that
  possible.** The archive footer used to be read from the last 24 bytes of the
  file, and an Authenticode certificate table is appended exactly there, so
  signing a bundle — or appending anything at all — made `lpvhost.exe` answer
  *"this file carries no LunaPack virtual bundle"*. The footer is now found by
  walking backwards from the end to the last self-consistent one, so the bytes
  after it belong to the signer and not to the archive. A signed bundle runs,
  and the signature does not disturb the archive's own checksums.

Anything the runtime does not own falls through to the real Win32 API through
the runtime DLL's own unpatched import, so ordinary files and registry keys
keep working. The only memory it writes outside its own heap is the consumer's
IAT, made temporarily writable with `VirtualProtect` and restored at once.
There is no `CreateRemoteThread`, `VirtualAllocEx`, `WriteProcessMemory` or
`OpenProcess` anywhere in it — that remoteness is exactly what made the
earlier injection experiment unacceptable to security software.

```powershell
powershell -File scripts\build_runtime_windows.ps1 -Consume
```

The script builds `lpvirt.dll` and `lpvhost.exe`, compiles the C fixtures and
runs the demos. `-Consume` deletes the consumer DLL from disk *after* its bytes
are read but *before* they are mapped; the demo still runs and
`GetModuleHandle("payload.dll")` returns NULL. On the development machine this
produced no new quarantine entries in either installed engine — Huorong stayed
at 17, and 360's real-time record did not mention the runtime, the launcher or a
bundle produced from them.

Two of the C fixtures are a different matter, and the difference is recorded
rather than smoothed over: when `ntdll_target.exe` or `com_consumer.exe` is
copied out of `dist\`, 360's QVM heuristic blocks the copy as
`HEUR/QVM202.0.992D.Malware.Gen`, while Huorong leaves both alone and
`mini_target.exe` (built the same way, by the same script) passes both engines.
They are test fixtures and are not shipped, but any copy of them — a backup, an
archive, an upload — can be quarantined on a machine that runs that engine.

Two engines on one machine is still not a guarantee: see
[the runtime's limits](runtime/README.md#limits) before treating any of it as
production code.

The shipping path is asserted by:

```powershell
powershell -File scripts\verify_virtual_bundle.ps1
```

It exercises a CLI-produced bundle, not a C host. The Windows CI job
`virtual-bundle` runs exactly this script on every push, after building the
release CLI and the runtime without `-Consume`. `lpvirt.dll` and `lpvhost.exe`
are both built by CI and attached to releases; the DLL is additionally
embedded, checksummed, in every virtual bundle.

## Running it

### Via `moonx` (published on Mooncakes)

```bash
moonx riantr/LunaPack@latest \
  --input-exe=[input-exe-path] \
  --output-exe=[output-exe-path] \
  --Files=[Pack-Folder]
```

The coordinate names the package that holds the entry point, because the
registry stores the prebuilt WebAssembly module per package. The entry point
lives in the module's own package, so the coordinate is
`riantr/LunaPack@latest` — the module name and the package name are the same
string.

| Flag | Meaning |
| --- | --- |
| `--input-exe` | the application executable to distribute |
| `--output-exe` | the produced single-file bundle |
| `--Files` | folder of files to bundle with it (repeatable; `--files` is the same flag) |

`--input-file` is another name for `--input-exe`, and `--output-file` for
`--output-exe`. A flag that the tool does not know is refused with a message
that names it and the flags that it does know, so a mistyped flag never
turns into a command that quietly does something else. The form a Windows
prompt tends to produce therefore works as written:

```bash
moonx riantr/LunaPack@latest \
  --input-file="x64/Release/App.exe" \
  --output-file="App.exe" \
  --Files="x64/Release"
```

The result is a **self-extracting bundle**: the LunaPack launcher with the
archive appended, exactly the trick a WinRAR or 7-Zip self-extracting archive
uses.

The bundled program runs with the **cache directory as its working
directory**, not the directory the bundle was started from. That is what lets a
program find the files that were packed next to it. A relative path given on
the command line is therefore read relative to the cache directory; pass an
absolute path if the caller's directory is what matters.

### The graphical front end (`--GUI`)

```bash
lunapack --GUI
lunapack --GUI --input-file=./myapp.exe --output-file=./myapp-bundle.exe \
         --Files=./assets --compression-method=lz4 --name=demo --version=1.0.0
```

`--GUI` is a front end of its own, not a flag on a subcommand. It opens
**LunaPack Studio** with the flags above already filled in, so the window is a
review-and-press-Process step rather than a form to start from scratch. The
switch may appear anywhere on the command line. Everything the user typed is
forwarded unchanged, plus `--cli=<this executable>` so the window drives the
same LunaPack.

Studio is looked for in this order:

| Where | Controlled by |
| --- | --- |
| an explicit executable or directory | `LUNAPACK_STUDIO` |
| beside this CLI, or in a sibling `LunaPackGUI/dist/` checkout | - |
| `%LOCALAPPDATA%/LunaPack/Studio/<version>/` (or `$XDG_CACHE_HOME`, `$HOME/.cache`) | `LUNAPACK_STUDIO_HOME` |

If none exists, the CLI downloads `lunapack-studio-<os>-<arch>.zip` from
`https://github.com/riantr/LunaPack/releases/download/v<version>/`, prints a
progress bar on stdout while it streams, extracts it into the versioned cache
and starts it. The cache is versioned so a newer CLI never silently opens an
older window. A mirror or an offline install can set `LUNAPACK_STUDIO_URL` to
any URL (or a `file` served over loopback in a test); a bad archive is refused
with a message naming the reason.

The Windows Studio zip is attached to releases from 0.1.27 onward, with its size
and SHA-256 printed by the `build-studio` job. **0.1.28 is the exception**: the
packaging step failed on the machine that built it (`Access is denied` while it
writes the extracted window files, reproducible, and not the work of either
installed engine — neither logged a detection and both left the tree untouched),
so no zip was produced and the notes say so. Since 0.1.29 the zip is built by
`release.yml` on a clean `windows-latest` runner instead of on a developer
machine; `build-studio` is optional, so if it fails the release still goes out
and the notes name the missing asset. An older release, a mirror without the
asset, or a version mismatch still makes `--GUI` say that it cannot find one
instead of pretending to have downloaded it.

`HTTPS_PROXY`, `HTTP_PROXY` and their lowercase forms are honoured through a
CONNECT tunnel. `NO_PROXY` (including its `*` wildcard) and all loopback hosts
are always contacted directly, so a local mirror is not sent out through a
corporate proxy. The window inherits the CLI's stdout and stderr: the
`@process` APIs that would redirect them are not stable across toolchains,
and a GUI window writes nothing to the console in normal use. A piped
`lunapack --GUI | ...` therefore reaches EOF when the window is closed.

The Wasm / `moonx` build cannot open a window. On that target `--GUI` prints
the asset URL it would have downloaded and exits with an error instead of
pretending to succeed.

### The subcommands

```bash
lunapack pack   -i <input_dir> -o <output.appkg> [options]
lunapack bundle -i <exe> -o <output.exe> [--Files <dir>]... [options]
lunapack unpack -i <package>   -o <dest_dir>    [--skip-scripts]
lunapack verify <package>      [--extracted <dir>] [--remote-url <url>]
lunapack sign   <package>      --secret-key <file> [--output <file>]
lunapack info   <package>
lunapack keygen --public-key <file> --secret-key <file>
lunapack license issue  --subject <text> --secret-key <file> [options]
lunapack license verify <license> --public-key <file>
lunapack machine-id
```

Flags accept both `--flag=value` and `--flag value`.

> With `--remote-url <url>` the URL is the package: the bytes are downloaded
> and verified, so a download that arrived damaged is refused. The positional
> argument is not read in that form.

> **Which flag names does `bundle` actually read?** Only `-i` / `--input` and
> `-o` / `--output`. The `--input-exe`, `--input-file`, `--output-exe` and
> `--output-file` spellings belong to the **no-subcommand** front end used by
> `moonx riantr/LunaPack@latest ...` (and to `--GUI`, which forwards them to
> the window). They are in the known-flag list so they are not reported as
> typos, but `do_bundle` does not consume them: passing them to `bundle`
> produces *"bundle requires -i <input_exe> and -o <output_exe>"*. The
> examples in this file use the form that matches the command they show.

`verify` checks the package itself. `verify <package> --extracted <dir>` also
checks the files that are already in `dir` against the fingerprints of the
package, which is what the self-extracting bundle uses its cache for. The two
checks are separate and both of them have to hold: a package that is damaged
is not made whole by an extracted directory that is intact.

```cmd
lunapack verify myapp.exe --extracted .lunapack\b7e21c9f4d0a8356
```

`verify <package> --signature <file> --public-key <file>` checks the signature
that the host published next to the package, and `verify <package>
--expected-sha256 <digest>` checks the digest the host published. Both are
checked **before** the package is opened, so a package that does not match the
material of the host is never unpacked at all.

`unpack` accepts the same two flags and honours them: a package whose
signature does not hold, or whose digest is not the one that was expected, is
refused before anything is written. A flag that is accepted and then ignored
would be worse than one that is refused, because the user would believe the
package was checked when it was not.

`sign` is the other side of that: it signs a package with the secret key of the
host and writes the signature next to it.

```cmd
lunapack sign myapp.appkg --secret-key host.key --output myapp.appkg.sig
```

The signature file is a text, so a person can read what it says:

```
lunapack-signature v1
algorithm ed25519
package 0f2a...            <- the SHA-256 of the package
manifest 8c41...           <- the SHA-256 of the manifest
signature 3b90...          <- the Ed25519 signature of the two
```

On a cache that is intact:

```
verify: OK (392 files)
verify: OK (392 files in .lunapack/b7e21c9f4d0a8356)
VERIFY OK
```

After a file was changed on the disk:

```
verify: OK (392 files)
verify: md5 mismatch for appsettings.json: expected 86ff00ef... got 3ddcb685...
verify: FAILED (392 files checked)
VERIFY FAILED
```

The bundle checks every file it writes as it extracts it, so the cache is
verified once when it is filled. The check above is for auditing a cache that
has been on the disk for a while.

### As a native binary

```bash
moon build --release
# -> _build/native/release/build/LunaPack.exe   (every platform)
```

The toolchain names the executable after the package, and calls it `LunaPack.exe`
on every platform, Windows included, so the path is the same everywhere.

### Options

| Option | Meaning |
| --- | --- |
| `--input-file <path>` | another name for `--input-exe` in the no-subcommand / `--GUI` form only |
| `--output-file <path>` | another name for `--output-exe` in the no-subcommand / `--GUI` form only |
| `--input <path>` / `-i` | the input of the `bundle`, `pack` and `unpack` subcommands |
| `--output <path>` / `-o` | the output of those subcommands |
| `--name <name>` | package name (default: input dir / exe name) |
| `--version <ver>` | package version (default: `0.1.0`) |
| `--version-file <file>` | read the version from a `moon.mod` style file |
| `--os <os>` | target OS tag (default: detected) |
| `--arch <arch>` | target arch tag (default: detected) |
| `--pre-install <file>` | script executed *before* extraction |
| `--post-install <file>` | script executed *after* extraction |
| `--compression-method <m>` | `none`, `gzip`, `lz4` or `auto` (default: `auto`) |
| `--launcher <file>` | the launcher of the single file (default: this one) |
| `--no-auto-deps` | do not carry the libraries the program needs next to it |
| `--encryption-method <m>` | `x25519` or `passphrase` (default: none) |
| `--public-key <file>` | the public key of the recipient, or of the host that signed the package |
| `--secret-key <file>` | the secret key of the recipient |
| `--passphrase-file <file>` | the file that holds the passphrase |
| `--passphrase <text>` | the passphrase itself (visible in the process list) |
| `--skip-scripts` | unpack without running the install scripts |
| `--extracted <dir>` | with `verify`: also check the files already in `<dir>` |
| `--signature <file>` | with `verify` or `unpack`: the signature the host published |
| `--expected-sha256 <hex>` | with `verify` or `unpack`: the digest the host published |
| `--remote-url <url>` | with `verify`: download the package from `<url>` and verify the bytes that arrived |
| `--checksum-file <file>` | write the SHA-256 checksum of the output to `<file>` |
| `--icon-verify` | read the icon of the bundle back and compare it with the application (Windows) |
| `--output <file>` | with `sign`: where the signature is written |

### A worked example

```bash
# Bundle an application and its resources into one self-extracting file.
lunapack --input-exe=./build/myapp \
         --output-exe=./dist/myapp \
         --Files=./build

# Or produce a plain archive instead.
lunapack pack -i ./myapp -o myapp.appkg \
  --name myapp --version 1.4.0 \
  --pre-install setup.sh --post-install setup.sh

lunapack verify  myapp.appkg
lunapack unpack  -i myapp.appkg -o /opt/myapp
```

Packing prints the MD5 fingerprint of every file it scans, and the fingerprint
of the file it produces:

```
  md5  6f5902ac237024bdd0c176cb93063dc4  a.txt
  md5  3db2050fcf84bb631dcae417d3db518c  sub/b.txt
scanned 2 files
packed 2 files -> myapp.appkg
output md5  63da650c906fe3ab1446b121a4edd4ca  myapp.appkg
```

The fingerprint of the produced file changes from run to run, because the
manifest records the time of creation.

Unpacking reads every extracted file back and checks its fingerprint against
the one that went into the package, so a file that changed on the way to the
disk is reported:

```
unpacked 2 files -> /opt/myapp
  md5  6f5902ac237024bdd0c176cb93063dc4  a.txt
  md5  3db2050fcf84bb631dcae417d3db518c  sub/b.txt
verified 2 files, 0 mismatches
```

MD5 is not collision resistant, so it is only the fingerprint that can be
compared with what the platform tooling shows; the integrity of the package
rests on the SHA-256 checksum of every entry.

On Windows, with the paths of a real .NET application:

```cmd
lunapack ^
  --input-exe="D:/src/App/bin/Release/net10.0-windows/App.exe" ^
  --output-exe="D:/dist/App.exe" ^
  --Files="D:/src/App/bin/Release/net10.0-windows"
```

The contents of a single `--Files` directory are stored at the root of the
archive next to the main program, so the extracted application is directly
runnable. With several `--Files` directories each one gets a subdirectory
named after it. The main program is never stored twice, even when it also
lives inside the `--Files` folder.

## Verification

`moon fmt --check`, the two `moon check` targets, `moon test --target native`
and the two release builds are the baseline, and `bash scripts/test_linux.sh`
is the end-to-end suite on top of it. The Windows runtime has its own build
script and assertion scripts; the virtual-bundle one is part of the shipping
path, not a research demo.

| Gate | What it checks |
|---|---|
| `moon fmt --check` | that the source is formatted the way the toolchain formats it |
| `moon check --target native` / `--target wasm` | that the module type-checks on both backends it claims |
| `moon test --target native` | the format, the compression, the encryption, the primitives |
| `moon build --release --target native` / `--target wasm` | that the binary and the WebAssembly module are produced |
| `moon info` + `git diff --exit-code -- '*.mbti'` | that the published interface is not stale |
| `bash scripts/test_linux.sh` | the round trip the unit tests do not cover |
| `powershell -File scripts\verify_virtual_bundle.ps1` | the CLI-produced v7 bundle: virtual layer, embedded runtime, mapped program, checksum refusal, `--no-virtual`, a signed copy and an appended signature that must not hide the archive, zero disk, and no new detection by either AV engine installed |
| `powershell -File scripts\verify_static_analysis.ps1` | that `moonbit_static_analysis` still reports zero actionable findings and that neither analyzer's counts rose past the recorded baseline |

Measured on this machine (Windows, `moon 0.1.20261119`): `moon test --target
native` reports **213 tests, 213 passed, 0 failed**, and `--target wasm`
reports the same. The runtime module reports **50 tests, 50 passed, 0 failed**
(L2.6/L2.7 added three and L2.8 one more).

One of those tests needs a POSIX `sh`, because it exercises the POSIX branch of
the install-script runner on a Windows host. Without a shell on `PATH` it
cannot run, and before 0.1.6 it failed with the runtime's *"The system cannot
find the file specified."* — a message that names no file and reads like a
defect. The error now names the interpreter that was missing. A host with Git
for Windows' `sh` (or Cygwin's) on `PATH` runs the whole suite.

The two tests that cover the error itself name an interpreter that cannot
exist on any host, so they are the same everywhere: they check that the error
names the interpreter, and that the temporary script file is removed again when
the interpreter could not be started.

CI runs on Linux, macOS and Windows, and the Windows runner has Git for
Windows, whose `sh` is on `PATH`, so the whole suite runs there. The macOS
leg is optional — a run that lands while no runner of that kind is free is
cancelled without failing the run — so a green run is not a claim that the
macOS leg was scheduled. The gap was a developer machine without a POSIX
shell, not the code.

The end-to-end suite needs a real POSIX host, because it runs the install
scripts and checks the permission bits, so CI runs it on the Linux runner. It
has **19 sections**: the environment, the build, the unit tests, the fixture,
packing, the manifest, the checksums, the unpack, the content integrity, the
executable bit, compression, the bundle, the MD5 fingerprints, the LZ4 codec,
the encryption, the corruption detection, the integrity of the manifest, the
signature of the host and `--skip-scripts`. It compares the bundled
executable with the original byte for byte.

The unit tests cover the LZ4 implementation as well: the round trip for every
shape of payload — empty, short, repetitive, random, a sentence, a sentence
with other periods, and one that crosses the block boundary — the magic number
of the frame, and the xxHash of the frame header against the value the
reference implementation produces.

There is **no test that runs the `lz4` tool**: the frames are compared against
the values the format publishes, not against the tool. That is a gap, not a
claim of coverage, and it is named here rather than left implied.

The suite leaves **no scratch behind**: every test that needs a folder of its
own takes it away again when the test is over. That is not a detail of the
hygiene of a test suite, it is the difference between a machine that holds a
few hundred folders and one that holds tens of thousands of them: a run of
the suite makes a few hundred, and a machine that has run it a few hundred
times would otherwise carry a million of them.

The tests of the encryption check every primitive against the vector that its
standard publishes — FIPS 180-4 for SHA-512, RFC 4231 for HMAC, RFC 5869 for
HKDF, RFC 8439 for ChaCha20-Poly1305, RFC 7748 for X25519 and RFC 8032 for
Ed25519 — and the derivation against the reference implementation itself: the
master key, the key and the nonce of a record, the check of the key and the
sealed record are compared byte for byte with the values that the reference
produces.

### Every guard was taken out once

A test that passes because the guard is not there says nothing, so every
guard of the integrity stack was **removed from the code once** and the suite
was run again. The test that covers the guard has to go red, for that reason
alone, or the guard is not covered by a test at all.

| Guard that was removed | The test that went red |
|---|---|
| the SHA-256 of the manifest | a package whose manifest was changed is refused |
| the MAC of the manifest | a sealed package whose manifest was changed is refused |
| the check of the cache | the cache is only used again when it holds what the package carries |
| the check of the program | the program of a bundle is checked before it is started |
| the refusal of a damaged package | a damaged package is not taken for a file that is not a package |
| the write in one piece | a pack that fails leaves the target alone |
| the comparison of the two checksums | a checksum that is not the same twice is refused |
| the check of the signature | a signature does not hold for another public key |
| the check of the paths | a path that walks out of the destination is refused |
| the signing key of a pair | the signing key of a pair checks a signature made with it |
| the separation of the two roles | the two roles of a pair are separated |
| the cleanup of the archive of a refused bundle | a refused bundle leaves nothing behind |
| the warning that tells the two kinds of bundle apart | the two kinds of bundle are told apart |
| the read-back of the cache after it arrives | a cache that does not hold the payload is not handed out |
| the ownership of the console | the console of the terminal is not taken away |
| the clamp of the bar | the progress bar tells the truth about what is left |
| the answer of the console | only a key press answers a question |
| the second spelling of the folder flag | the folder flag is read under both spellings |
| the platform flag | the platform flag is a flag the tool knows |
| the report of the check of a cache that is used again | the files of a cache that is used again are counted one by one |
| the folder of the cache of a bundle that cannot be written next to it | the cache of a bundle that cannot be written next to it is found again |
| the import table of the program | the import table of a PE image names the libraries it imports |
| the delay-load directory of the program | the libraries that are loaded later are named as well |
| the rule of the API sets | the name of an API set is not a library of the program |
| the rule of the libraries of the system | the name of a library of the system is not a library of the program |
| the rule "only the libraries next to the program" | a library that is not next to the program is not carried |
| the libraries of a library | the libraries of a library are found as well |
| the case of the name of a file | a library is found whatever the case of the file is |
| the libraries in the bundle | the libraries next to the program are carried in the bundle |
| the place of the libraries in the bundle | the libraries next to the program are carried in the bundle |
| the flag `--no-auto-deps` | the flag --no-auto-deps leaves the libraries out |
| the flag `--no-auto-deps` among the known flags | the flag --no-auto-deps is a flag the tool knows |
| the rule "a file is carried once" | a library that the caller named is not carried twice |
| the rule "a folder is not a library" | a folder named like a library is not carried |
| the limit of the name of a library | the name of a library that is not closed is cut off |
| the refusal of a folder without a path | a folder without a path is refused with a clear message |
| the refusal of a folder to pack without a path | a folder without a path is refused with a clear message |
| the check of the path of `--Files` | the path of --Files is checked |
| the removal of the scratch of a test | a folder of scratch is taken away again |
| the removal of the scratch of a package | the scratch of a package is taken away again |
| the removal of the scratch of a whitebox test | a folder of scratch of a whitebox test is taken away again |
| the fast path of the gzip entries | the data that looks like noise is stored instead of being parsed for matches |
| the bound on the size of a gzip entry | the size of a gzip entry is bounded by what the stored bytes can grow into |
| the check of the header of a gzip entry | a stream that is not a gzip stream is refused |
| the check of the length in the trailer | a gzip entry whose length in the trailer does not hold is refused |
| the check of the size the stream decodes to | a gzip entry that does not decode to the size it claims is refused |

The battery that does this is `scripts/mutation_battery.ps1`. It restores the
file it changed, so a run leaves the tree exactly as it was.

One of the two guards of the *sealed* manifest needed a second look, and the
reason is worth stating because it is the whole point of the design: a test
that changes the manifest of a sealed package is caught by the **digest**
first, so it proves nothing about the MAC. The test that covers the MAC
therefore changes the manifest *and* recomputes the digest, which is exactly
what an attacker who holds the file can do — and the MAC still catches it,
because the MAC is keyed with the key of the package and the key is not in
the package.

The guards `the signing key of a pair` and `the separation of the two roles`
are there because of a defect the Linux end-to-end suite found in 0.1.8 and
the unit tests had not: `keygen`
wrote the **encryption** public key, and the signature was checked against it,
so a signature made with the secret key of the pair never held. The public key
file holds both public keys now, and the chain that the command line walks —
make a pair, sign a package, check the signature — is held by a unit test, so
it no longer depends on a host with a POSIX shell to be checked.


## What this is not

- The exit code of a command says whether it worked: `0` when it did, `1`
  when it did not. The status is on stdout as well (`VERIFY OK` /
  `VERIFY FAILED` / `error: ...`), so a script that reads the output still
  works. A single-file bundle reports the exit code of the program it
  carries, exactly.
- UNIX permission bits cannot be set on Windows, so they are only applied on
  POSIX hosts.
- The checksum is computed over the original content; `verify` therefore has
  to decompress every entry.
- The fingerprint of the produced file is computed while it is written, so the
  file is never read back for that. The launcher stub is the one exception: it
  is hashed after the icon was written into it, because writing the icon
  changes its bytes.
- The big integers of the core are not constant time, so the X25519 of this
  package is not either. The control flow of the ladder does not depend on the
  secret, but the time of the arithmetic does. For the use here — a key
  exchange on the machine that holds the secret key — that is not the threat,
  but it is a reason to look elsewhere when it is.
- The encryption protects the content of the entries. The names of the entries
  and their sizes are in the manifest, which is not encrypted.
- The launcher stub is the LunaPack executable of the machine that built the
  bundle, so a bundle runs on the platform it was created on. Under `moonx`
  (Wasm) no native stub exists, so the bundle falls back to carrying the
  payload inside the application executable — such a bundle holds the data but
  does not extract itself.
- The extraction cache lives next to the bundle (`.lunapack/<hash>/`). When
  that folder cannot be written, the cache of the user is used instead
  (`%LOCALAPPDATA%/LunaPack/cache/<hash>/`, or `$XDG_CACHE_HOME`, `$HOME/.cache`,
  or `LUNAPACK_CACHE_HOME`). That place is the same on every start, so the
  payload is unpacked once there as well; only when none of them can be written
  to does the temporary folder of the system take the payload, and that folder
  is then used for that one start only.
- Copying the icon is Windows only, because an icon is a Windows resource.
- Bundling writes the archive to a temporary file next to the output, so there
  must be enough free disk space for it.
- The package is built on `moonbitlang/core/async`, which the toolchain ships
  as an experimental package. The MoonBit developers have confirmed that the
  stable releases will use it, so the package follows the toolchain rather
  than pinning an older release of the runtime.

## Quick Start

Add the module:

```sh
moon add riantr/LunaPack
```

Bundle an application and the files it needs into one self-extracting file:

```sh
lunapack bundle -i ./build/myapp -o ./dist/myapp --Files ./build
./dist/myapp --version
```

Or review the same job in a window. Studio is part of this release and is
downloaded on first use:

```sh
lunapack --GUI --input-file=./build/myapp --output-file=./dist/myapp --Files=./build
```

Or produce a plain archive and take it apart again:

```sh
lunapack pack   -i ./myapp -o myapp.appkg
lunapack verify myapp.appkg
lunapack unpack -i myapp.appkg -o /opt/myapp
```

From this repository:

```sh
moon test                                  # 213 tests
moon build --release --target native       # the binary
moon build --release --target wasm         # the WebAssembly module
```

## Example

```moonbit nocheck
///|
async fn main {
  // A plain archive: a directory, compressed per entry, checksummed per entry.
  let opts = @lp.new_pack_options(
    "myapp", // the name of the package
    "1.4.0", // the version of the package
    "linux", // the os tag
    "x86_64", // the arch tag
    None, // the pre-install script
    None, // the post-install script
    "auto", // the compression
  )
  @lp.pack("./myapp", "myapp.appkg", opts)

  // The same application as a single self-extracting file. The launcher is the
  // running program itself, and the main program is recorded by the bundle.
  @lp.bundle("./build/myapp", "./dist/myapp", ["./build"], opts, "")

  // Read the manifest back, and check the package.
  let m = @lp.read_package_manifest("myapp.appkg")
  let ok = @lp.verify("myapp.appkg", None)
  @lp.unpack("myapp.appkg", "/opt/myapp", true, None)
}
```

The archive is found from the tail of the file, so the same three calls work
on a bundle as on a plain package:

```moonbit nocheck
///|
async fn main {
  match @lp.probe_archive("./dist/myapp") {
    Some((offset, manifest)) => {
      println("the archive starts at " + offset.to_string())
      println("it holds " + manifest.entries.length().to_string() + " entries")
    }
    None => println("this file carries no LunaPack archive")
  }
}
```

An encrypted package carries its own key material in the manifest, and the key
is recovered from the secret key file or from the passphrase:

```moonbit nocheck
///|
async fn main {
  let m = @lp.read_package_manifest("secret.appkg")
  match m.encryption {
    Some(info) => {
      let key = @lp.recover_encryption(info, "recipient.key", "")
      @lp.unpack("secret.appkg", "./out", true, Some(key))
    }
    None => ()
  }
}
```

## Gates and drift detectors

`moon fmt --check`, the two `moon check` targets, `moon test --target native`
and `moon build --release` are the baseline. Each of them catches a specific
drift, because a green suite says nothing about a claim written in prose:

| Gate | Catches |
|---|---|
| `moon fmt --check` | a source file that is not formatted the way the toolchain formats it — a diff the next contributor would have to make |
| `moon check --target native` / `--target wasm` | a package that does not type-check on one of the two backends it claims to support |
| `moon test --target native` | a change in the format, the compression, the encryption or one of the primitives — every one of them is checked against a vector or against the reference implementation |
| `moon info` + `git diff --exit-code -- '*.mbti'` | a published interface that is stale: a symbol changed and the `.mbti` was not regenerated |
| `bash scripts/test_linux.sh` | a round trip the unit tests do not cover — the install scripts, the permission bits, the corruption detection, the bundle as a byte-identical round trip |
| `powershell -File scripts\verify_virtual_bundle.ps1` | a virtual bundle that silently starts unpacking, loses its runtime entry, accepts damaged bytes, or writes a payload to disk — and, where an engine is installed, a bundle that starts getting detected |
| `powershell -File scripts\verify_static_analysis.ps1` | a new actionable finding, or any count that grew past `scripts/static_analysis_baseline.json`; the baseline records which analyzer build produced it, because the same module reports different numbers under different analyzer builds |
| the tag check of the release workflow | a tag that disagrees with the version in `moon.mod`, which would publish a module that is not the tree it was cut from |

The Windows runtime scripts are separate drift detectors, each named for the
mechanism it gates; `verify_virtual_bundle.ps1` is the one that covers the
shipping path. The numbers in this file come from running these gates by hand.
A gate that only runs when someone remembers it is a gate that drifts, and that
gap is worth closing rather than papering over.

**Which of them CI runs.** The CI workflow (`.github/workflows/ci.yml`) now
has **eight jobs**. The three-platform `test` matrix runs `moon check --target
native`, `moon test --target native`, both release builds and
`bash scripts/test_linux.sh` on Linux; `verify` runs `moon fmt --check` and the
`moon info` diff. Four Windows jobs cover the runtime: `runtime-windows`
builds `lpvirt.dll` and runs every harness with `-Consume`; `virtual-bundle`
builds the release CLI plus the runtime and runs
`scripts/verify_virtual_bundle.ps1`, the leg that asserts the shipping path;
`runtime-verifiers` runs seven scripts in a deliberate order
(`child_follow`, `pe_features`, `fallback_chain`, `ntdll_spike`,
`com_activation`, `thin_launcher`, `static_analysis`); and `zero-disk-verifier`
uses its own build because it shares and deletes the same `payload.dll` fixture
as `fallback_chain`. All nine `scripts/verify_*.ps1` gates therefore run in CI;
run `45970403038` was green end to end. The verifier's AV comparisons still
report **skipped** on a runner, because there is no engine to compare against;
that retest stays manual, and on a machine with both engines installed it
compares two of them independently. The `moon check --target wasm` and the
`moon test` on the Wasm backend are **not** in CI: they are listed here because
they were run by hand, not because CI depends on them.

## Used By

- `cli.mbt` — the command line of this module, the front end over the library
  that lives in the same package.
- `integrity.mbt` — the integrity block: the digest and the MAC of the
  manifest, and the checksums that are computed twice.
- `ed25519.mbt` — the signature that the host publishes next to a package.
- `signature.mbt` — the signature file and the checks of the host material.
- `scripts/test_linux.sh` — the end-to-end suite, which drives the binary that
  the module builds.
- `scripts/mutation_battery.ps1` — the development tool that takes every guard
  out of the code once and checks that the test covering it goes red.

Outside this repository: **none that the registry knows about.** The registry
lists **0 dependents** for `riantr/LunaPack`, and nothing is claimed here that
cannot be named.

## Attribution

- License: MIT (see `LICENSE`).
- The mechanism of the encryption and the shape of the container follow the
  reference implementation this package follows. Every primitive it needs is
  implemented in this package, because the MoonBit toolchain ships none of
  them, and each one is checked against the vector that its standard
  publishes.
- The LZ4 codec is an implementation of the format, not a port of a library:
  what it produces is a standard `.lz4` frame, and the test suite checks the
  frames against the values the format publishes.
- The Ed25519 signature is an implementation of RFC 8032, not a port of a
  library. It is checked against vectors that another implementation produced,
  so a signature that is right here is right against every other
  implementation of the standard.

