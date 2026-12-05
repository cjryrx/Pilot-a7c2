# Pre-capture for the A7C II 2.01 Pilot Fork

Release `pcap-v0.1.0-a7c2-2.01` publishes the exact tested `PCAP.so`.
On 2026-12-05, one user confirmed success with the coordinated AP/CP base
and a separately installed resident auto-on fix. The module alone only
installs hooks; it does not enable the native pre-capture preference.
The public framework build does not include that module-specific resident fix.
See [release requirements and verification scope](RELEASE.zh-CN.md).
Historical build reports below retain their original unverified status; they
are not rewritten as hardware test evidence.

This ABI 2 module adapts cjryrx's pre-capture implementation to the coordinated
Pilot Fork base. In photo mode it buffers while the shutter is half pressed,
saves on full press and cancels on release. AF-ON does not start buffering.
The inherited effective window is at most 800 ms; arbitrary seconds are not
supported, and uncompressed RAW coverage depends on available buffers.
Movie and S&Q pre-capture are not supported.

Original author: **cjryrx**, <https://github.com/cjryrx/a7c2-precapture>, commit
`7c16e4911963209ff84f57e94744c059d19d2891`. This adaptation retains the original
research-only, noncommercial license, attribution, risk notices and disclaimer.
Read `LICENSE.precapture.txt`, `THIRD_PARTY_NOTICES.upstream.md` and `NOTICES.txt`.
The changes do not imply the original author's endorsement.

## Build from explicit local components

Requirements: Python 3.10+, `requirements-build.txt`, Zig **0.14.1**, this
Fork's `patch/pilot.h` / `pilot_model.h`, and a local a7c2-precapture checkout
whose recipe and assembly/linker sources match `upstream-lock.json`.
For this module `--tools-source` means **cjryrx/a7c2-precapture**, not the
a7c2-tools repository used by the sibling FL23/shutter builders.

| Input | Required SHA-256 |
| --- | --- |
| `--ap appFw.so` | `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b` |
| `--cp CPAPP-B.BIN` | `f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428` |

From the Pilot repository root on Linux:

```sh
python3 -m pip install -r modules/pilot_precapture/requirements-build.txt
bash modules/pilot_precapture/build.sh \
  --ap /private/2.01/appFw.so --cp /private/2.01/CPAPP-B.BIN \
  --tools-source /repos/a7c2-precapture --zig /opt/zig-0.14.1/zig
```

On Windows, use `py modules/pilot_precapture/build.py` with Windows paths for
the input/source arguments, and add `--wsl-distro <name> --wsl-user <user>`.
`--zig` then specifies the Linux executable inside that distribution. Native
Windows Zig is supported without WSL arguments. Commands are argument lists;
the builder does not run a shell command string or access a device.

Default output is this module's ignored `build/` directory; `--out` can select
an external local output directory. The builder rejects an output overlapping
its source or input directories. Original AP/CP files and the donor checkout
are never modified. It does not read or create a BODYDATA container.

`recipe-coordinates.json` contains addresses only: it connects the pinned
upstream recipe's container coordinates to the explicit AP/CP components.
The builder validates each original-byte digest and reads preimages from those
components. `build/private/` holds generated preimage tables, relocated sources,
assembly payloads and test fixtures; **none belong in Git or a source release**.
The public source directory contains no generated firmware byte table or whole
input component. `build.json` binds source, SDK, compiler and artifact hashes.

Optional `--verify-host` builds and loads an x86_64 Windows/Linux test variant
against memory-backed Pilot API callbacks. Optional `--verify-native` executes
the relocated Thumb/AArch64 payloads with Unicorn and declared native-call stubs;
install `requirements-test.txt` for that option. Neither uses a camera or QEMU.
Standalone tests accept `--build <output-directory>`.

## Pilot package and configuration

The local ZIP uses the original Pilot layout:

```text
pilot/modules.txt
pilot/PCAP.so
pilot/modules/PCAP/config.txt
source/...
SHA256SUMS
```

Merge its manifest entry with other modules instead of replacing their manifest:

```json
{"modules":["PCAP.so"]}
```

`config.txt` accepts exactly one `mode` field. Missing configuration and the
shipped configuration both select `audit`; unknown/duplicate keys are rejected.

The on-card module stem is **PCAP**. Every component of the runtime paths uses
8.3 names: `/pilot/PCAP.so`, `/pilot/modules/PCAP/config.txt`, and the generated
`/pilot/modules/PCAP/state.txt`. The source directory remains
`modules/pilot_precapture`. The earlier long on-card name is retired because
the A7C II Fsys did not resolve long filenames in the upstream camera test;
see `../pilot_canvas/A7C2_FEASIBILITY.md`. Copy only the ZIP's `pilot/` tree to
the card; its `source/` tree and `SHA256SUMS` are host-side research materials.

| Mode | Behaviour |
| --- | --- |
| `audit` | Check firmware/dependencies/idle state; no AP/CP feature writes |
| `apply` | Initialize private state, install RAM payloads and publish hooks |
| `off` | Skip this init; does not uninstall already published hooks |

Each mode may write its status/log through Pilot's module file API. The
`config.apply.txt` example remains outside the ready-to-copy `pilot/` tree, so
the generated ZIP always defaults to audit. `AUDIT_PASS` is not a pre-capture
functionality result. Configuration changes require restarting the process;
there is no live action, hot unload or guaranteed warm-boot reinitialization.

## Required coordinated base

This module requires the reviewed Fork base, not an unmodified upstream Pilot:

- AP bridge reservation `0x51A7300..0x51A7578`, exclusive to this module.
  The first RX LOAD file/memory size must be exactly `0x51A7714`; the final
  adjacent FL23 reservation is `0x51A7580..0x51A7714`. The next original file
  segment starts at `0x51A7718`. Three AP branches are reassembled for the new
  bridge address, avoiding Pilot's bootstrap at `0x51A6D00..0x51A7200`.
- CP private page `0x1B86000..0x1B87000`; used state ends at `0x1B86FE8`.
  Context occupies 64 B, 500 tokens occupy 4000 B, paired state occupies 8 B.
  The module explicitly clears and reads back its 4072 B because original CRT
  zeroing ends earlier. It no longer overlaps FL23's Gamma range.
- CP initialized size at file `0x20140` is `0x142AA0`; runtime size at
  `0x2014C` is `0x97D000`. The original code size `0x20128` remains unchanged.
  The module verifies these dependencies; it never patches startup headers.
- The Fork's checked AP aligned stores and CP v4 transport/handler, including
  `DATA_END=0x1B87000`. Original preimages and sampled idle state must match.

The CP payload windows remain within the donor's `0xC2F480..0xC2FF28` area.
Pilot's handler/status region ends at `0xC64240` and is not overwritten.
The shared UIPC route uses distinct commands: pre-capture command 5 with
`0x4172/0x4173`; Pilot patch command `0x7E`. Public peer reservations are checked
for address overlap at build time. This does not prove semantic compatibility
of simultaneous imaging operations.

## Lifecycle and remaining acceptance

`apply` initializes state and unreachable payloads before publishing CP hooks,
ready, AP entry branches and finally menu/capability changes. Every write is
read back. Before AP publication, a limited rollback is attempted only if the
sampled idle checks still pass. A partial/uncertain write or AP publication
failure retains executable storage and records `RESTART_REQUIRED`; it does not
erase code that might be in use. A sampled idle value is not a cross-core lock.

Inherited behaviour is unchanged: the setting bridge does not independently
wait for a CP ACK, and an unsuccessful exit-still close path can invoke native
error/abort handling. The runtime C was migrated byte-for-byte, with provenance
and allocated-section equivalence recorded beside the source. Host API and
native payload tests validate specific local paths, not camera operation.
The short-name packaging update leaves the runtime C and ELF SONAME unchanged;
the SONAME is an ELF identity string, not a path passed to Fsys. The module has
no DT_NEEDED dependency using that name. Its package validation binds the actual
rebuilt ELF, manifest, default configuration and current source hashes.

Physical loading, half/full press, cancellation, repeated captures, JPEG/RAW,
AF-ON, photo/movie/S&Q transitions, FL23 coexistence, cold boot and sleep/wake
still need device acceptance. No automatic WBI invalidation or no-card return
to original firmware is claimed. No firmware, settings or calibration file is
written by this module; installed RAM hooks remain for the process lifetime.
This ZIP does not install the coordinated base firmware. The previously built
v1 BODYDATA container failed the original RSA signature check and must not be
described as directly installable through the stock SD updater.

本轮不涉及相机的任何网络功能。
