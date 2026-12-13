# nkey-firmware

Open-source USB hardware security key and local credential store firmware designed for **RP2350** microcontrollers, featuring physical button confirmation for password entry and SSH authorization.

* **Project Website & Demo:** [https://brucencnp.com/nkey/](https://brucencnp.com/nkey/)
* **Project Status:** Early prototype / pre-release preview. Firmware and companion host applications are under active development and not yet generally released.

## Origin & Non-Standard Authorization Behavior

This repository is adapted/forked from [pico-fido](https://github.com/polhenarejos/pico-fido) by Pol Henarejos (based on upstream commit `99337e1204348921452a3ce6613e8e17617d4c7d`). The vendored `pico-keys-sdk/` snapshot (based on commit `d8fce97ca761eb763869c77cc4d3b6fd0be1caf5`) is included directly inside this repository rather than managed as a nested Git submodule.

### Physical Button Authorization (Deviates from FIDO Standards)

* **Button-only authorization:** All user presence and authorization checks in this firmware are replaced by physical button confirmation rather than standard FIDO PIN/biometric/protocol-mandated user verification flows.
* **Non-standard FIDO behavior:** Because authorization relies on physical button presses instead of strict FIDO/CTAP specification flows, behavior may deviate from standard FIDO authenticators and strict compliance expectations.
* **Custom workflows:** Designed to pair with the `nkey` host tooling and custom commands/storage layout implemented in this fork (runtime business via Vendor HID).

### Resident key migration (Deviates from FIDO NON_EXPORTABLE)

* `SSH_CREATE` (`0x1201`) writes that same kind of resident record (`rpId` `ssh:`), including the signing private key. `0x1202` through `0x1204` read it. Username, host, and alias stay in the index store.
* The private Vendor HID commands `RECORD_EXPORT` (`0x0106`) and `RECORD_IMPORT` (`0x0105`) can copy an SSH resident credential, including its signing private key, onto another board.
* That path is outside standard CTAP. FIDO marks resident credential material `NON_EXPORTABLE`; this product breaks that boundary on purpose so a replacement board can keep the same SSH public key.
* Standard CTAP makeCredential / getAssertion flows are unchanged and still do not return private keys.

## Hardware

* **Target platform:** Raspberry Pi **RP2350** (`PICO_BOARD=pico2`, 2 MB flash, 520 KB RAM).
* **Reference / validation board:** Currently developed and verified on **Waveshare RP2350-Zero-CM**, with default button and RGB LED GPIO mappings following that hardware layout.
* **Other RP2350 / RP2040 / display variants:** Additional board configurations or display/touch variants (such as Waveshare RP2350 touch-LCD boards or RP2040 targets) depend on board/build configuration and are not all guaranteed identical to the default `pico2` build.

## License

Licensed under the **GNU Affero General Public License v3.0** (`AGPL-3.0`). See [LICENSE](LICENSE). Vendored code in `pico-keys-sdk/` remains subject to its own license terms and original copyright notices.

## Repository Layout

| Path | Role |
| --- | --- |
| `src/fido/` | FIDO / authenticator and credential store firmware sources |
| `pico-keys-sdk/` | Vendored USB, storage, crypto, and board support SDK |
| `cmake/` | CMake helpers for build patch and firmware naming |
| `scripts/` | Windows Vendor HID debug CLI (`nkey_mgr.py`); see USB Debug Scripts |
| `tests/` | Firmware tests |
| `workflows/` | CI workflow snippets |
| `CMakeLists.txt` | Top-level CMake build configuration |
| `pico_sdk_import.cmake` | Pico SDK CMake integration helper |

## Build

Build on WSL2 (such as Ubuntu 24.04) or a Linux host directly inside this repository checkout. Keep `PICO_SDK_PATH` on the Linux filesystem (for example `$HOME/pico-sdk`) with RP2350 (`PICO_BOARD=pico2`) support and an Arm GNU toolchain v13 or newer.

On first configure, CMake/SDK pulls dependencies such as Mbed TLS and TinyCBOR into `pico-keys-sdk/third-party/` (ignored by Git).

```sh
export PICO_SDK_PATH="$HOME/pico-sdk"
cmake -G Ninja -S . -B build -DPICO_BOARD=pico2 -DENABLE_EDDSA=ON
ninja -C build
```

## USB Debug Scripts

Python helpers that talk to a running nkey board over the custom Vendor HID
interface (usage page `0xFF00`, 64-byte reports). They use the Win32 HID API
and `bcrypt.dll` only: no third-party packages, and no tools outside this
firmware tree.

Plug in the board, then run them from the firmware repository root.

```sh
python scripts/nkey_mgr.py --help
python scripts/nkey_mgr.py list
python scripts/nkey_mgr.py list passwd
python scripts/nkey_mgr.py list ssh
python scripts/nkey_mgr.py add passwd 'secret' github work
python scripts/nkey_mgr.py add ssh root@192.168.1.1 mybox
python scripts/nkey_mgr.py del <record_id_hex>
python scripts/nkey_mgr.py phy show
python scripts/nkey_mgr.py phy write --led-gpio 16 --brightness 128 --led-order grb
```

`list` reads the credential index. `list passwd` and `list ssh` read those
stores. `add` and `del` update the store and the matching index row. `phy write`
reads the PHY record, replaces only the tags you pass, and writes the whole
record back.

`add`, `del`, and `phy write` wait for the button (the script prints
`press the button`). A second business command issued within the firmware's
short batch window does not ask again. `add passwd` opens the encrypted
Vendor HID channel first; the password itself is sent only inside that channel.

`add ssh root@192.168.1.1 mybox` stores user `root`, host `192.168.1.1`, and
label `mybox`. The resident key's relying party on the wire is the fixed
`ssh:` value the firmware accepts.

`del` takes the 64-hex record id printed by `list`.

Offline checks, with no board:

```sh
python scripts/nkey_mgr.py --self-test
```
