# USB debug scripts

Credential and PHY tooling that used PC/SC + custom passwd/index/rescue APDUs
has been **retired**. Those applets / INS are no longer dispatched on current
firmware; runtime business goes through **Vendor HID** (`custom_vendor_hid`).

Use the monorepo companion CLI instead (from the parent `nkey` checkout):

```sh
cargo run -p nkey-core --bin nkey-mgr -- --help
cargo run -p nkey-core --bin nkey-mgr -- list
cargo run -p nkey-core --bin nkey-mgr -- list passwd
cargo run -p nkey-core --bin nkey-mgr -- list ssh
cargo run -p nkey-core --bin nkey-mgr -- add passwd 'secret' github work
cargo run -p nkey-core --bin nkey-mgr -- add ssh root@192.168.1.1 mybox
cargo run -p nkey-core --bin nkey-mgr -- del <record_id_hex>
cargo run -p nkey-core --bin nkey-mgr -- phy show
cargo run -p nkey-core --bin nkey-mgr -- phy write --led-gpio 16 --brightness 128 --led-order grb
```

`nkey-mgr` talks Vendor HID for index / password / maintenance / PHY, and keeps
standard FIDO CTAP (PC/SC) only for SSH resident credentials.

Former scripts in this directory (`mgr.*.py`, `conf.py`) are soft-deleted
(`__` prefix) and must not be used against current firmware.
