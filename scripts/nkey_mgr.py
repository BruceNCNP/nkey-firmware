"""Vendor HID test CLI for the nkey firmware.

Talks to a plugged-in board from this directory. Does not call cargo or any
package outside the firmware tree. Run from the firmware repository root:

    python scripts/nkey_mgr.py --help
"""

from __future__ import annotations

import argparse
import os
import sys

from vhid import (
    CMD1_INDEX,
    CMD1_MAINT,
    CMD1_PASSWD,
    CMD1_SSH,
    CMD2_INDEX_DEL,
    CMD2_INDEX_LIST,
    CMD2_INDEX_PUT,
    CMD2_PASSWD_DELETE,
    CMD2_PASSWD_LIST,
    CMD2_PASSWD_WRITE,
    CMD2_PHY_READ,
    CMD2_PHY_WRITE,
    CMD2_SSH_CREATE,
    CMD2_SSH_DELETE,
    CMD2_SSH_LIST,
    STATUS_ERR_STORAGE,
    FrameRx,
    Session,
    VhidError,
    encode_frames,
    open_session,
)
from vhid_chan import P256Key, confirm_tag, establish, gcm_encrypt, hkdf_sha256, open_wire, seal

TYPE_PASSWD = 0x11
TYPE_SSH = 0x12
TYPE_NAME = {TYPE_PASSWD: "passwd", TYPE_SSH: "ssh"}

IX_USERNAME = 0x01
IX_IP = 0x02
IX_URL = 0x03
IX_ALIAS = 0x04
IX_NAME = {IX_USERNAME: "user", IX_IP: "ip", IX_URL: "url", IX_ALIAS: "alias"}

PHY_VIDPID = 0x00
PHY_LED_GPIO = 0x04
PHY_BRIGHTNESS = 0x05
PHY_OPTS = 0x06
PHY_BUTTON_TIMEOUT = 0x08
PHY_USB_PRODUCT = 0x09
PHY_CURVES = 0x0A
PHY_USB_ITF = 0x0B
PHY_LED_ORDER = 0x0C
PHY_CALIBRATED = 0x0F
PHY_UVEMU = 0x10

LED_ORDER = {0x00: "rgb", 0x01: "grb"}
LED_ORDER_BYTE = {"rgb": 0x00, "grb": 0x01}

PASSWD_SLOT_MAX = 55
PASSWD_NAME_MAX = 255
# Index alias is 64 bytes, and the same display string is stored there.
DISPLAY_MAX = 64
SSH_USER_MAX = 64
SSH_HOST_MAX = 255
SSH_RP = b"ssh:"
ALIAS_MAX = 64

# The device encodes a reply into at most 16 frames (56 bytes each). One list
# row can be ~520 bytes, so each LIST asks for a single row.
LIST_LIMIT = 1

EXAMPLES = """
examples:
  python scripts/nkey_mgr.py list
  python scripts/nkey_mgr.py list passwd
  python scripts/nkey_mgr.py list ssh
  python scripts/nkey_mgr.py add passwd 'secret' github work
  python scripts/nkey_mgr.py add ssh root@192.168.1.1 mybox
  python scripts/nkey_mgr.py del <record_id_hex>
  python scripts/nkey_mgr.py phy show
  python scripts/nkey_mgr.py phy write --led-gpio 16 --brightness 128 --led-order grb
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nkey_mgr.py",
        description="Vendor HID test CLI for nkey firmware (Windows, no extra packages).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )
    parser.add_argument("--self-test", action="store_true", help="check framing and crypto; no board")
    sub = parser.add_subparsers(dest="cmd")

    list_p = sub.add_parser("list", help="list the index, or passwd / ssh stores")
    list_p.add_argument("kind", nargs="?", choices=("passwd", "ssh"))

    add_p = sub.add_parser("add", help="add a password or an SSH credential")
    add_sub = add_p.add_subparsers(dest="what", required=True)
    pw = add_sub.add_parser("passwd", help="add one password slot and an index row")
    pw.add_argument("secret")
    pw.add_argument("name")
    pw.add_argument("display")
    ssh = add_sub.add_parser("ssh", help="add one ssh: resident key and an index row")
    ssh.add_argument("user_host", help="user@host, for example root@192.168.1.1")
    ssh.add_argument("label")

    delete_p = sub.add_parser("del", help="delete one index row and its credential")
    delete_p.add_argument("record_id", metavar="record_id_hex")

    phy = sub.add_parser("phy", help="read or merge-write the PHY record")
    phy_sub = phy.add_subparsers(dest="phy_cmd", required=True)
    phy_sub.add_parser("show")
    write_p = phy_sub.add_parser("write", help="read the PHY record, replace the given tags, write it back")
    write_p.add_argument("--led-gpio", type=int)
    write_p.add_argument("--brightness", type=int)
    write_p.add_argument("--led-order", choices=("rgb", "grb"))

    args = parser.parse_args(argv)
    try:
        if args.self_test:
            self_test()
            print("self-test ok")
            return 0
        if args.cmd is None:
            parser.print_help()
            return 2
        if args.cmd == "list":
            with open_session() as session:
                cmd_list(session, args.kind)
        elif args.cmd == "add" and args.what == "passwd":
            with open_session() as session:
                cmd_add_passwd(session, args.secret, args.name, args.display)
        elif args.cmd == "add" and args.what == "ssh":
            with open_session() as session:
                cmd_add_ssh(session, args.user_host, args.label)
        elif args.cmd == "del":
            with open_session() as session:
                cmd_del(session, args.record_id)
        elif args.cmd == "phy" and args.phy_cmd == "show":
            with open_session() as session:
                cmd_phy_show(session)
        elif args.cmd == "phy" and args.phy_cmd == "write":
            with open_session() as session:
                cmd_phy_write(session, args.led_gpio, args.brightness, args.led_order)
        else:
            parser.print_help()
            return 2
    except (VhidError, TimeoutError, OSError, RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


def cmd_list(session: Session, kind: str | None) -> None:
    if kind == "passwd":
        rows = list_passwd(session)
        if not rows:
            print("(none)")
            return
        for row in rows:
            print(f"{row['slot']}  {row['id'].hex()}  {_text(row['name'])}  {_text(row['display'])}")
        return
    if kind == "ssh":
        rows = list_ssh(session)
        if not rows:
            print("(none)")
            return
        for row in rows:
            print(
                f"{row['user_id'].hex()}  {row['pubkey'].hex()}  {_text(row['rp'])}  "
                f"{_text(row['user'])}  {_text(row['display'])}"
            )
        return
    rows = list_index(session)
    if not rows:
        print("(none)")
        return
    for row in rows:
        kind_name = TYPE_NAME.get(row["type"], f"0x{row['type']:02x}")
        fields = " ".join(f"{IX_NAME.get(tag, f'0x{tag:02x}')}={_text(val)}" for tag, val in row["tlv"])
        print(f"{kind_name}  {row['id'].hex()}  {fields}".rstrip())


def cmd_add_passwd(session: Session, secret: str, name: str, display: str) -> None:
    secret_b = _password(secret)
    name_b = _text_field("name", name, PASSWD_NAME_MAX)
    display_b = _text_field("display", display, DISPLAY_MAX)
    establish(session)
    used = {row["slot"] for row in list_passwd(session)}
    slot = next((n for n in range(PASSWD_SLOT_MAX) if n not in used), None)
    if slot is None:
        raise RuntimeError("password store is full")
    passwd_id = os.urandom(8)
    tlv = b"".join((
        _tlv8(0x01, passwd_id),
        _tlv8(0x02, name_b),
        _tlv8(0x03, display_b),
        _tlv8(0x04, secret_b),
    ))
    session.transact(CMD1_PASSWD, CMD2_PASSWD_WRITE, bytes((slot,)) + tlv, encrypt=True)
    record_id = passwd_id + bytes(24)
    index_tlv = _tlv16(IX_USERNAME, name_b) + _tlv16(IX_ALIAS, display_b)
    session.transact(CMD1_INDEX, CMD2_INDEX_PUT, bytes((TYPE_PASSWD,)) + record_id + b"\x00" + index_tlv)
    print(f"id={record_id.hex()}")
    print(f"slot={slot}")


def cmd_add_ssh(session: Session, user_host: str, label: str) -> None:
    user, host = _split_user_host(user_host)
    user_b = _text_field("user", user, SSH_USER_MAX, allow_empty=False)
    host_b = _text_field("host", host, SSH_HOST_MAX, allow_empty=False)
    label_b = _text_field("label", label, ALIAS_MAX, allow_empty=False)
    user_id = os.urandom(32)
    tlv = b"".join((
        _tlv8(0x01, user_id),
        _tlv8(0x02, SSH_RP),
        _tlv8(0x03, user_b),
        _tlv8(0x04, label_b),
    ))
    resp = session.transact(CMD1_SSH, CMD2_SSH_CREATE, b"\x00" + tlv)
    if len(resp.data) != 64:
        raise RuntimeError(f"SSH_CREATE body is {len(resp.data)} bytes")
    pubkey = resp.data[32:64]
    host_tag = IX_IP if _is_ipv4(host) else IX_URL
    index_tlv = _tlv16(IX_USERNAME, user_b) + _tlv16(host_tag, host_b) + _tlv16(IX_ALIAS, label_b)
    session.transact(CMD1_INDEX, CMD2_INDEX_PUT, bytes((TYPE_SSH,)) + user_id + b"\x00" + index_tlv)
    print(f"id={user_id.hex()}")
    print(f"pubkey={pubkey.hex()}")


def cmd_del(session: Session, record_id_hex: str) -> None:
    record_id = _parse_record_id(record_id_hex)
    row = next((item for item in list_index(session) if item["id"] == record_id), None)
    if row is None:
        raise RuntimeError("record id not found")
    kind = row["type"]
    if kind == TYPE_PASSWD:
        passwd_id = record_id[:8]
        slot = next((item["slot"] for item in list_passwd(session) if item["id"] == passwd_id), None)
        if slot is None:
            raise RuntimeError(f"password slot not found for {passwd_id.hex()}")
        _delete_backing(session, CMD1_PASSWD, CMD2_PASSWD_DELETE, bytes((slot,)))
    elif kind == TYPE_SSH:
        _delete_backing(session, CMD1_SSH, CMD2_SSH_DELETE, record_id)
    else:
        raise RuntimeError(f"cannot delete type 0x{kind:02x}")
    session.transact(CMD1_INDEX, CMD2_INDEX_DEL, bytes((kind,)) + record_id)
    print(f"deleted {TYPE_NAME.get(kind, 'record')} {record_id.hex()}")


def cmd_phy_show(session: Session) -> None:
    resp = session.transact(CMD1_MAINT, CMD2_PHY_READ)
    for line in format_phy(parse_phy(resp.data)):
        print(line)


def cmd_phy_write(
    session: Session,
    led_gpio: int | None,
    brightness: int | None,
    led_order: str | None,
) -> None:
    if led_gpio is None and brightness is None and led_order is None:
        raise ValueError("phy write needs --led-gpio, --brightness, or --led-order")
    gpio_b = _u8_opt("--led-gpio", led_gpio)
    bright_b = _u8_opt("--brightness", brightness)
    order_b = None if led_order is None else bytes((LED_ORDER_BYTE[led_order],))
    current = session.transact(CMD1_MAINT, CMD2_PHY_READ)
    merged = merge_phy(current.data, gpio_b, bright_b, order_b)
    session.transact(CMD1_MAINT, CMD2_PHY_WRITE, merged)
    print("ok")
    for line in format_phy(parse_phy(merged)):
        print(line)


def _delete_backing(session: Session, cmd1: int, cmd2: int, data: bytes) -> None:
    try:
        session.transact(cmd1, cmd2, data)
    except VhidError as exc:
        if exc.status != STATUS_ERR_STORAGE:
            raise
        print("backing record was already gone", file=sys.stderr)


def list_index(session: Session) -> list[dict]:
    rows = []
    for body in _pages(session, CMD1_INDEX, CMD2_INDEX_LIST):
        rows.extend(_parse_index_page(body))
    return rows


def list_passwd(session: Session) -> list[dict]:
    rows = []
    for body in _pages(session, CMD1_PASSWD, CMD2_PASSWD_LIST):
        rows.extend(_parse_passwd_page(body))
    return rows


def list_ssh(session: Session) -> list[dict]:
    rows = []
    for body in _pages(session, CMD1_SSH, CMD2_SSH_LIST):
        rows.extend(_parse_ssh_page(body))
    return rows


def _pages(session: Session, cmd1: int, cmd2: int):
    offset = 0
    while offset <= 255:
        resp = session.transact(cmd1, cmd2, bytes((offset, LIST_LIMIT)))
        if len(resp.data) < 2:
            raise RuntimeError("short list response")
        total = resp.data[0]
        count = resp.data[1]
        yield resp.data[2:]
        if count == 0 or offset + count >= total:
            return
        offset += count


def _parse_index_page(body: bytes) -> list[dict]:
    rows = []
    pos = 0
    while pos < len(body):
        if pos + 36 > len(body):
            raise RuntimeError("truncated index entry")
        entry_type = body[pos]
        record_id = body[pos + 2:pos + 34]
        tlv_len = int.from_bytes(body[pos + 34:pos + 36], "big")
        pos += 36
        if pos + tlv_len > len(body):
            raise RuntimeError("truncated index tlv")
        tlv = _parse_index_tlv(body[pos:pos + tlv_len])
        pos += tlv_len
        rows.append({"type": entry_type, "id": record_id, "tlv": tlv})
    return rows


def _parse_index_tlv(tlv: bytes) -> list[tuple[int, bytes]]:
    fields = []
    pos = 0
    while pos < len(tlv):
        if pos + 3 > len(tlv):
            raise RuntimeError("truncated index tlv")
        tag = tlv[pos]
        length = int.from_bytes(tlv[pos + 1:pos + 3], "big")
        pos += 3
        if pos + length > len(tlv):
            raise RuntimeError("truncated index tlv")
        fields.append((tag, tlv[pos:pos + length]))
        pos += length
    return fields


def _parse_passwd_page(body: bytes) -> list[dict]:
    rows = []
    pos = 0
    while pos < len(body):
        if pos + 10 > len(body):
            raise RuntimeError("truncated password entry")
        slot = body[pos]
        passwd_id = body[pos + 1:pos + 9]
        name_len = body[pos + 9]
        pos += 10
        if pos + name_len + 1 > len(body):
            raise RuntimeError("truncated password entry")
        name = body[pos:pos + name_len]
        pos += name_len
        display_len = body[pos]
        pos += 1
        if pos + display_len > len(body):
            raise RuntimeError("truncated password entry")
        display = body[pos:pos + display_len]
        pos += display_len
        rows.append({"slot": slot, "id": passwd_id, "name": name, "display": display})
    return rows


def _parse_ssh_page(body: bytes) -> list[dict]:
    rows = []
    pos = 0
    while pos < len(body):
        if pos + 65 > len(body):
            raise RuntimeError("truncated ssh entry")
        user_id = body[pos:pos + 32]
        pubkey = body[pos + 32:pos + 64]
        rp_len = body[pos + 64]
        pos += 65
        rp, pos = _take(body, pos, rp_len, "ssh rp")
        if pos >= len(body):
            raise RuntimeError("truncated ssh entry")
        user_len = body[pos]
        pos += 1
        user, pos = _take(body, pos, user_len, "ssh user")
        if pos >= len(body):
            raise RuntimeError("truncated ssh entry")
        display_len = body[pos]
        pos += 1
        display, pos = _take(body, pos, display_len, "ssh display")
        rows.append({
            "user_id": user_id,
            "pubkey": pubkey,
            "rp": rp,
            "user": user,
            "display": display,
        })
    return rows


def _take(body: bytes, pos: int, length: int, what: str) -> tuple[bytes, int]:
    if pos + length > len(body):
        raise RuntimeError(f"truncated {what}")
    return body[pos:pos + length], pos + length


def parse_phy(blob: bytes) -> list[tuple[int, bytes]]:
    items = []
    pos = 0
    while pos < len(blob):
        if pos + 2 > len(blob):
            raise ValueError("truncated phy tlv")
        tag = blob[pos]
        length = blob[pos + 1]
        pos += 2
        if pos + length > len(blob):
            raise ValueError("truncated phy tlv")
        items.append((tag, blob[pos:pos + length]))
        pos += length
    return items


def build_phy(items: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for tag, value in items:
        if len(value) > 255:
            raise ValueError("phy value too long")
        out.append(tag)
        out.append(len(value))
        out += value
    return bytes(out)


def merge_phy(
    blob: bytes,
    led_gpio: bytes | None,
    brightness: bytes | None,
    led_order: bytes | None,
) -> bytes:
    items = parse_phy(blob)
    updates = {
        PHY_LED_GPIO: led_gpio,
        PHY_BRIGHTNESS: brightness,
        PHY_LED_ORDER: led_order,
    }
    seen = set()
    merged = []
    for tag, value in items:
        new = updates.get(tag)
        if new is None:
            merged.append((tag, value))
            continue
        merged.append((tag, new))
        seen.add(tag)
    for tag, new in updates.items():
        if new is not None and tag not in seen:
            merged.append((tag, new))
    out = build_phy(merged)
    if not out:
        raise ValueError("phy record is empty")
    return out


def format_phy(items: list[tuple[int, bytes]]) -> list[str]:
    lines = []
    for tag, value in items:
        if tag == PHY_LED_GPIO and len(value) == 1:
            lines.append(f"led-gpio: {value[0]}")
        elif tag == PHY_BRIGHTNESS and len(value) == 1:
            lines.append(f"brightness: {value[0]}")
        elif tag == PHY_LED_ORDER and len(value) == 1:
            lines.append(f"led-order: {LED_ORDER.get(value[0], str(value[0]))}")
        elif tag == PHY_VIDPID and len(value) == 4:
            vid = int.from_bytes(value[0:2], "big")
            pid = int.from_bytes(value[2:4], "big")
            lines.append(f"vidpid: {vid:04x}:{pid:04x}")
        elif tag == PHY_OPTS and len(value) == 2:
            lines.append(f"opts: {int.from_bytes(value, 'big'):04x}")
        elif tag == PHY_BUTTON_TIMEOUT and len(value) == 1:
            lines.append(f"button-timeout: {value[0]}")
        elif tag == PHY_USB_PRODUCT:
            lines.append(f"usb-product: {_text(value.split(b'\x00', 1)[0])}")
        elif tag == PHY_CURVES and len(value) == 4:
            lines.append(f"curves: {int.from_bytes(value, 'big'):08x}")
        elif tag == PHY_USB_ITF and len(value) == 1:
            lines.append(f"usb-itf: {value[0]:02x}")
        elif tag == PHY_CALIBRATED and len(value) == 1:
            lines.append(f"calibrated: {value[0]}")
        elif tag == PHY_UVEMU and len(value) == 1:
            lines.append(f"uvemu: {value[0]}")
        else:
            lines.append(f"tag-{tag:02x}: {value.hex()}")
    return lines


def _tlv8(tag: int, value: bytes) -> bytes:
    if len(value) > 255:
        raise ValueError("tlv field too long")
    return bytes((tag, len(value))) + value


def _tlv16(tag: int, value: bytes) -> bytes:
    return bytes((tag,)) + len(value).to_bytes(2, "big") + value


def _password(secret: str) -> bytes:
    raw = secret.encode("utf-8")
    if not 1 <= len(raw) <= 254:
        raise ValueError("password length must be 1..254")
    if any(b >= 0x80 for b in raw):
        raise ValueError("password must be ASCII")
    return raw


def _text_field(label: str, value: str, limit: int, allow_empty: bool = True) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > limit or (not allow_empty and not raw):
        start = 0 if allow_empty else 1
        raise ValueError(f"{label} length must be {start}..{limit}")
    if any(b <= 0x1F for b in raw):
        raise ValueError(f"{label} contains a control character")
    return raw


def _split_user_host(text: str) -> tuple[str, str]:
    user, sep, host = text.partition("@")
    if not sep or not user or not host or "@" in host:
        raise ValueError("ssh target must be user@host")
    return user, host


def _is_ipv4(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        number = int(part)
        if number > 255 or (len(part) > 1 and part[0] == "0"):
            return False
    return True


def _parse_record_id(text: str) -> bytes:
    token = text.strip().lower()
    if token.startswith("0x"):
        token = token[2:]
    if len(token) != 64 or any(ch not in "0123456789abcdef" for ch in token):
        raise ValueError("record id must be 64 hex characters")
    return bytes.fromhex(token)


def _u8_opt(label: str, value: int | None) -> bytes | None:
    if value is None:
        return None
    if not 0 <= value <= 255:
        raise ValueError(f"{label} must be 0..255")
    return bytes((value,))


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def self_test() -> None:
    _test_frames()
    _test_phy()
    _test_passwd_tlv()
    _test_crypto()


def _test_frames() -> None:
    for length in (0, 1, 56, 57, 112, 170):
        data = bytes((0xA0 + (i % 97)) & 0xFF for i in range(length))
        frames = encode_frames(0x00000001, data)
        rx = FrameRx()
        msg = None
        for index, frame in enumerate(frames):
            msg = rx.ingest(frame)
            if index + 1 < len(frames):
                if msg is not None:
                    raise AssertionError("continuation returned a message")
        if msg is None or msg.cid != 1 or msg.data != data or msg.encrypted:
            raise AssertionError(f"frame roundtrip failed at {length}")
    secret = bytes((0xA0 + (i % 97)) & 0xFF for i in range(28))
    frames = encode_frames(0x00000002, secret, 0x04)
    msg = FrameRx().ingest(frames[0])
    if msg is None or not msg.encrypted or msg.data != secret:
        raise AssertionError("encrypted flag was not preserved")


def _test_phy() -> None:
    blob = bytes((
        PHY_LED_GPIO, 1, 1,
        PHY_BRIGHTNESS, 1, 2,
        PHY_LED_ORDER, 1, 0x00,
        PHY_OPTS, 2, 0x00, 0x01,
    ))
    merged = merge_phy(blob, bytes((16,)), bytes((128,)), bytes((0x01,)))
    items = dict(parse_phy(merged))
    if items[PHY_LED_GPIO] != bytes((16,)) or items[PHY_BRIGHTNESS] != bytes((128,)):
        raise AssertionError("phy merge missed a tag")
    if items[PHY_LED_ORDER] != bytes((0x01,)) or items[PHY_OPTS] != b"\x00\x01":
        raise AssertionError("phy merge changed the wrong tag")
    if sum(1 for tag, _value in parse_phy(merged) if tag == PHY_LED_GPIO) != 1:
        raise AssertionError("phy merge duplicated a tag")
    lines = format_phy(parse_phy(merged))
    if "led-gpio: 16" not in lines or "led-order: grb" not in lines:
        raise AssertionError(f"phy format mismatch: {lines}")


def _test_passwd_tlv() -> None:
    passwd_id = bytes(range(8))
    tlv = _tlv8(0x01, passwd_id) + _tlv8(0x02, b"github") + _tlv8(0x03, b"work") + _tlv8(0x04, b"secret")
    if tlv[0] != 0x01 or tlv[1] != 8 or tlv[2:10] != passwd_id:
        raise AssertionError("password tlv header")
    record_id = passwd_id + bytes(24)
    if record_id[:8] != passwd_id or record_id[8:] != bytes(24):
        raise AssertionError("password record id layout")
    if not _is_ipv4("192.168.1.1") or _is_ipv4("mybox"):
        raise AssertionError("ipv4 check")
    user, host = _split_user_host("root@192.168.1.1")
    if user != "root" or host != "192.168.1.1":
        raise AssertionError("user@host split")


def _test_crypto() -> None:
    ikm = bytes([0x0B] * 22)
    salt = bytes(range(13))
    info = bytes(range(0xF0, 0xFA))
    expect = (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    if hkdf_sha256(ikm, salt, info, 42).hex() != expect:
        raise AssertionError("HKDF-SHA256 does not match RFC 5869")
    ct, tag = gcm_encrypt(bytes(16), bytes(12), b"", bytes(16))
    if ct.hex() != "0388dace60b6a392f328c2b971b2fe78":
        raise AssertionError("AES-GCM ciphertext mismatch")
    if tag.hex() != "ab6e47d42cec13bdf53a67b21257bddf":
        raise AssertionError("AES-GCM tag mismatch")
    key = b"0123456789abcdef"
    if confirm_tag(key) != confirm_tag(key) or len(confirm_tag(key)) != 16:
        raise AssertionError("confirm tag is not stable")
    plain = b"\x11\x01" + b"slot"
    sealed = seal(key, 0x00000007, plain)
    if open_wire(key, 0x00000007, sealed) != plain:
        raise AssertionError("channel seal roundtrip failed")
    left = P256Key.generate()
    right = P256Key.generate()
    try:
        shared_l = left.shared_be(right.public_uncompressed())
        shared_r = right.shared_be(left.public_uncompressed())
    finally:
        left.close()
        right.close()
    if shared_l != shared_r or len(shared_l) != 32 or shared_l == bytes(32):
        raise AssertionError("ECDH agreement failed")


if __name__ == "__main__":
    sys.exit(main())
