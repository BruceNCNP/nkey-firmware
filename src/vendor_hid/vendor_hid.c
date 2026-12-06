/*
 * Custom Vendor HID driver + proto dispatcher (incl. 0x01 maint/PHY/channel/reboot).
 * Spec: custom_vendor_hid.frame.md / custom_vendor_hid.proto.md
 */

#include "vendor_hid.h"
#include "frame64.h"
#include "proto.h"
#include "chan_crypto.h"
#include "record_xfer.h"

#include "picokeys.h"
#include "usb.h"
#include "pico_time.h"
#include "button.h"
#include "nkey_diag.h"
#include "led/led.h"
#include "maintenance.h"
#include "serial.h"
#include "nkey_build_patch.h"
#include "byte_array.h"
#include "index_store.h"
#include "passwd_store.h"
#include "ssh_resident.h"
#include "fido.h"
#include "files.h"

#include <stdio.h>
#include <string.h>

#ifndef ENABLE_EMULATION
#include "tusb.h"
#include "phy.h"
#include "hid/ctap_hid.h"
#endif

#if defined(PICO_PLATFORM)
#include "hardware/watchdog.h"
#endif

#ifdef PICO_RP2350
#define NKEY_DEV_MCU 1u
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
#define NKEY_DEV_MCU 2u
#elif defined(ENABLE_EMULATION)
#define NKEY_DEV_MCU 3u
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
#define NKEY_DEV_MCU 4u
#else
#define NKEY_DEV_MCU 0u
#endif

extern uint8_t PICO_PRODUCT;
extern uint8_t PICO_VERSION_MAJOR;
extern uint8_t PICO_VERSION_MINOR;
extern uint8_t ITF_HID_VENDOR;

#ifndef PHY_MAX_SIZE
#define PHY_MAX_SIZE 128u
#endif

#define VHID_PHY_BUF 128u
#if VHID_PHY_BUF < PHY_MAX_SIZE
#error VHID_PHY_BUF too small for PHY_MAX_SIZE
#endif

#define VHID_LIST_BODY_MAX (FRAME64_MAX_PAYLOAD - 3u)
/* SSH_SIGN is user_id(32) + challenge_len(2) + challenge(512). */
#define VHID_AUTH_PAYLOAD_MAX (SSH_USER_ID_LEN + 2u + SSH_CHALLENGE_MAX)

static uint8_t g_list_body[VHID_LIST_BODY_MAX];

static frame64_rx_t g_rx;
static uint32_t g_dev_cid = 0x80000001u;

typedef enum {
    VHID_AUTH_DIAG_BUTTON = 0,
    VHID_AUTH_MAINT_OPEN,
    VHID_AUTH_PHY_WRITE,
    VHID_AUTH_INDEX_PUT,
    VHID_AUTH_INDEX_DEL,
    VHID_AUTH_PASSWD_WRITE,
    VHID_AUTH_PASSWD_DELETE,
    VHID_AUTH_PASSWD_TYPE,
    VHID_AUTH_SSH_CREATE,
    VHID_AUTH_SSH_DELETE,
    VHID_AUTH_SSH_SIGN,
} vhid_auth_kind_t;

typedef struct {
    uint8_t status;
    uint16_t len;
    uint8_t data[SSH_SIG_LEN];
} vhid_exec_t;

typedef struct {
    bool active;
    uint32_t host_cid;
    uint8_t cmd1;
    uint8_t cmd2;
    uint32_t deadline_ms;
    vhid_auth_kind_t kind;
    uint16_t phy_len;
    uint8_t phy_tlv[VHID_PHY_BUF];
    uint16_t payload_len;
    uint8_t payload[VHID_AUTH_PAYLOAD_MAX];
} vhid_auth_t;

static vhid_auth_t g_auth;
static bool g_maint_known_active;
static bool g_batch_auth_armed;
static uint32_t g_batch_auth_until_ms;

static bool g_reboot_pending;
static uint32_t g_reboot_after_ms;

/* Complete Vendor HID messages are queued here and run from vendor_hid_task,
 * outside TinyUSB's callback. A command that commits flash can then service
 * USB between sector erases without re-entering tud_task. */
static bool g_in_hid_cb;
static bool g_in_flash_yield;

typedef struct {
    bool pending;
    bool encrypted;
    uint32_t cid;
    uint16_t len;
    uint8_t data[FRAME64_MAX_PAYLOAD];
} vhid_deferred_t;

static vhid_deferred_t g_def;
static uint8_t g_exec[FRAME64_MAX_PAYLOAD];
static uint8_t g_plain[FRAME64_MAX_PAYLOAD];

#define VHID_TX_CAP 32u
static uint8_t g_tx_frames[VHID_TX_CAP][FRAME64_SIZE];
static size_t g_tx_head;
static size_t g_tx_tail;

static uint32_t alloc_dev_cid(void) {
    uint32_t cid = g_dev_cid;
    g_dev_cid++;
    if (g_dev_cid == FRAME64_CID_DEV_RESERVED || g_dev_cid == 0u) {
        g_dev_cid = 0x80000001u;
    }
    return cid;
}

static size_t tx_count(void) {
    return (g_tx_tail + VHID_TX_CAP - g_tx_head) % VHID_TX_CAP;
}

static void flush_tx(void) {
#ifndef ENABLE_EMULATION
    if (ITF_HID_VENDOR != ITF_INVALID && g_tx_head != g_tx_tail) {
        if (tud_hid_n_ready(ITF_HID_VENDOR)) {
            if (tud_hid_n_report(ITF_HID_VENDOR, 0, g_tx_frames[g_tx_head], FRAME64_SIZE)) {
                g_tx_head = (g_tx_head + 1u) % VHID_TX_CAP;
            }
        }
    }
#endif
}

/* Called between flash sector operations. Must not touch the flash journal. */
void low_flash_yield(void) {
#ifndef ENABLE_EMULATION
    if (g_in_hid_cb || g_in_flash_yield) {
        return;
    }
    g_in_flash_yield = true;
    tud_task();
    flush_tx();
    g_in_flash_yield = false;
#endif
}

static void queue_encoded(uint32_t cid, const uint8_t *payload, uint16_t len, uint8_t flags) {
    uint8_t tmp[16][FRAME64_SIZE];
    size_t n = frame64_encode_ex(cid, payload, len, flags, &tmp[0][0], 16);
    for (size_t i = 0; i < n; i++) {
        if (tx_count() + 1u >= VHID_TX_CAP) {
            break;
        }
        memcpy(g_tx_frames[g_tx_tail], tmp[i], FRAME64_SIZE);
        g_tx_tail = (g_tx_tail + 1u) % VHID_TX_CAP;
    }
}

static void send_resp(uint32_t cid, uint8_t cmd1, uint8_t cmd2, uint8_t status,
                      const uint8_t *data, uint16_t data_len, bool encrypt) {
    uint8_t buf[FRAME64_MAX_PAYLOAD];
    uint16_t n = nkey_proto_encode_resp(buf, sizeof(buf), cmd1, cmd2, status, data, data_len);
    if (n == 0) {
        return;
    }
    if (encrypt) {
        uint8_t wire[FRAME64_MAX_PAYLOAD];
        uint16_t wlen = chan_encrypt(cid, buf, n, wire, sizeof(wire));
        if (wlen == 0) {
            queue_encoded(cid, buf, n, 0);
        } else {
            queue_encoded(cid, wire, wlen, FRAME64_FLAG_ENCRYPTED);
        }
    } else {
        queue_encoded(cid, buf, n, 0);
    }
    frame64_rx_unregister_cid(&g_rx, cid);
}

static void send_crypto_fail(uint32_t cid) {
    uint8_t body[3] = { 0x00, 0x00, NKEY_STATUS_ERR_CRYPTO };
    queue_encoded(cid, body, 3, 0);
    frame64_rx_unregister_cid(&g_rx, cid);
}

static void send_evt(uint8_t cmd2, const uint8_t *data, uint16_t data_len) {
    uint8_t buf[64];
    uint16_t n = nkey_proto_encode_evt(buf, sizeof(buf), cmd2, data, data_len);
    if (n == 0) {
        return;
    }
    queue_encoded(alloc_dev_cid(), buf, n, 0);
}

static void emit_maint_changed(uint8_t state, uint16_t remaining_s) {
    uint8_t d[3];
    d[0] = state;
    d[1] = (uint8_t)(remaining_s >> 8);
    d[2] = (uint8_t)remaining_s;
    send_evt(NKEY_EVT_MAINT_CHANGED, d, 3);
}

/* Detect idle/hard-cap expiry and push EVT_MAINT_CHANGED once. */
static void sync_maint_edge(void) {
    bool now = maintenance_active();
    if (g_maint_known_active && !now) {
        emit_maint_changed(0x00, 0);
    }
    g_maint_known_active = now;
}

static void put_remaining_be(uint8_t out[2], uint16_t rem) {
    out[0] = (uint8_t)(rem >> 8);
    out[1] = (uint8_t)rem;
}

static void batch_auth_arm(void) {
    g_batch_auth_armed = true;
    g_batch_auth_until_ms = board_millis() + BATCH_AUTH_WINDOW_MS;
}

static bool batch_auth_allow(void) {
    if (!g_batch_auth_armed) {
        return false;
    }
    if ((int32_t)(board_millis() - g_batch_auth_until_ms) >= 0) {
        g_batch_auth_armed = false;
        return false;
    }
    g_batch_auth_until_ms = board_millis() + BATCH_AUTH_WINDOW_MS;
    return true;
}

static bool biz_auth_may_skip(void) {
    if (maintenance_skip_button()) {
        return true;
    }
    return batch_auth_allow();
}

static bool index_wire_type_ok(uint8_t wire) {
    return wire == INDEX_TYPE_SSH || wire == INDEX_TYPE_PASSWD;
}

static uint8_t store_status_index(int rc) {
    if (rc == INDEX_STORE_OK) {
        return NKEY_STATUS_OK;
    }
    if (rc == INDEX_STORE_NOT_FOUND || rc == INDEX_STORE_FULL || rc == INDEX_STORE_BAD) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return NKEY_STATUS_ERR_BAD_PARAM;
}

static uint8_t store_status_passwd(int rc) {
    if (rc == PASSWD_STORE_OK) {
        return NKEY_STATUS_OK;
    }
    if (rc == PASSWD_STORE_NOT_FOUND || rc == PASSWD_STORE_FULL || rc == PASSWD_STORE_BAD) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (rc == PASSWD_STORE_CRYPTO) {
        return NKEY_STATUS_ERR_CRYPTO;
    }
    return NKEY_STATUS_ERR_BAD_PARAM;
}

static uint8_t exec_index_put(const uint8_t *data, uint16_t len) {
    if (data == NULL || len < 34u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    uint8_t entry_type = data[0];
    uint8_t flags = data[33];
    const uint8_t *rid = data + 1;
    const uint8_t *tlv = data + 34;
    uint16_t tlv_len = (uint16_t)(len - 34u);
    if (!index_wire_type_ok(entry_type) || flags != 0x00u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if ((uint32_t)INDEX_HEADER_LEN + tlv_len > INDEX_RECORD_MAX || !index_store_tlv_ok(tlv, tlv_len)) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    return store_status_index(index_store_put(entry_type, rid, tlv, tlv_len));
}

static uint8_t exec_index_del(const uint8_t *data, uint16_t len) {
    if (data == NULL || len != 33u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    uint8_t entry_type = data[0];
    const uint8_t *rid = data + 1;
    if (!index_wire_type_ok(entry_type)) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    return store_status_index(index_store_delete(entry_type, rid));
}

typedef struct {
    const uint8_t *id;
    const uint8_t *name;
    uint8_t name_len;
    const uint8_t *display;
    uint8_t display_len;
    const uint8_t *password;
    uint8_t password_len;
} vhid_passwd_fields_t;

static int vhid_passwd_parse_full(const uint8_t *plain, uint16_t len, vhid_passwd_fields_t *out) {
    memset(out, 0, sizeof(*out));
    uint16_t pos = 0;
    for (uint8_t tag = 0x01; tag <= 0x04; tag++) {
        if ((uint16_t)(pos + 2u) > len) {
            return -1;
        }
        if (plain[pos] != tag) {
            return -1;
        }
        uint8_t field_len = plain[pos + 1];
        pos = (uint16_t)(pos + 2u);
        if ((uint16_t)(pos + field_len) > len) {
            return -1;
        }
        const uint8_t *value = plain + pos;
        if (tag == 0x01u) {
            if (field_len != 8u) {
                return -1;
            }
            out->id = value;
        } else if (tag == 0x02u || tag == 0x03u) {
            if ((tag == 0x02u && field_len > PASSWD_NAME_MAX) ||
                (tag == 0x03u && field_len > PASSWD_DISPLAY_MAX)) {
                return -1;
            }
            for (uint8_t i = 0; i < field_len; i++) {
                if (value[i] <= 0x1fu) {
                    return -1;
                }
            }
            if (tag == 0x02u) {
                out->name = value;
                out->name_len = field_len;
            } else {
                out->display = value;
                out->display_len = field_len;
            }
        } else {
            if (field_len < 1u || field_len > 254u) {
                return -1;
            }
            for (uint8_t i = 0; i < field_len; i++) {
                if (value[i] >= 0x80u) {
                    return -1;
                }
            }
            out->password = value;
            out->password_len = field_len;
        }
        pos = (uint16_t)(pos + field_len);
    }
    if (pos != len || out->id == NULL || out->password == NULL) {
        return -1;
    }
    return 0;
}

static uint8_t exec_passwd_write(const uint8_t *data, uint16_t len) {
    if (data == NULL || len < 2u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    uint8_t slot = data[0];
    const uint8_t *tlv = data + 1;
    uint16_t tlv_len = (uint16_t)(len - 1u);
    if (slot >= passwd_store_slot_max() || tlv_len > PASSWD_PLAIN_MAX) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (!passwd_store_ensure()) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    vhid_passwd_fields_t fields;
    if (vhid_passwd_parse_full(tlv, tlv_len, &fields) != 0) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    return store_status_passwd(passwd_store_put(slot, tlv, tlv_len));
}

static uint8_t exec_passwd_delete(const uint8_t *data, uint16_t len) {
    if (data == NULL || len != 1u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    uint8_t slot = data[0];
    if (slot >= passwd_store_slot_max()) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (!passwd_store_ensure()) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return store_status_passwd(passwd_store_delete(slot));
}

static uint8_t exec_passwd_type(const uint8_t *data, uint16_t len) {
    if (data == NULL || len != 2u) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    uint8_t slot = data[0];
    uint8_t flags = data[1];
    if (slot >= passwd_store_slot_max() || (flags & (uint8_t)~0x01u) != 0) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (!passwd_store_ensure()) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    if (!passwd_store_exists(slot)) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    uint8_t plain[PASSWD_PLAIN_MAX];
    uint8_t typed[255];
    uint16_t plain_len = 0;
    uint8_t status = NKEY_STATUS_OK;
    if (passwd_store_get(slot, plain, sizeof(plain), &plain_len) != PASSWD_STORE_OK) {
        status = NKEY_STATUS_ERR_STORAGE;
    } else {
        vhid_passwd_fields_t fields;
        if (vhid_passwd_parse_full(plain, plain_len, &fields) != 0) {
            status = NKEY_STATUS_ERR_STORAGE;
        } else {
            uint8_t typed_len = fields.password_len;
            memcpy(typed, fields.password, typed_len);
            if ((flags & 0x01u) != 0) {
                if ((uint16_t)typed_len + 1u > 255u) {
                    status = NKEY_STATUS_ERR_BAD_PARAM;
                } else {
                    typed[typed_len++] = 0x0du;
                }
            }
            if (status == NKEY_STATUS_OK) {
#ifndef ENABLE_EMULATION
                add_keyboard_buffer(CONST_BYTE_ARRAY(typed, typed_len), true);
#else
                (void)typed_len;
#endif
            }
        }
    }
    memset(typed, 0, sizeof(typed));
    memset(plain, 0, sizeof(plain));
    return status;
}

static vhid_exec_t exec_status(uint8_t status) {
    vhid_exec_t out;
    memset(&out, 0, sizeof(out));
    out.status = status;
    return out;
}

static vhid_exec_t exec_pending_biz(vhid_auth_kind_t kind, const uint8_t *data, uint16_t len);

static bool biz_kind(vhid_auth_kind_t kind) {
    return kind == VHID_AUTH_INDEX_PUT || kind == VHID_AUTH_INDEX_DEL ||
           kind == VHID_AUTH_PASSWD_WRITE || kind == VHID_AUTH_PASSWD_DELETE ||
           kind == VHID_AUTH_PASSWD_TYPE || kind == VHID_AUTH_SSH_CREATE ||
           kind == VHID_AUTH_SSH_DELETE || kind == VHID_AUTH_SSH_SIGN;
}

/* Same 16B layout as rescue_select (proto DEV_INFO). */
static void build_dev_info(uint8_t *out, uint16_t *out_len) {
    uint8_t *p = out;
    *p++ = (uint8_t)NKEY_DEV_MCU;
    *p++ = PICO_PRODUCT;
    *p++ = PICO_VERSION_MAJOR;
    *p++ = PICO_VERSION_MINOR;
    memcpy(p, pico_serial.id, 8);
    p += 8;
    put_uint32_be(NKEY_BUILD_PATCH, p);
    p += 4;
    *out_len = (uint16_t)(p - out);
}

static bool begin_auth(uint32_t cid, uint8_t cmd1, uint8_t cmd2, vhid_auth_kind_t kind) {
    if (g_auth.active) {
        send_resp(cid, cmd1, cmd2, NKEY_STATUS_ERR_BUSY, NULL, 0, false);
        return false;
    }
    uint8_t timeout_s = (uint8_t)button_timeout_seconds();
    if (timeout_s == 0) {
        timeout_s = 10;
    }
    uint8_t pdata[3] = { cmd1, cmd2, timeout_s };
    send_evt(NKEY_EVT_AUTH_PROMPT, pdata, 3);
    memset(&g_auth, 0, sizeof(g_auth));
    g_auth.active = true;
    g_auth.host_cid = cid;
    g_auth.cmd1 = cmd1;
    g_auth.cmd2 = cmd2;
    g_auth.kind = kind;
    g_auth.deadline_ms = board_millis() + (uint32_t)timeout_s * 1000u;
    button_set_wait_feedback(true);
    button_wait_start_timeout(timeout_s);
    return true;
}

static void finish_auth(uint8_t result, uint8_t status) {
    if (!g_auth.active) {
        return;
    }
    uint8_t edata[3] = { g_auth.cmd1, g_auth.cmd2, result };
    send_evt(NKEY_EVT_AUTH_RESULT, edata, 3);

    if (status == NKEY_STATUS_OK && result == 0x00) {
        if (g_auth.kind == VHID_AUTH_MAINT_OPEN) {
            maintenance_open();
            g_maint_known_active = true;
            uint16_t rem = maintenance_remaining_s();
            uint8_t body[2];
            put_remaining_be(body, rem);
            send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_OK, body, 2, false);
            emit_maint_changed(0x01, rem);
        } else if (g_auth.kind == VHID_AUTH_PHY_WRITE) {
#ifndef ENABLE_EMULATION
            if (phy_validate_tlv(g_auth.phy_tlv, g_auth.phy_len) != PICOKEYS_OK) {
                send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_ERR_BAD_PARAM,
                          NULL, 0, false);
            } else {
                phy_data_t incoming;
                int ret = phy_unserialize_data(
                    CONST_BYTE_ARRAY(g_auth.phy_tlv, g_auth.phy_len), &incoming);
                if (ret != PICOKEYS_OK) {
                    send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_ERR_BAD_PARAM,
                              NULL, 0, false);
                } else {
                    phy_data = incoming;
                    if (phy_save() != PICOKEYS_OK) {
                        send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2,
                                  NKEY_STATUS_ERR_STORAGE, NULL, 0, false);
                    } else {
                        send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_OK, NULL, 0,
                                  false);
                    }
                }
            }
#else
            send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_ERR_UNSUPPORTED_CMD,
                      NULL, 0, false);
#endif
        } else if (biz_kind(g_auth.kind)) {
            vhid_exec_t out = exec_pending_biz(g_auth.kind, g_auth.payload, g_auth.payload_len);
            send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, out.status,
                      out.len > 0u ? out.data : NULL, out.len, false);
            if (out.status == NKEY_STATUS_OK) {
                batch_auth_arm();
            }
            memset(&out, 0, sizeof(out));
        } else {
            send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, NKEY_STATUS_OK, NULL, 0, false);
        }
    } else {
        send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, status, NULL, 0, false);
    }

    g_auth.active = false;
    g_auth.phy_len = 0;
    g_auth.payload_len = 0;
    button_set_wait_feedback(true);
}

static bool begin_biz_auth(uint32_t cid, uint8_t cmd1, uint8_t cmd2, vhid_auth_kind_t kind,
                           const uint8_t *data, uint16_t data_len) {
    if (data_len > VHID_AUTH_PAYLOAD_MAX) {
        send_resp(cid, cmd1, cmd2, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0, false);
        return false;
    }
    if (!begin_auth(cid, cmd1, cmd2, kind)) {
        return false;
    }
    if (data_len > 0u && data != NULL) {
        memcpy(g_auth.payload, data, data_len);
    }
    g_auth.payload_len = data_len;
    return true;
}

static void run_biz_or_auth(uint32_t cid, uint8_t cmd1, uint8_t cmd2, vhid_auth_kind_t kind,
                            const uint8_t *data, uint16_t data_len) {
    if (biz_auth_may_skip()) {
        vhid_exec_t out = exec_pending_biz(kind, data, data_len);
        send_resp(cid, cmd1, cmd2, out.status, out.len > 0u ? out.data : NULL, out.len, false);
        if (out.status == NKEY_STATUS_OK) {
            batch_auth_arm();
        }
        memset(&out, 0, sizeof(out));
        return;
    }
    (void)begin_biz_auth(cid, cmd1, cmd2, kind, data, data_len);
}

static void handle_chan_status(uint32_t cid, bool is_encrypted) {
    if (is_encrypted) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_STATUS, NKEY_STATUS_ERR_INVALID_STATE,
                  NULL, 0, false);
        return;
    }
    uint8_t body[7];
    if (chan_sec_established()) {
        body[0] = 0x01;
        body[1] = NKEY_CIPHER_SUITE_P256_HKDF_AES128GCM;
        uint32_t kid = chan_sec_key_id();
        body[2] = (uint8_t)(kid >> 24);
        body[3] = (uint8_t)(kid >> 16);
        body[4] = (uint8_t)(kid >> 8);
        body[5] = (uint8_t)kid;
        body[6] = 0x01;
    } else {
        memset(body, 0, sizeof(body));
        body[6] = 0x01;
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_STATUS, NKEY_STATUS_OK, body, 7, false);
}

static void handle_chan_exchange(uint32_t cid, const uint8_t *data, uint16_t data_len,
                                 bool is_encrypted) {
    if (is_encrypted) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_ERR_INVALID_STATE,
                  NULL, 0, false);
        return;
    }
    if (data_len == 17u && data != NULL && data[0] == NKEY_CHAN_EXCHANGE_CONFIRM) {
        if (chan_sec_commit_pending(data + 1) != 0) {
            send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_ERR_CRYPTO, NULL, 0,
                      false);
        } else {
            send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_OK, NULL, 0, false);
        }
        return;
    }
    if (data_len != 82u || data == NULL || data[0] != NKEY_CIPHER_SUITE_P256_HKDF_AES128GCM) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    uint8_t resp_body[97];
    if (chan_exchange_device(data + 1, data + 66, resp_body) != 0) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_ERR_CRYPTO, NULL, 0,
                  false);
        return;
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_EXCHANGE, NKEY_STATUS_OK, resp_body, 97, false);
}

static void handle_chan_challenge(uint32_t cid, const uint8_t *data, uint16_t data_len,
                                  bool is_encrypted) {
    if (!is_encrypted) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_CHALLENGE, NKEY_STATUS_ERR_INVALID_STATE,
                  NULL, 0, false);
        return;
    }
    if (data_len < 1u || data_len > 64u || data == NULL) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_CHALLENGE, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  true);
        return;
    }
    uint8_t out[64];
    for (uint16_t i = 0; i < data_len; i++) {
        out[i] = (uint8_t)~data[i];
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_CHALLENGE, NKEY_STATUS_OK, out, data_len, true);
}

static void handle_chan_close(uint32_t cid, bool is_encrypted) {
    if (is_encrypted) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_CLOSE, NKEY_STATUS_ERR_INVALID_STATE, NULL, 0,
                  false);
        return;
    }
    chan_sec_clear();
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_CHAN_CLOSE, NKEY_STATUS_OK, NULL, 0, false);
}

/* Runs before MAINT_OPEN. Does not touch the maintenance window. */
static void handle_fido_prep(uint32_t cid) {
    if (ef_keydev == NULL) {
        init_fido();
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_FIDO_PREP, NKEY_STATUS_OK, NULL, 0, false);
}

static void handle_maint_open(uint32_t cid) {
    sync_maint_edge();
    if (maintenance_active()) {
        if (!maintenance_refresh()) {
            send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_MAINT_OPEN, NKEY_STATUS_ERR_INVALID_STATE,
                      NULL, 0, false);
            return;
        }
        g_maint_known_active = true;
        uint16_t rem = maintenance_remaining_s();
        uint8_t body[2];
        put_remaining_be(body, rem);
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_MAINT_OPEN, NKEY_STATUS_OK, body, 2, false);
        emit_maint_changed(0x01, rem);
        return;
    }
    (void)begin_auth(cid, NKEY_CMD1_MAINT, NKEY_CMD2_MAINT_OPEN, VHID_AUTH_MAINT_OPEN);
}

static void handle_maint_close(uint32_t cid) {
    sync_maint_edge();
    maintenance_close();
    g_maint_known_active = false;
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_MAINT_CLOSE, NKEY_STATUS_OK, NULL, 0, false);
    emit_maint_changed(0x00, 0);
}

static void handle_phy_read(uint32_t cid) {
#ifndef ENABLE_EMULATION
    uint8_t buf[PHY_MAX_SIZE];
    byte_buffer_t output = BYTE_BUFFER(buf, PHY_MAX_SIZE);
    if (phy_serialize_data(&phy_data, &output) != PICOKEYS_OK) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_READ, NKEY_STATUS_ERR_STORAGE, NULL, 0,
                  false);
        return;
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_READ, NKEY_STATUS_OK, buf,
              (uint16_t)output.len, false);
#else
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_READ, NKEY_STATUS_ERR_UNSUPPORTED_CMD, NULL, 0,
              false);
#endif
}

static void handle_phy_write(uint32_t cid, const uint8_t *data, uint16_t data_len) {
#ifndef ENABLE_EMULATION
    if (data_len == 0u || data_len > PHY_MAX_SIZE || data == NULL) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_WRITE, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    if (phy_validate_tlv(data, data_len) != PICOKEYS_OK) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_WRITE, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    if (!begin_auth(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_WRITE, VHID_AUTH_PHY_WRITE)) {
        return;
    }
    memcpy(g_auth.phy_tlv, data, data_len);
    g_auth.phy_len = data_len;
#else
    (void)data;
    (void)data_len;
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_PHY_WRITE, NKEY_STATUS_ERR_UNSUPPORTED_CMD, NULL, 0,
              false);
#endif
}

/* LIST only surfaces passwd/ssh; other entry_type ignored. */
static bool index_stored_type_listable(uint8_t stored) {
    return stored == INDEX_TYPE_SSH || stored == INDEX_TYPE_PASSWD;
}

static void handle_index_list(uint32_t cid, const uint8_t *data, uint16_t data_len) {
    if (data_len < 2u || data == NULL) {
        send_resp(cid, NKEY_CMD1_INDEX, NKEY_CMD2_INDEX_LIST, NKEY_STATUS_ERR_BAD_PARAM,
                  (const uint8_t *)"need offset+limit", 17, false);
        return;
    }
    uint8_t offset = data[0];
    uint8_t limit = data[1];

    uint16_t total = 0;
    uint16_t slot = 0;
    index_rec_t rec;
    while (index_store_next(slot, &slot, &rec, NULL, NULL)) {
        if (index_stored_type_listable(rec.entry_type) && total < 255u) {
            total++;
        }
        slot = (uint16_t)(slot + 1u);
    }

    uint16_t pos = 2;
    g_list_body[0] = (uint8_t)total;
    g_list_body[1] = 0;
    if (limit == 0u || offset >= total) {
        send_resp(cid, NKEY_CMD1_INDEX, NKEY_CMD2_INDEX_LIST, NKEY_STATUS_OK, g_list_body, 2,
                  false);
        return;
    }

    uint16_t seen = 0;
    uint8_t count = 0;
    slot = 0;
    while (index_store_next(slot, &slot, &rec, NULL, NULL)) {
        if (!index_stored_type_listable(rec.entry_type)) {
            slot = (uint16_t)(slot + 1u);
            continue;
        }
        if (seen < offset) {
            seen++;
            slot = (uint16_t)(slot + 1u);
            continue;
        }
        if (count >= limit) {
            break;
        }
        uint16_t entry_len = (uint16_t)(36u + rec.tlv_len);
        if (entry_len > INDEX_LIST_ENTRY_MAX || rec.tlv_len > (INDEX_LIST_ENTRY_MAX - 36u)) {
            send_resp(cid, NKEY_CMD1_INDEX, NKEY_CMD2_INDEX_LIST, NKEY_STATUS_ERR_BAD_PARAM,
                      NULL, 0, false);
            return;
        }
        if ((uint32_t)pos + entry_len > VHID_LIST_BODY_MAX) {
            if (count == 0u) {
                send_resp(cid, NKEY_CMD1_INDEX, NKEY_CMD2_INDEX_LIST, NKEY_STATUS_ERR_STORAGE,
                          NULL, 0, false);
                return;
            }
            break;
        }
        g_list_body[pos++] = rec.entry_type;
        g_list_body[pos++] = rec.flags;
        memcpy(g_list_body + pos, rec.record_id, INDEX_RECORD_ID_LEN);
        pos = (uint16_t)(pos + INDEX_RECORD_ID_LEN);
        g_list_body[pos++] = (uint8_t)(rec.tlv_len >> 8);
        g_list_body[pos++] = (uint8_t)(rec.tlv_len & 0xffu);
        if (rec.tlv_len > 0u && rec.tlv != NULL) {
            memcpy(g_list_body + pos, rec.tlv, rec.tlv_len);
            pos = (uint16_t)(pos + rec.tlv_len);
        }
        count++;
        seen++;
        slot = (uint16_t)(slot + 1u);
    }
    g_list_body[1] = count;
    send_resp(cid, NKEY_CMD1_INDEX, NKEY_CMD2_INDEX_LIST, NKEY_STATUS_OK, g_list_body, pos,
              false);
}

typedef struct {
    const uint8_t *id;
    const uint8_t *name;
    uint8_t name_len;
    const uint8_t *display;
    uint8_t display_len;
} vhid_passwd_meta_t;

static int vhid_passwd_parse_meta(const uint8_t *plain, uint16_t len, vhid_passwd_meta_t *out) {
    memset(out, 0, sizeof(*out));
    uint16_t pos = 0;
    for (uint8_t tag = 0x01; tag <= 0x04; tag++) {
        if ((uint16_t)(pos + 2u) > len) {
            return -1;
        }
        if (plain[pos] != tag) {
            return -1;
        }
        uint8_t field_len = plain[pos + 1];
        pos = (uint16_t)(pos + 2u);
        if ((uint16_t)(pos + field_len) > len) {
            return -1;
        }
        const uint8_t *value = plain + pos;
        if (tag == 0x01u) {
            if (field_len != 8u) {
                return -1;
            }
            out->id = value;
        } else if (tag == 0x02u) {
            if (field_len > PASSWD_NAME_MAX) {
                return -1;
            }
            out->name = value;
            out->name_len = field_len;
        } else if (tag == 0x03u) {
            if (field_len > PASSWD_DISPLAY_MAX) {
                return -1;
            }
            out->display = value;
            out->display_len = field_len;
        }
        /* tag 0x04 password: skip value; not returned on LIST */
        pos = (uint16_t)(pos + field_len);
    }
    if (pos != len || out->id == NULL) {
        return -1;
    }
    return 0;
}

static void handle_passwd_list(uint32_t cid, const uint8_t *data, uint16_t data_len) {
    if (data_len < 2u || data == NULL) {
        send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_ERR_BAD_PARAM,
                  (const uint8_t *)"need offset+limit", 17, false);
        return;
    }
    uint8_t offset = data[0];
    uint8_t limit = data[1];
    if (!passwd_store_ensure()) {
        send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_ERR_STORAGE,
                  NULL, 0, false);
        return;
    }
    uint16_t slot_max = passwd_store_slot_max();

    uint16_t total = 0;
    for (uint16_t s = 0; s < slot_max; s++) {
        if (passwd_store_exists(s) && total < 255u) {
            total++;
        }
    }

    uint16_t pos = 2;
    g_list_body[0] = (uint8_t)total;
    g_list_body[1] = 0;
    if (limit == 0u || offset >= total) {
        send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_OK, g_list_body, 2,
                  false);
        return;
    }

    uint8_t plain[PASSWD_PLAIN_MAX];
    uint16_t seen = 0;
    uint8_t count = 0;
    for (uint16_t s = 0; s < slot_max; s++) {
        if (!passwd_store_exists(s)) {
            continue;
        }
        if (seen < offset) {
            seen++;
            continue;
        }
        if (count >= limit) {
            break;
        }
        uint16_t plain_len = 0;
        if (passwd_store_get(s, plain, sizeof(plain), &plain_len) != PASSWD_STORE_OK) {
            memset(plain, 0, sizeof(plain));
            continue;
        }
        vhid_passwd_meta_t meta;
        if (vhid_passwd_parse_meta(plain, plain_len, &meta) != 0) {
            memset(plain, 0, sizeof(plain));
            send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_ERR_STORAGE,
                      NULL, 0, false);
            return;
        }
        uint16_t entry_len =
            (uint16_t)(1u + 8u + 1u + meta.name_len + 1u + meta.display_len);
        if (entry_len > PASSWD_LIST_ENTRY_MAX || s > 255u) {
            memset(plain, 0, sizeof(plain));
            send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_ERR_BAD_PARAM,
                      NULL, 0, false);
            return;
        }
        if ((uint32_t)pos + entry_len > VHID_LIST_BODY_MAX) {
            memset(plain, 0, sizeof(plain));
            if (count == 0u) {
                send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_ERR_STORAGE,
                          NULL, 0, false);
                return;
            }
            break;
        }
        g_list_body[pos++] = (uint8_t)s;
        memcpy(g_list_body + pos, meta.id, 8);
        pos = (uint16_t)(pos + 8u);
        g_list_body[pos++] = meta.name_len;
        if (meta.name_len > 0u && meta.name != NULL) {
            memcpy(g_list_body + pos, meta.name, meta.name_len);
            pos = (uint16_t)(pos + meta.name_len);
        }
        g_list_body[pos++] = meta.display_len;
        if (meta.display_len > 0u && meta.display != NULL) {
            memcpy(g_list_body + pos, meta.display, meta.display_len);
            pos = (uint16_t)(pos + meta.display_len);
        }
        memset(plain, 0, sizeof(plain));
        count++;
        seen++;
    }
    g_list_body[1] = count;
    send_resp(cid, NKEY_CMD1_PASSWD, NKEY_CMD2_PASSWD_LIST, NKEY_STATUS_OK, g_list_body, pos,
              false);
}

static bool ssh_text_ok(const uint8_t *p, uint8_t n) {
    for (uint8_t i = 0; i < n; i++) {
        if (p[i] <= 0x1fu) {
            return false;
        }
    }
    return true;
}

typedef struct {
    const uint8_t *user_id;
    const uint8_t *rp_id;
    uint8_t rp_len;
    const uint8_t *user_name;
    uint8_t user_name_len;
    const uint8_t *display_name;
    uint8_t display_len;
} vhid_ssh_tlv_t;

static int parse_ssh_tlv(const uint8_t *tlv, uint16_t len, vhid_ssh_tlv_t *out) {
    uint16_t pos = 0;
    memset(out, 0, sizeof(*out));
    if (tlv == NULL || len > SSH_TLV_MAX) {
        return -1;
    }
    for (uint8_t tag = 0x01u; tag <= 0x04u; tag++) {
        uint8_t field_len;
        const uint8_t *value;
        if ((uint16_t)(pos + 2u) > len || tlv[pos] != tag) {
            return -1;
        }
        field_len = tlv[pos + 1];
        pos = (uint16_t)(pos + 2u);
        if ((uint16_t)(pos + field_len) > len) {
            return -1;
        }
        value = tlv + pos;
        if (tag == 0x01u) {
            if (field_len != SSH_USER_ID_LEN) {
                return -1;
            }
            out->user_id = value;
        } else if (tag == 0x02u) {
            if (field_len < 1u || field_len > SSH_RP_ID_MAX || !ssh_text_ok(value, field_len)) {
                return -1;
            }
            out->rp_id = value;
            out->rp_len = field_len;
        } else if (tag == 0x03u) {
            if (field_len > SSH_USER_NAME_MAX || !ssh_text_ok(value, field_len)) {
                return -1;
            }
            out->user_name = value;
            out->user_name_len = field_len;
        } else {
            if (field_len > SSH_DISPLAY_MAX || !ssh_text_ok(value, field_len)) {
                return -1;
            }
            out->display_name = value;
            out->display_len = field_len;
        }
        pos = (uint16_t)(pos + field_len);
    }
    if (pos != len || out->user_id == NULL) {
        return -1;
    }
    return 0;
}

static uint8_t store_status_ssh(int rc) {
    if (rc == SSH_RES_OK) {
        return NKEY_STATUS_OK;
    }
    if (rc == SSH_RES_EXISTS || rc == SSH_RES_BAD_PARAM || rc == SSH_RES_AMBIGUOUS) {
        return NKEY_STATUS_ERR_BAD_PARAM;
    }
    if (rc == SSH_RES_CRYPTO) {
        return NKEY_STATUS_ERR_CRYPTO;
    }
    if (rc == SSH_RES_LOCKED) {
        return NKEY_STATUS_ERR_INVALID_STATE;
    }
    if (rc == SSH_RES_NOT_FOUND || rc == SSH_RES_FULL || rc == SSH_RES_STORAGE) {
        return NKEY_STATUS_ERR_STORAGE;
    }
    return NKEY_STATUS_ERR_BAD_PARAM;
}

static vhid_exec_t exec_ssh_create(const uint8_t *data, uint16_t len) {
    vhid_ssh_tlv_t fields;
    uint8_t pubkey[SSH_PUBKEY_LEN];
    vhid_exec_t out;
    int rc;
    int detail = 0;
    memset(&out, 0, sizeof(out));
    if (data == NULL || len < 3u || (data[0] & (uint8_t)~0x01u) != 0u) {
        out.status = NKEY_STATUS_ERR_BAD_PARAM;
        return out;
    }
    if (parse_ssh_tlv(data + 1, (uint16_t)(len - 1u), &fields) != 0) {
        out.status = NKEY_STATUS_ERR_BAD_PARAM;
        return out;
    }
    rc = ssh_resident_create((data[0] & 0x01u) != 0u, fields.user_id, fields.rp_id, fields.rp_len,
                          fields.user_name, fields.user_name_len, fields.display_name,
                          fields.display_len, pubkey, &detail);
    out.status = store_status_ssh(rc);
    if (out.status != NKEY_STATUS_OK && detail != 0) {
        uint16_t bits = (uint16_t)(int16_t)detail;
        out.data[0] = (uint8_t)(bits >> 8);
        out.data[1] = (uint8_t)bits;
        out.len = 2;
    }
    if (out.status == NKEY_STATUS_OK) {
        memcpy(out.data, fields.user_id, SSH_USER_ID_LEN);
        memcpy(out.data + SSH_USER_ID_LEN, pubkey, SSH_PUBKEY_LEN);
        out.len = (uint16_t)(SSH_USER_ID_LEN + SSH_PUBKEY_LEN);
    }
    memset(pubkey, 0, sizeof(pubkey));
    return out;
}

static vhid_exec_t exec_ssh_delete(const uint8_t *data, uint16_t len) {
    vhid_exec_t out;
    memset(&out, 0, sizeof(out));
    if (data == NULL || len != SSH_USER_ID_LEN) {
        out.status = NKEY_STATUS_ERR_BAD_PARAM;
        return out;
    }
    out.status = store_status_ssh(ssh_resident_delete(data));
    return out;
}

static vhid_exec_t exec_ssh_sign(const uint8_t *data, uint16_t len) {
    vhid_exec_t out;
    uint16_t challenge_len;
    memset(&out, 0, sizeof(out));
    if (data == NULL || len < SSH_USER_ID_LEN + 2u) {
        out.status = NKEY_STATUS_ERR_BAD_PARAM;
        return out;
    }
    challenge_len = (uint16_t)(((uint16_t)data[SSH_USER_ID_LEN] << 8) | data[SSH_USER_ID_LEN + 1u]);
    if (challenge_len < 1u || challenge_len > SSH_CHALLENGE_MAX ||
        (uint32_t)len != (uint32_t)SSH_USER_ID_LEN + 2u + challenge_len) {
        out.status = NKEY_STATUS_ERR_BAD_PARAM;
        return out;
    }
    out.status = store_status_ssh(ssh_resident_sign(data, data + SSH_USER_ID_LEN + 2u, challenge_len,
                                                 out.data));
    if (out.status == NKEY_STATUS_OK) {
        out.len = SSH_SIG_LEN;
    } else {
        memset(out.data, 0, sizeof(out.data));
    }
    return out;
}

static vhid_exec_t exec_pending_biz(vhid_auth_kind_t kind, const uint8_t *data, uint16_t len) {
    switch (kind) {
    case VHID_AUTH_INDEX_PUT:
        return exec_status(exec_index_put(data, len));
    case VHID_AUTH_INDEX_DEL:
        return exec_status(exec_index_del(data, len));
    case VHID_AUTH_PASSWD_WRITE:
        return exec_status(exec_passwd_write(data, len));
    case VHID_AUTH_PASSWD_DELETE:
        return exec_status(exec_passwd_delete(data, len));
    case VHID_AUTH_PASSWD_TYPE:
        return exec_status(exec_passwd_type(data, len));
    case VHID_AUTH_SSH_CREATE:
        return exec_ssh_create(data, len);
    case VHID_AUTH_SSH_DELETE:
        return exec_ssh_delete(data, len);
    case VHID_AUTH_SSH_SIGN:
        return exec_ssh_sign(data, len);
    default:
        return exec_status(NKEY_STATUS_ERR_INTERNAL);
    }
}

static void handle_ssh_list(uint32_t cid, const uint8_t *data, uint16_t data_len) {
    uint8_t offset;
    uint8_t limit;
    uint16_t total = 0;
    uint16_t slot = 0;
    uint16_t pos;
    uint16_t seen = 0;
    uint8_t count = 0;
    ssh_public_t item;
    if (data == NULL || data_len < 2u) {
        send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    offset = data[0];
    limit = data[1];
    for (;;) {
        int rc = ssh_resident_next(slot, &slot, &item);
        if (rc == SSH_RES_NOT_FOUND) {
            break;
        }
        if (rc != SSH_RES_OK) {
            send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, store_status_ssh(rc), NULL, 0, false);
            return;
        }
        if (total < 255u) {
            total++;
        }
        slot = (uint16_t)(slot + 1u);
    }
    pos = 2;
    g_list_body[0] = (uint8_t)total;
    g_list_body[1] = 0;
    if (limit == 0u || offset >= total) {
        send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, NKEY_STATUS_OK, g_list_body, 2, false);
        return;
    }
    slot = 0;
    for (;;) {
        uint16_t entry_len;
        int rc = ssh_resident_next(slot, &slot, &item);
        if (rc == SSH_RES_NOT_FOUND) {
            break;
        }
        if (rc != SSH_RES_OK) {
            send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, store_status_ssh(rc), NULL, 0, false);
            return;
        }
        if (seen < offset) {
            seen++;
            slot = (uint16_t)(slot + 1u);
            continue;
        }
        if (count >= limit) {
            break;
        }
        entry_len = (uint16_t)(SSH_USER_ID_LEN + SSH_PUBKEY_LEN + 1u + item.rp_len + 1u +
                               item.user_name_len + 1u + item.display_len);
        if (entry_len > SSH_LIST_ENTRY_MAX) {
            send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                      false);
            return;
        }
        if ((uint32_t)pos + entry_len > VHID_LIST_BODY_MAX) {
            if (count == 0u) {
                send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, NKEY_STATUS_ERR_STORAGE, NULL, 0,
                          false);
                return;
            }
            break;
        }
        memcpy(g_list_body + pos, item.user_id, SSH_USER_ID_LEN);
        pos = (uint16_t)(pos + SSH_USER_ID_LEN);
        memcpy(g_list_body + pos, item.pubkey, SSH_PUBKEY_LEN);
        pos = (uint16_t)(pos + SSH_PUBKEY_LEN);
        g_list_body[pos++] = item.rp_len;
        if (item.rp_len > 0u) {
            memcpy(g_list_body + pos, item.rp_id, item.rp_len);
            pos = (uint16_t)(pos + item.rp_len);
        }
        g_list_body[pos++] = item.user_name_len;
        if (item.user_name_len > 0u) {
            memcpy(g_list_body + pos, item.user_name, item.user_name_len);
            pos = (uint16_t)(pos + item.user_name_len);
        }
        g_list_body[pos++] = item.display_len;
        if (item.display_len > 0u) {
            memcpy(g_list_body + pos, item.display_name, item.display_len);
            pos = (uint16_t)(pos + item.display_len);
        }
        count++;
        seen++;
        slot = (uint16_t)(slot + 1u);
    }
    g_list_body[1] = count;
    send_resp(cid, NKEY_CMD1_SSH, NKEY_CMD2_SSH_LIST, NKEY_STATUS_OK, g_list_body, pos, false);
}

static void handle_reboot(uint32_t cid, const uint8_t *data, uint16_t data_len) {
    if (data_len != 1u || data == NULL) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_REBOOT, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    if (data[0] != 0x00u) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_REBOOT, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0,
                  false);
        return;
    }
    if (g_reboot_pending) {
        send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_REBOOT, NKEY_STATUS_ERR_BUSY, NULL, 0, false);
        return;
    }
    send_resp(cid, NKEY_CMD1_MAINT, NKEY_CMD2_REBOOT, NKEY_STATUS_OK, NULL, 0, false);
    g_reboot_pending = true;
    g_reboot_after_ms = board_millis() + 5u;
}

static void handle_req(uint32_t cid, const uint8_t *payload, uint16_t len, bool is_encrypted) {
    nkey_req_t req;
    if (!nkey_proto_parse_req(payload, len, &req)) {
        send_resp(cid, 0, 0, NKEY_STATUS_ERR_BAD_PARAM, (const uint8_t *)"short", 5, false);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_MAINT_OPEN) {
        if (req.data_len != 0u) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0, false);
            return;
        }
        handle_maint_open(cid);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_FIDO_PREP) {
        if (req.data_len != 0u) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0, false);
            return;
        }
        handle_fido_prep(cid);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_MAINT_CLOSE) {
        if (req.data_len != 0u) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0, false);
            return;
        }
        handle_maint_close(cid);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_PHY_READ) {
        if (req.data_len != 0u) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BAD_PARAM, NULL, 0, false);
            return;
        }
        handle_phy_read(cid);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_PHY_WRITE) {
        handle_phy_write(cid, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT &&
        (req.cmd2 == NKEY_CMD2_RECORD_IMPORT || req.cmd2 == NKEY_CMD2_RECORD_EXPORT)) {
        nkey_record_result_t rr = nkey_record_dispatch(req.cmd2, req.data, req.data_len, is_encrypted);
        send_resp(cid, req.cmd1, req.cmd2, rr.status, rr.body, rr.body_len, true);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_REBOOT) {
        handle_reboot(cid, req.data, req.data_len);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_CHAN_STATUS) {
        handle_chan_status(cid, is_encrypted);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_CHAN_EXCHANGE) {
        handle_chan_exchange(cid, req.data, req.data_len, is_encrypted);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_CHAN_CHALLENGE) {
        handle_chan_challenge(cid, req.data, req.data_len, is_encrypted);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_MAINT && req.cmd2 == NKEY_CMD2_CHAN_CLOSE) {
        handle_chan_close(cid, is_encrypted);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SYS && req.cmd2 == NKEY_CMD2_DEV_INFO) {
        uint8_t info[128];
        uint16_t info_len = 0;
        build_dev_info(info, &info_len);
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, info, info_len, false);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SYS && req.cmd2 == NKEY_CMD2_MAINT_STATUS) {
        sync_maint_edge();
        uint8_t body[3];
        bool active = maintenance_active();
        uint16_t rem = maintenance_remaining_s();
        body[0] = active ? 1u : 0u;
        body[1] = (uint8_t)(rem >> 8);
        body[2] = (uint8_t)rem;
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, body, 3, false);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_INDEX && req.cmd2 == NKEY_CMD2_INDEX_PUT) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_INDEX_PUT, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_INDEX && req.cmd2 == NKEY_CMD2_INDEX_DEL) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_INDEX_DEL, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_INDEX && req.cmd2 == NKEY_CMD2_INDEX_LIST) {
        handle_index_list(cid, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_PASSWD && req.cmd2 == NKEY_CMD2_PASSWD_WRITE) {
        if (!is_encrypted) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_INVALID_STATE, NULL, 0, false);
            return;
        }
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_PASSWD_WRITE, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_PASSWD && req.cmd2 == NKEY_CMD2_PASSWD_DELETE) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_PASSWD_DELETE, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_PASSWD && req.cmd2 == NKEY_CMD2_PASSWD_TYPE) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_PASSWD_TYPE, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_PASSWD && req.cmd2 == NKEY_CMD2_PASSWD_LIST) {
        handle_passwd_list(cid, req.data, req.data_len);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SSH && req.cmd2 == NKEY_CMD2_SSH_CREATE) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_SSH_CREATE, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_SSH && req.cmd2 == NKEY_CMD2_SSH_DELETE) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_SSH_DELETE, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_SSH && req.cmd2 == NKEY_CMD2_SSH_SIGN) {
        run_biz_or_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_SSH_SIGN, req.data, req.data_len);
        return;
    }
    if (req.cmd1 == NKEY_CMD1_SSH && req.cmd2 == NKEY_CMD2_SSH_LIST) {
        handle_ssh_list(cid, req.data, req.data_len);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_LED) {
        /* Independent LED test: ignore payload / TLV; green blink twice. */
        led_diag_blink_twice();
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, NULL, 0, false);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_BUTTON) {
        (void)begin_auth(cid, req.cmd1, req.cmd2, VHID_AUTH_DIAG_BUTTON);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_EXIT) {
        nkey_diag_post(DIAG_CMD_EXIT, 0, 0, NULL);
        if (g_auth.active) {
            cancel_button = true;
            finish_auth(0x02, NKEY_STATUS_ERR_AUTH_CANCELED);
        }
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, NULL, 0, false);
        return;
    }

    send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_UNSUPPORTED_CMD, NULL, 0, false);
}

void vendor_hid_init(void) {
    frame64_rx_init(&g_rx);
    chan_sec_clear();
    memset(&g_auth, 0, sizeof(g_auth));
    g_maint_known_active = false;
    g_batch_auth_armed = false;
    g_batch_auth_until_ms = 0;
    g_reboot_pending = false;
    g_reboot_after_ms = 0;
    g_tx_head = g_tx_tail = 0;
    g_def.pending = false;
    g_in_hid_cb = false;
    g_in_flash_yield = false;
}

bool vendor_hid_auth_pending(void) {
    return g_auth.active;
}

static void dispatch_deferred(void) {
    uint32_t cid;
    uint16_t len;
    bool encrypted;

    if (!g_def.pending || g_auth.active) {
        return;
    }
    cid = g_def.cid;
    len = g_def.len;
    encrypted = g_def.encrypted;
    if (len > 0u) {
        memcpy(g_exec, g_def.data, len);
    }
    g_def.pending = false;
    if (encrypted) {
        uint16_t plen = chan_decrypt(cid, g_exec, len, g_plain, sizeof(g_plain));
        if (plen == 0u) {
            send_crypto_fail(cid);
            return;
        }
        handle_req(cid, g_plain, plen, true);
    } else {
        handle_req(cid, g_exec, len, false);
    }
}

void vendor_hid_on_report(const uint8_t *report, uint16_t len) {
    g_in_hid_cb = true;
    if (report == NULL || len < FRAME64_SIZE) {
        g_in_hid_cb = false;
        return;
    }
    uint8_t frame[FRAME64_SIZE];
    memcpy(frame, report, FRAME64_SIZE);
    frame64_rx_set_time(&g_rx, board_millis());
    frame64_event_t ev = frame64_rx_ingest(&g_rx, frame);
    if (ev.kind == FRAME64_EVT_CANCEL) {
        if (g_auth.active && g_auth.host_cid == ev.cid) {
            cancel_button = true;
            finish_auth(0x02, NKEY_STATUS_ERR_AUTH_CANCELED);
        }
        g_in_hid_cb = false;
        return;
    }
    if (ev.kind == FRAME64_EVT_MESSAGE && !g_def.pending && ev.len <= FRAME64_MAX_PAYLOAD) {
        g_def.pending = true;
        g_def.encrypted = ev.is_encrypted;
        g_def.cid = ev.cid;
        g_def.len = ev.len;
        if (ev.len > 0u && ev.data != NULL) {
            memcpy(g_def.data, ev.data, ev.len);
        }
    }
    g_in_hid_cb = false;
}

void vendor_hid_task(void) {
    frame64_rx_tick(&g_rx, board_millis());
    sync_maint_edge();
    dispatch_deferred();

    if (g_auth.active) {
        uint32_t now = board_millis();
        if ((int32_t)(now - g_auth.deadline_ms) >= 0 || !is_req_button_pending()) {
            if (cancel_button) {
                finish_auth(0x02, NKEY_STATUS_ERR_AUTH_CANCELED);
            }
            else if ((int32_t)(now - g_auth.deadline_ms) >= 0) {
                finish_auth(0x01, NKEY_STATUS_ERR_AUTH_TIMEOUT);
            }
            else if (!is_req_button_pending()) {
                finish_auth(0x00, NKEY_STATUS_OK);
            }
        }
    }

    flush_tx();

#if defined(PICO_PLATFORM)
    if (g_reboot_pending && tx_count() == 0u &&
        (int32_t)(board_millis() - g_reboot_after_ms) >= 0) {
        watchdog_reboot(0, 0, 100);
    }
#endif
}

void vendor_hid_on_usb_reset(void) {
    chan_sec_clear();
    g_batch_auth_armed = false;
    g_batch_auth_until_ms = 0;
    g_def.pending = false;
}
