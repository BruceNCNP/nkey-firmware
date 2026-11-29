/*
 * Custom Vendor HID driver + Phase-1 proto dispatcher.
 * Spec: custom_vendor_hid.frame.md / custom_vendor_hid.proto.md
 */

#include "vendor_hid.h"
#include "frame64.h"
#include "proto.h"

#include "picokeys.h"
#include "usb.h"
#include "pico_time.h"
#include "button.h"
#include "nkey_diag.h"
#include "maintenance.h"
#include "serial.h"

#include <stdio.h>
#include <string.h>

#ifndef ENABLE_EMULATION
#include "tusb.h"
#endif

#ifndef PICO_FIDO_VERSION_MAJOR
#define PICO_FIDO_VERSION_MAJOR 0
#endif
#ifndef PICO_FIDO_VERSION_MINOR
#define PICO_FIDO_VERSION_MINOR 0
#endif
#ifndef PICO_FIDO_VERSION_PATCH
#define PICO_FIDO_VERSION_PATCH 0
#endif

extern uint8_t ITF_HID_VENDOR;

static frame64_rx_t g_rx;
static uint32_t g_dev_cid = 0x80000001u;

typedef struct {
    bool active;
    uint32_t host_cid;
    uint8_t cmd1;
    uint8_t cmd2;
    uint32_t deadline_ms;
} vhid_auth_t;

static vhid_auth_t g_auth;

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

static void queue_frames(uint32_t cid, const uint8_t *payload, uint16_t len) {
    uint8_t tmp[16][FRAME64_SIZE];
    size_t n = frame64_encode(cid, payload, len, &tmp[0][0], 16);
    for (size_t i = 0; i < n; i++) {
        if (tx_count() + 1u >= VHID_TX_CAP) {
            break;
        }
        memcpy(g_tx_frames[g_tx_tail], tmp[i], FRAME64_SIZE);
        g_tx_tail = (g_tx_tail + 1u) % VHID_TX_CAP;
    }
}

static void send_resp(uint32_t cid, uint8_t cmd1, uint8_t cmd2, uint8_t status,
                      const uint8_t *data, uint16_t data_len) {
    uint8_t buf[FRAME64_MAX_PAYLOAD];
    uint16_t n = nkey_proto_encode_resp(buf, sizeof(buf), cmd1, cmd2, status, data, data_len);
    if (n == 0) {
        return;
    }
    queue_frames(cid, buf, n);
    frame64_rx_unregister_cid(&g_rx, cid);
}

static void send_evt(uint8_t cmd2, const uint8_t *data, uint16_t data_len) {
    uint8_t buf[64];
    uint16_t n = nkey_proto_encode_evt(buf, sizeof(buf), cmd2, data, data_len);
    if (n == 0) {
        return;
    }
    queue_frames(alloc_dev_cid(), buf, n);
}

static void build_dev_info(uint8_t *out, uint16_t *out_len) {
    /* Phase-1 layout (>56B) so multi-frame RESP is exercised. Not final product schema. */
    uint8_t *p = out;
    memcpy(p, "nKey", 4); p += 4;
    *p++ = (uint8_t)PICO_FIDO_VERSION_MAJOR;
    *p++ = (uint8_t)PICO_FIDO_VERSION_MINOR;
    *p++ = (uint8_t)PICO_FIDO_VERSION_PATCH;
    uint32_t build = 0;
#ifdef PICO_BUILD_NUMBER
    build = (uint32_t)PICO_BUILD_NUMBER;
#endif
    *p++ = (uint8_t)(build >> 24);
    *p++ = (uint8_t)(build >> 16);
    *p++ = (uint8_t)(build >> 8);
    *p++ = (uint8_t)build;
    memset(p, 0, 16);
    {
        size_t slen = strnlen(pico_serial_str, 15);
        memcpy(p, pico_serial_str, slen);
    }
    p += 16;
    memset(p, 0, 16);
    memcpy(p, "product=nkey", 12);
    p += 16;
    memset(p, 0, 16);
    memcpy(p, "mcu=RP2350", 10);
    p += 16;
    memcpy(p, "vendor-hid-phase1", 17);
    p += 17;
    *out_len = (uint16_t)(p - out);
}

static void finish_auth(uint8_t result, uint8_t status) {
    if (!g_auth.active) {
        return;
    }
    uint8_t edata[3] = { g_auth.cmd1, g_auth.cmd2, result };
    send_evt(NKEY_EVT_AUTH_RESULT, edata, 3);
    send_resp(g_auth.host_cid, g_auth.cmd1, g_auth.cmd2, status, NULL, 0);
    g_auth.active = false;
    button_set_wait_feedback(true);
#ifndef ENABLE_EMULATION
    /* Ensure LED leaves wait pattern via EXIT diag path later if needed. */
#endif
}

static void handle_req(uint32_t cid, const uint8_t *payload, uint16_t len) {
    nkey_req_t req;
    if (!nkey_proto_parse_req(payload, len, &req)) {
        send_resp(cid, 0, 0, NKEY_STATUS_ERR_BAD_PARAM, (const uint8_t *)"short", 5);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SSH) {
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_UNSUPPORTED_CMD, NULL, 0);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SYS && req.cmd2 == NKEY_CMD2_DEV_INFO) {
        uint8_t info[128];
        uint16_t info_len = 0;
        build_dev_info(info, &info_len);
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, info, info_len);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SYS && req.cmd2 == NKEY_CMD2_MAINT_STATUS) {
        uint8_t body[3];
        bool active = maintenance_active();
        uint16_t rem = maintenance_remaining_s();
        body[0] = active ? 1u : 0u;
        body[1] = (uint8_t)(rem >> 8);
        body[2] = (uint8_t)rem;
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, body, 3);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_SYS &&
        (req.cmd2 == NKEY_CMD2_INDEX_LIST || req.cmd2 == NKEY_CMD2_PASSWD_LIST)) {
        if (req.data_len < 2u) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BAD_PARAM,
                      (const uint8_t *)"need offset+limit", 17);
            return;
        }
        uint8_t body[2] = { 0, 0 }; /* total=0 count=0 — Phase-1 empty list */
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, body, 2);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_LED) {
        /* Temporary RAM preview; best-effort post to Core0 mailbox. */
        nkey_diag_post(DIAG_CMD_LED_STATIC, 0, 0, NULL);
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, NULL, 0);
        return;
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_BUTTON) {
        if (g_auth.active) {
            send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_BUSY, NULL, 0);
            return;
        }
        uint8_t timeout_s = (uint8_t)button_timeout_seconds();
        if (timeout_s == 0) {
            timeout_s = 10;
        }
        uint8_t pdata[3] = { req.cmd1, req.cmd2, timeout_s };
        send_evt(NKEY_EVT_AUTH_PROMPT, pdata, 3);
        g_auth.active = true;
        g_auth.host_cid = cid;
        g_auth.cmd1 = req.cmd1;
        g_auth.cmd2 = req.cmd2;
        g_auth.deadline_ms = board_millis() + (uint32_t)timeout_s * 1000u;
        button_set_wait_feedback(true);
        button_wait_start_timeout(timeout_s);
        return; /* RESP after press/timeout/cancel */
    }

    if (req.cmd1 == NKEY_CMD1_DIAG && req.cmd2 == NKEY_CMD2_DIAG_EXIT) {
        nkey_diag_post(DIAG_CMD_EXIT, 0, 0, NULL);
        if (g_auth.active) {
            cancel_button = true;
            finish_auth(0x02, NKEY_STATUS_ERR_AUTH_CANCELED);
        }
        send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_OK, NULL, 0);
        return;
    }

    /* 0x01 / 0x10 / 0x11 placeholders and unknown cmds */
    send_resp(cid, req.cmd1, req.cmd2, NKEY_STATUS_ERR_UNSUPPORTED_CMD, NULL, 0);
}

void vendor_hid_init(void) {
    frame64_rx_init(&g_rx);
    memset(&g_auth, 0, sizeof(g_auth));
    g_tx_head = g_tx_tail = 0;
}

bool vendor_hid_auth_pending(void) {
    return g_auth.active;
}

void vendor_hid_on_report(const uint8_t *report, uint16_t len) {
    if (report == NULL || len < FRAME64_SIZE) {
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
        return;
    }
    if (ev.kind == FRAME64_EVT_MESSAGE) {
        handle_req(ev.cid, ev.data, ev.len);
    }
}

void vendor_hid_task(void) {
    frame64_rx_tick(&g_rx, board_millis());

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
                /* Button subsystem completed without cancel → treat as confirmed. */
                finish_auth(0x00, NKEY_STATUS_OK);
            }
        }
    }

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
