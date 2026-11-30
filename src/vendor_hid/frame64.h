/*
 * Custom Vendor HID Frame64 transport (pure byte-stream).
 * Spec: dev.design/custom_vendor_hid.frame.md
 *
 * This layer does not parse CMD1/CMD2/STATUS/EVT. Encryption is applied to the
 * reassembled wire buffer by the channel crypto helpers (chan_crypto.*).
 */

#ifndef NKEY_VENDOR_HID_FRAME64_H
#define NKEY_VENDOR_HID_FRAME64_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FRAME64_SIZE            64u
#define FRAME64_HDR_SIZE        8u
#define FRAME64_PAYLOAD_SIZE    56u
#define FRAME64_MAX_PAYLOAD     14336u  /* 56 + 255 * 56 */
#define FRAME64_SLOT_COUNT      4u
#define FRAME64_BAN_COUNT       16u
#define FRAME64_REASM_TIMEOUT_MS 500u

#define FRAME64_FLAG_IS_CONT    0x01u
#define FRAME64_FLAG_CANCEL     0x02u
#define FRAME64_FLAG_ENCRYPTED  0x04u
#define FRAME64_FLAG_RESERVED   0xF8u  /* bits 3..7 */

#define FRAME64_CID_HOST_RESERVED   0x00000000u
#define FRAME64_CID_DEV_RESERVED    0x80000000u

typedef enum {
    FRAME64_EVT_NONE = 0,
    FRAME64_EVT_MESSAGE,
    FRAME64_EVT_CANCEL
} frame64_evt_kind_t;

typedef struct {
    frame64_evt_kind_t kind;
    uint32_t cid;
    const uint8_t *data; /* valid until next ingest/tick; MESSAGE only */
    uint16_t len;
    bool is_encrypted;   /* FLAGS.ENCRYPTED for MESSAGE */
} frame64_event_t;

typedef struct {
    bool active;
    uint32_t cid;
    uint16_t expected_total;
    uint8_t expected_seq;
    uint16_t received;
    uint32_t last_ms;
    bool is_encrypted;
    uint8_t buf[FRAME64_MAX_PAYLOAD];
} frame64_slot_t;

typedef struct {
    frame64_slot_t slots[FRAME64_SLOT_COUNT];
    uint32_t banned[FRAME64_BAN_COUNT];
    uint8_t banned_count;
    uint8_t banned_head;
    uint32_t now_ms;
    uint8_t msg_buf[FRAME64_MAX_PAYLOAD]; /* single-frame delivery scratch */
} frame64_rx_t;

void frame64_rx_init(frame64_rx_t *rx);
void frame64_rx_set_time(frame64_rx_t *rx, uint32_t now_ms);
void frame64_rx_tick(frame64_rx_t *rx, uint32_t now_ms);
void frame64_rx_unregister_cid(frame64_rx_t *rx, uint32_t cid);

/* Ingest one 64-byte report. Returns MESSAGE, CANCEL, or NONE. */
frame64_event_t frame64_rx_ingest(frame64_rx_t *rx, const uint8_t frame[FRAME64_SIZE]);

/* Encode payload into consecutive 64-byte frames. Returns frame count, or 0 on error.
 * base_flags: typically 0 or FRAME64_FLAG_ENCRYPTED (IS_CONT applied automatically). */
size_t frame64_encode_ex(uint32_t cid, const uint8_t *data, uint16_t len, uint8_t base_flags,
                         uint8_t *out_frames, size_t out_frame_cap);

size_t frame64_encode(uint32_t cid, const uint8_t *data, uint16_t len,
                      uint8_t *out_frames, size_t out_frame_cap);

void frame64_encode_cancel(uint32_t cid, uint8_t out[FRAME64_SIZE]);

bool frame64_cid_is_reserved(uint32_t cid);
bool frame64_cid_is_host(uint32_t cid);
bool frame64_cid_is_device(uint32_t cid);

#ifdef __cplusplus
}
#endif

#endif /* NKEY_VENDOR_HID_FRAME64_H */
