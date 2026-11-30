/*
 * Custom Vendor HID Frame64 transport.
 * Spec: dev.design/custom_vendor_hid.frame.md
 */

#include "frame64.h"

#include <string.h>

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

bool frame64_cid_is_reserved(uint32_t cid) {
    return cid == FRAME64_CID_HOST_RESERVED || cid == FRAME64_CID_DEV_RESERVED;
}

bool frame64_cid_is_host(uint32_t cid) {
    return !frame64_cid_is_reserved(cid) && (cid & 0x80000000u) == 0u;
}

bool frame64_cid_is_device(uint32_t cid) {
    return !frame64_cid_is_reserved(cid) && (cid & 0x80000000u) != 0u;
}

static bool is_banned(const frame64_rx_t *rx, uint32_t cid) {
    for (uint8_t i = 0; i < rx->banned_count; i++) {
        uint8_t idx = (uint8_t)((rx->banned_head + FRAME64_BAN_COUNT - rx->banned_count + i) %
                                FRAME64_BAN_COUNT);
        if (rx->banned[idx] == cid) {
            return true;
        }
    }
    return false;
}

static void ban_cid(frame64_rx_t *rx, uint32_t cid) {
    if (is_banned(rx, cid)) {
        return;
    }
    rx->banned[rx->banned_head] = cid;
    rx->banned_head = (uint8_t)((rx->banned_head + 1u) % FRAME64_BAN_COUNT);
    if (rx->banned_count < FRAME64_BAN_COUNT) {
        rx->banned_count++;
    }
}

static frame64_slot_t *find_slot(frame64_rx_t *rx, uint32_t cid) {
    for (uint8_t i = 0; i < FRAME64_SLOT_COUNT; i++) {
        if (rx->slots[i].active && rx->slots[i].cid == cid) {
            return &rx->slots[i];
        }
    }
    return NULL;
}

static frame64_slot_t *alloc_slot(frame64_rx_t *rx, uint32_t cid) {
    frame64_slot_t *existing = find_slot(rx, cid);
    if (existing) {
        existing->active = false;
        return existing;
    }
    for (uint8_t i = 0; i < FRAME64_SLOT_COUNT; i++) {
        if (!rx->slots[i].active) {
            return &rx->slots[i];
        }
    }
    return NULL;
}

static void clear_slot(frame64_slot_t *slot) {
    if (slot) {
        slot->active = false;
        slot->cid = 0;
        slot->expected_total = 0;
        slot->expected_seq = 0;
        slot->received = 0;
        slot->last_ms = 0;
        slot->is_encrypted = false;
    }
}

void frame64_rx_init(frame64_rx_t *rx) {
    memset(rx, 0, sizeof(*rx));
}

void frame64_rx_set_time(frame64_rx_t *rx, uint32_t now_ms) {
    rx->now_ms = now_ms;
}

void frame64_rx_tick(frame64_rx_t *rx, uint32_t now_ms) {
    rx->now_ms = now_ms;
    for (uint8_t i = 0; i < FRAME64_SLOT_COUNT; i++) {
        frame64_slot_t *slot = &rx->slots[i];
        if (!slot->active) {
            continue;
        }
        if ((uint32_t)(now_ms - slot->last_ms) > FRAME64_REASM_TIMEOUT_MS) {
            clear_slot(slot);
        }
    }
}

void frame64_rx_unregister_cid(frame64_rx_t *rx, uint32_t cid) {
    frame64_slot_t *slot = find_slot(rx, cid);
    clear_slot(slot);
    ban_cid(rx, cid);
}

static frame64_event_t evt_none(void) {
    frame64_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FRAME64_EVT_NONE;
    return e;
}

static frame64_event_t evt_cancel(uint32_t cid) {
    frame64_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FRAME64_EVT_CANCEL;
    e.cid = cid;
    return e;
}

static frame64_event_t evt_message(uint32_t cid, const uint8_t *data, uint16_t len, bool enc) {
    frame64_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FRAME64_EVT_MESSAGE;
    e.cid = cid;
    e.data = data;
    e.len = len;
    e.is_encrypted = enc;
    return e;
}

frame64_event_t frame64_rx_ingest(frame64_rx_t *rx, const uint8_t frame[FRAME64_SIZE]) {
    uint32_t cid = rd_be32(&frame[0]);
    uint8_t flags = frame[4];
    uint16_t bcnt = rd_be16(&frame[5]);
    uint8_t seq = frame[7];
    const uint8_t *payload = &frame[8];

    if ((flags & FRAME64_FLAG_RESERVED) != 0u) {
        return evt_none();
    }
    if (frame64_cid_is_reserved(cid) || is_banned(rx, cid)) {
        return evt_none();
    }

    if ((flags & FRAME64_FLAG_CANCEL) != 0u) {
        clear_slot(find_slot(rx, cid));
        return evt_cancel(cid);
    }

    bool is_encrypted = (flags & FRAME64_FLAG_ENCRYPTED) != 0u;
    bool is_cont = (flags & FRAME64_FLAG_IS_CONT) != 0u;

    if (!is_cont) {
        if (seq != 0x00u) {
            return evt_none();
        }
        if (bcnt > FRAME64_MAX_PAYLOAD) {
            return evt_none();
        }
        if (is_encrypted && bcnt < 28u) {
            return evt_none();
        }
        if (bcnt <= FRAME64_PAYLOAD_SIZE) {
            memcpy(rx->msg_buf, payload, bcnt);
            return evt_message(cid, rx->msg_buf, bcnt, is_encrypted);
        }
        frame64_slot_t *slot = alloc_slot(rx, cid);
        if (!slot) {
            return evt_none();
        }
        slot->active = true;
        slot->cid = cid;
        slot->expected_total = bcnt;
        slot->expected_seq = 0x01u;
        slot->received = FRAME64_PAYLOAD_SIZE;
        slot->last_ms = rx->now_ms;
        slot->is_encrypted = is_encrypted;
        memcpy(slot->buf, payload, FRAME64_PAYLOAD_SIZE);
        return evt_none();
    }

    /* Continuation frame */
    if (seq == 0x00u) {
        clear_slot(find_slot(rx, cid));
        return evt_none();
    }
    frame64_slot_t *slot = find_slot(rx, cid);
    if (!slot) {
        return evt_none();
    }
    if (seq != slot->expected_seq || bcnt != slot->expected_total ||
        is_encrypted != slot->is_encrypted) {
        clear_slot(slot);
        return evt_none();
    }
    uint16_t take = (uint16_t)(slot->expected_total - slot->received);
    if (take > FRAME64_PAYLOAD_SIZE) {
        take = FRAME64_PAYLOAD_SIZE;
    }
    memcpy(slot->buf + slot->received, payload, take);
    slot->received = (uint16_t)(slot->received + take);
    slot->expected_seq = (uint8_t)(slot->expected_seq + 1u);
    slot->last_ms = rx->now_ms;

    if (slot->received == slot->expected_total) {
        uint16_t total = slot->expected_total;
        bool enc = slot->is_encrypted;
        memcpy(rx->msg_buf, slot->buf, total);
        clear_slot(slot);
        return evt_message(cid, rx->msg_buf, total, enc);
    }
    return evt_none();
}

size_t frame64_encode_ex(uint32_t cid, const uint8_t *data, uint16_t len, uint8_t base_flags,
                         uint8_t *out_frames, size_t out_frame_cap) {
    if (frame64_cid_is_reserved(cid) || len > FRAME64_MAX_PAYLOAD) {
        return 0;
    }
    if ((base_flags & FRAME64_FLAG_RESERVED) != 0u) {
        return 0;
    }
    if (len > 0 && data == NULL) {
        return 0;
    }
    size_t need = (len == 0) ? 1u : ((size_t)len + FRAME64_PAYLOAD_SIZE - 1u) / FRAME64_PAYLOAD_SIZE;
    if (need > out_frame_cap) {
        return 0;
    }

    uint16_t offset = 0;
    for (size_t i = 0; i < need; i++) {
        uint8_t *frame = out_frames + i * FRAME64_SIZE;
        memset(frame, 0, FRAME64_SIZE);
        wr_be32(&frame[0], cid);
        frame[4] = base_flags;
        if (i != 0) {
            frame[4] = (uint8_t)(frame[4] | FRAME64_FLAG_IS_CONT);
        }
        wr_be16(&frame[5], len);
        frame[7] = (uint8_t)i;
        uint16_t take = (uint16_t)(len - offset);
        if (take > FRAME64_PAYLOAD_SIZE) {
            take = FRAME64_PAYLOAD_SIZE;
        }
        if (take > 0) {
            memcpy(&frame[8], data + offset, take);
        }
        offset = (uint16_t)(offset + take);
    }
    return need;
}

size_t frame64_encode(uint32_t cid, const uint8_t *data, uint16_t len,
                      uint8_t *out_frames, size_t out_frame_cap) {
    return frame64_encode_ex(cid, data, len, 0, out_frames, out_frame_cap);
}

void frame64_encode_cancel(uint32_t cid, uint8_t out[FRAME64_SIZE]) {
    memset(out, 0, FRAME64_SIZE);
    wr_be32(&out[0], cid);
    out[4] = FRAME64_FLAG_CANCEL;
    wr_be16(&out[5], 0);
    out[7] = 0x00;
}
