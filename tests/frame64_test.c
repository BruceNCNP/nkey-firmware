/*
 * Frame64 unit tests — Custom Vendor HID transport.
 * Spec: dev.design/custom_vendor_hid.frame.md §6
 */

#include "frame64.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void fill_pattern(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(0xA0u + (i % 97u));
    }
}

static void assert_payload(const frame64_event_t *ev, uint32_t cid, const uint8_t *expect, uint16_t len) {
    assert(ev->kind == FRAME64_EVT_MESSAGE);
    assert(ev->cid == cid);
    assert(ev->len == len);
    if (len > 0) {
        assert(memcmp(ev->data, expect, len) == 0);
    }
}

static void feed_encoded(frame64_rx_t *rx, uint32_t cid, const uint8_t *data, uint16_t len,
                         frame64_event_t *out) {
    uint8_t frames[16][FRAME64_SIZE];
    size_t n = frame64_encode(cid, data, len, &frames[0][0], 16);
    assert(n > 0);
    frame64_event_t last = {0};
    for (size_t i = 0; i < n; i++) {
        last = frame64_rx_ingest(rx, frames[i]);
    }
    *out = last;
}

static void test_bcnt_boundaries(void) {
    static const uint16_t lens[] = {0, 1, 56, 57, 112, 170};
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        uint16_t len = lens[i];
        uint8_t data[FRAME64_MAX_PAYLOAD];
        fill_pattern(data, len);

        uint8_t frames[8][FRAME64_SIZE];
        size_t n = frame64_encode(0x00000001u, data, len, &frames[0][0], 8);
        assert(n >= 1);

        /* Tail padding must be zero on last frame */
        uint16_t last_payload = (uint16_t)(len % FRAME64_PAYLOAD_SIZE);
        if (len > 0 && last_payload == 0) {
            last_payload = FRAME64_PAYLOAD_SIZE;
        }
        for (uint16_t p = last_payload; p < FRAME64_PAYLOAD_SIZE; p++) {
            assert(frames[n - 1][8 + p] == 0x00);
        }

        frame64_rx_t rx;
        frame64_rx_init(&rx);
        frame64_rx_set_time(&rx, 1000);
        frame64_event_t ev = {0};
        for (size_t f = 0; f < n; f++) {
            ev = frame64_rx_ingest(&rx, frames[f]);
            if (f + 1 < n) {
                assert(ev.kind == FRAME64_EVT_NONE);
            }
        }
        assert_payload(&ev, 0x00000001u, data, len);
        printf("  ok BCNT=%u frames=%zu\n", (unsigned)len, n);
    }
}

static void test_interleaved_cids(void) {
    uint8_t a[120];
    uint8_t b[130];
    fill_pattern(a, sizeof(a));
    fill_pattern(b, sizeof(b));
    for (size_t i = 0; i < sizeof(b); i++) {
        b[i] ^= 0x55;
    }

    uint8_t fa[4][FRAME64_SIZE];
    uint8_t fb[4][FRAME64_SIZE];
    size_t na = frame64_encode(0x00000001u, a, (uint16_t)sizeof(a), &fa[0][0], 4);
    size_t nb = frame64_encode(0x80000001u, b, (uint16_t)sizeof(b), &fb[0][0], 4);
    assert(na >= 2 && nb >= 2);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 2000);

    assert(frame64_rx_ingest(&rx, fa[0]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, fb[0]).kind == FRAME64_EVT_NONE);

    uint8_t got_a[160];
    uint8_t got_b[160];
    uint16_t len_a = 0, len_b = 0;
    bool have_a = false, have_b = false;
    size_t ia = 1, ib = 1;
    while (ia < na || ib < nb) {
        if (ia < na) {
            frame64_event_t ev = frame64_rx_ingest(&rx, fa[ia++]);
            if (ev.kind == FRAME64_EVT_MESSAGE) {
                assert(ev.cid == 0x00000001u);
                assert(ev.len == (uint16_t)sizeof(a));
                memcpy(got_a, ev.data, ev.len);
                len_a = ev.len;
                have_a = true;
            }
        }
        if (ib < nb) {
            frame64_event_t ev = frame64_rx_ingest(&rx, fb[ib++]);
            if (ev.kind == FRAME64_EVT_MESSAGE) {
                assert(ev.cid == 0x80000001u);
                assert(ev.len == (uint16_t)sizeof(b));
                memcpy(got_b, ev.data, ev.len);
                len_b = ev.len;
                have_b = true;
            }
        }
    }
    assert(have_a && have_b);
    assert(len_a == (uint16_t)sizeof(a) && memcmp(got_a, a, len_a) == 0);
    assert(len_b == (uint16_t)sizeof(b) && memcmp(got_b, b, len_b) == 0);
    printf("  ok interleaved CID reassembly\n");
}

static void test_seq_gap(void) {
    uint8_t data[80];
    fill_pattern(data, sizeof(data));
    uint8_t frames[4][FRAME64_SIZE];
    size_t n = frame64_encode(0x00000002u, data, (uint16_t)sizeof(data), &frames[0][0], 4);
    assert(n >= 2);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 3000);
    assert(frame64_rx_ingest(&rx, frames[0]).kind == FRAME64_EVT_NONE);

    /* Skip SEQ=1, inject SEQ=2 if present; else bump SEQ on cont */
    uint8_t bad[FRAME64_SIZE];
    memcpy(bad, frames[1], FRAME64_SIZE);
    bad[7] = 0x02; /* jump */
    assert(frame64_rx_ingest(&rx, bad).kind == FRAME64_EVT_NONE);
    /* Slot cleared — late correct cont also dropped */
    assert(frame64_rx_ingest(&rx, frames[1]).kind == FRAME64_EVT_NONE);
    printf("  ok SEQ gap drops half-packet\n");
}

static void test_seq_repeat(void) {
    uint8_t longd[170];
    fill_pattern(longd, sizeof(longd));
    uint8_t lf[8][FRAME64_SIZE];
    size_t ln = frame64_encode(0x00000003u, longd, (uint16_t)sizeof(longd), &lf[0][0], 8);
    assert(ln >= 3);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 4100);
    assert(frame64_rx_ingest(&rx, lf[0]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, lf[1]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, lf[1]).kind == FRAME64_EVT_NONE); /* repeat SEQ=1 */
    assert(frame64_rx_ingest(&rx, lf[2]).kind == FRAME64_EVT_NONE); /* slot gone */
    printf("  ok SEQ repeat drops half-packet\n");
}

static void test_bcnt_mismatch(void) {
    uint8_t data[80];
    fill_pattern(data, sizeof(data));
    uint8_t frames[4][FRAME64_SIZE];
    assert(frame64_encode(0x00000004u, data, (uint16_t)sizeof(data), &frames[0][0], 4) >= 2);

    frames[1][5] = 0x00;
    frames[1][6] = 0x60; /* wrong BCNT */

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 5000);
    assert(frame64_rx_ingest(&rx, frames[0]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, frames[1]).kind == FRAME64_EVT_NONE);
    printf("  ok BCNT mismatch drops half-packet\n");
}

static void test_illegal_flags_and_first(void) {
    uint8_t frame[FRAME64_SIZE];
    memset(frame, 0, sizeof(frame));
    frame[0] = 0x00;
    frame[1] = 0x00;
    frame[2] = 0x00;
    frame[3] = 0x01;
    frame[4] = 0x08; /* reserved bit (bits 3..7); 0x04 is ENCRYPTED */
    frame[5] = 0x00;
    frame[6] = 0x01;
    frame[7] = 0x00;
    frame[8] = 0xAA;

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    assert(frame64_rx_ingest(&rx, frame).kind == FRAME64_EVT_NONE);

    frame[4] = 0x00;
    frame[7] = 0x01; /* IS_CONT=0 but SEQ!=0 */
    assert(frame64_rx_ingest(&rx, frame).kind == FRAME64_EVT_NONE);

    /* Cont without first */
    frame[4] = FRAME64_FLAG_IS_CONT;
    frame[7] = 0x01;
    assert(frame64_rx_ingest(&rx, frame).kind == FRAME64_EVT_NONE);
    printf("  ok illegal FLAGS / first frame / orphan cont\n");
}

static void test_cancel(void) {
    uint8_t data[170];
    fill_pattern(data, sizeof(data));
    uint8_t frames[8][FRAME64_SIZE];
    size_t n = frame64_encode(0x00000005u, data, (uint16_t)sizeof(data), &frames[0][0], 8);
    assert(n >= 3);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 6000);
    assert(frame64_rx_ingest(&rx, frames[0]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, frames[1]).kind == FRAME64_EVT_NONE);

    uint8_t cancel[FRAME64_SIZE];
    frame64_encode_cancel(0x00000005u, cancel);
    frame64_event_t ev = frame64_rx_ingest(&rx, cancel);
    assert(ev.kind == FRAME64_EVT_CANCEL);
    assert(ev.cid == 0x00000005u);
    assert(ev.data == NULL);
    assert(ev.len == 0);

    assert(frame64_rx_ingest(&rx, frames[2]).kind == FRAME64_EVT_NONE);

    /* CANCEL with no active slot still signals upper */
    ev = frame64_rx_ingest(&rx, cancel);
    assert(ev.kind == FRAME64_EVT_CANCEL);
    printf("  ok CANCEL clears slot and signals upper\n");
}

static void test_unregister_late_drop(void) {
    uint8_t data[80];
    fill_pattern(data, sizeof(data));
    uint8_t frames[4][FRAME64_SIZE];
    assert(frame64_encode(0x00000006u, data, (uint16_t)sizeof(data), &frames[0][0], 4) >= 2);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 7000);
    assert(frame64_rx_ingest(&rx, frames[0]).kind == FRAME64_EVT_NONE);
    frame64_rx_unregister_cid(&rx, 0x00000006u);
    assert(frame64_rx_ingest(&rx, frames[1]).kind == FRAME64_EVT_NONE);

    /* Even a fresh single-frame on banned CID is dropped */
    uint8_t one[1] = {0x42};
    frame64_event_t ev;
    feed_encoded(&rx, 0x00000006u, one, 1, &ev);
    assert(ev.kind == FRAME64_EVT_NONE);
    printf("  ok unregister_cid silent-drops late frames\n");
}

static void test_timeout(void) {
    uint8_t data[170];
    fill_pattern(data, sizeof(data));
    uint8_t frames[8][FRAME64_SIZE];
    size_t n = frame64_encode(0x00000007u, data, (uint16_t)sizeof(data), &frames[0][0], 8);
    assert(n >= 3);

    frame64_rx_t rx;
    frame64_rx_init(&rx);
    frame64_rx_set_time(&rx, 10000);
    assert(frame64_rx_ingest(&rx, frames[0]).kind == FRAME64_EVT_NONE);
    assert(frame64_rx_ingest(&rx, frames[1]).kind == FRAME64_EVT_NONE);

    frame64_rx_tick(&rx, 10000 + FRAME64_REASM_TIMEOUT_MS + 1);
    assert(frame64_rx_ingest(&rx, frames[2]).kind == FRAME64_EVT_NONE);

    /* Slot reusable after timeout */
    frame64_rx_set_time(&rx, 20000);
    frame64_event_t ev;
    feed_encoded(&rx, 0x00000007u, data, (uint16_t)sizeof(data), &ev);
    assert_payload(&ev, 0x00000007u, data, (uint16_t)sizeof(data));
    printf("  ok half-packet timeout clears slot for reuse\n");
}

static void test_reserved_cid(void) {
    uint8_t frame[FRAME64_SIZE];
    memset(frame, 0, sizeof(frame));
    frame[6] = 0x01;
    frame64_rx_t rx;
    frame64_rx_init(&rx);
    assert(frame64_rx_ingest(&rx, frame).kind == FRAME64_EVT_NONE); /* CID 0 */
    frame[0] = 0x80; /* 0x80000000 */
    assert(frame64_rx_ingest(&rx, frame).kind == FRAME64_EVT_NONE);
    assert(frame64_encode(0, (const uint8_t *)"x", 1, frame, 1) == 0);
    printf("  ok reserved CID rejected\n");
}

int main(void) {
    printf("frame64_test\n");
    test_bcnt_boundaries();
    test_interleaved_cids();
    test_seq_gap();
    test_seq_repeat();
    test_bcnt_mismatch();
    test_illegal_flags_and_first();
    test_cancel();
    test_unregister_late_drop();
    test_timeout();
    test_reserved_cid();
    printf("ALL PASS\n");
    return 0;
}
