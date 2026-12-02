/*
 * Single-record import (0x0105) and export (0x0106).
 * PHY (type 0x01) is not a migration type; PHY_READ / PHY_WRITE stay separate.
 */

#ifndef NKEY_VENDOR_HID_RECORD_XFER_H
#define NKEY_VENDOR_HID_RECORD_XFER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NKEY_REC_TYPE_PHY    0x01u
#define NKEY_REC_TYPE_INDEX  0x10u
#define NKEY_REC_TYPE_PASSWD 0x11u
#define NKEY_REC_TYPE_SSH    0x12u
#define NKEY_REC_HEAD        35u

typedef struct {
    uint8_t status;
    const uint8_t *body;
    uint16_t body_len;
} nkey_record_result_t;

/* body points at a static buffer or a string literal. Valid until the next call. */
nkey_record_result_t nkey_record_dispatch(uint8_t cmd2, const uint8_t *data, uint16_t len,
                                          bool is_encrypted);

#ifdef __cplusplus
}
#endif

#endif
