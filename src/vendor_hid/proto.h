/*
 * nKey Vendor HID business protocol (CMD1/CMD2).
 * Spec: dev.design/custom_vendor_hid.proto.md
 */

#ifndef NKEY_VENDOR_HID_PROTO_H
#define NKEY_VENDOR_HID_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NKEY_CMD1_SYS     0x00u
#define NKEY_CMD1_MAINT   0x01u
#define NKEY_CMD1_INDEX   0x10u
#define NKEY_CMD1_PASSWD  0x11u
#define NKEY_CMD1_SSH     0x12u
#define NKEY_CMD1_DIAG    0xF0u
#define NKEY_CMD1_EVT     0xFFu

#define NKEY_CMD2_DEV_INFO      0x01u
#define NKEY_CMD2_MAINT_STATUS  0x02u
#define NKEY_CMD2_INDEX_LIST    0x03u
#define NKEY_CMD2_PASSWD_LIST   0x04u

#define NKEY_CMD2_DIAG_LED      0x01u
#define NKEY_CMD2_DIAG_BUTTON   0x02u
#define NKEY_CMD2_DIAG_EXIT     0x03u

#define NKEY_EVT_AUTH_PROMPT    0x01u
#define NKEY_EVT_AUTH_RESULT    0x02u
#define NKEY_EVT_MAINT_CHANGED  0x03u
#define NKEY_EVT_SESSION_CHANGED 0x04u
#define NKEY_EVT_BUSY           0x05u

#define NKEY_STATUS_OK                    0x00u
#define NKEY_STATUS_ERR_BAD_PARAM         0x01u
#define NKEY_STATUS_ERR_UNSUPPORTED_CMD   0x02u
#define NKEY_STATUS_ERR_INVALID_STATE     0x03u
#define NKEY_STATUS_ERR_AUTH_REQUIRED     0x04u
#define NKEY_STATUS_ERR_AUTH_TIMEOUT      0x05u
#define NKEY_STATUS_ERR_AUTH_CANCELED     0x06u
#define NKEY_STATUS_ERR_BUSY              0x07u
#define NKEY_STATUS_ERR_STORAGE           0x08u
#define NKEY_STATUS_ERR_CRYPTO            0x09u
#define NKEY_STATUS_ERR_INTERNAL          0xFFu

typedef struct {
    uint8_t cmd1;
    uint8_t cmd2;
    const uint8_t *data;
    uint16_t data_len;
} nkey_req_t;

typedef struct {
    uint8_t cmd1;
    uint8_t cmd2;
    uint8_t status;
    const uint8_t *data;
    uint16_t data_len;
} nkey_resp_t;

/* Encode RESP into buf. Returns total length. */
uint16_t nkey_proto_encode_resp(uint8_t *buf, uint16_t cap, uint8_t cmd1, uint8_t cmd2,
                                uint8_t status, const uint8_t *data, uint16_t data_len);

uint16_t nkey_proto_encode_evt(uint8_t *buf, uint16_t cap, uint8_t cmd2,
                               const uint8_t *data, uint16_t data_len);

bool nkey_proto_parse_req(const uint8_t *buf, uint16_t len, nkey_req_t *out);

#ifdef __cplusplus
}
#endif

#endif
