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

/* CMD1_SYS (0x00) */
#define NKEY_CMD2_DEV_INFO      0x01u
#define NKEY_CMD2_MAINT_STATUS  0x02u

/* CMD1_MAINT (0x01) — system maintenance / PHY / channel / reboot */
#define NKEY_CMD2_MAINT_OPEN    0x01u
#define NKEY_CMD2_MAINT_CLOSE   0x02u
#define NKEY_CMD2_PHY_READ      0x03u
#define NKEY_CMD2_PHY_WRITE     0x04u
#define NKEY_CMD2_RECORD_IMPORT 0x05u
#define NKEY_CMD2_RECORD_EXPORT 0x06u
#define NKEY_CMD2_CHAN_STATUS     0xE0u
#define NKEY_CMD2_CHAN_EXCHANGE   0xE1u
#define NKEY_CMD2_CHAN_CHALLENGE  0xE2u
#define NKEY_CMD2_CHAN_CLOSE      0xE3u
#define NKEY_CMD2_REBOOT          0xF0u

/* CMD1_INDEX (0x10) / CMD1_PASSWD (0x11) */
#define NKEY_CMD2_INDEX_PUT     0x01u
#define NKEY_CMD2_INDEX_DEL     0x02u
#define NKEY_CMD2_INDEX_LIST    0x03u
#define NKEY_CMD2_PASSWD_WRITE  0x01u
#define NKEY_CMD2_PASSWD_DELETE 0x02u
#define NKEY_CMD2_PASSWD_TYPE   0x03u
#define NKEY_CMD2_PASSWD_LIST   0x04u

/* CMD1_SSH (0x12) */
#define NKEY_CMD2_SSH_CREATE    0x01u
#define NKEY_CMD2_SSH_DELETE    0x02u
#define NKEY_CMD2_SSH_SIGN      0x03u
#define NKEY_CMD2_SSH_LIST      0x04u

/* Shared wire limits (same names as nkey-core Rust). */
#define INDEX_LIST_ENTRY_MAX    510u
#define PASSWD_NAME_MAX         255u
#define PASSWD_DISPLAY_MAX      255u
#define PASSWD_LIST_ENTRY_MAX   521u
#define BATCH_AUTH_WINDOW_MS    3000u
#define PASSWD_PLAIN_MAX        512u
#define SSH_SLOT_MAX            255u
#define SSH_USER_ID_LEN         32u
#define SSH_PUBKEY_LEN          32u
#define SSH_SIG_LEN             64u
#define SSH_CHALLENGE_MAX       512u
#define SSH_RP_ID_MAX           64u
#define SSH_USER_NAME_MAX       64u
#define SSH_DISPLAY_MAX         128u
#define SSH_LIST_ENTRY_MAX      323u
#define SSH_TLV_MAX             298u

#define NKEY_CMD2_DIAG_LED      0x01u
#define NKEY_CMD2_DIAG_BUTTON   0x02u
#define NKEY_CMD2_DIAG_EXIT     0x03u

#define NKEY_EVT_AUTH_PROMPT    0x01u
#define NKEY_EVT_AUTH_RESULT    0x02u
#define NKEY_EVT_MAINT_CHANGED  0x03u
#define NKEY_EVT_BUSY           0x04u

#define NKEY_CIPHER_SUITE_P256_HKDF_AES128GCM 0x01u
/* CHAN_EXCHANGE commit: DATA = 0x02 || key_verify_tag (16). Activates the pending key. */
#define NKEY_CHAN_EXCHANGE_CONFIRM 0x02u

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
