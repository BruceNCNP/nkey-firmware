#include "proto.h"

#include <string.h>

uint16_t nkey_proto_encode_resp(uint8_t *buf, uint16_t cap, uint8_t cmd1, uint8_t cmd2,
                                uint8_t status, const uint8_t *data, uint16_t data_len) {
    if (cap < 3u || (uint32_t)3u + data_len > cap) {
        return 0;
    }
    buf[0] = cmd1;
    buf[1] = cmd2;
    buf[2] = status;
    if (data_len > 0 && data != NULL) {
        memcpy(buf + 3, data, data_len);
    }
    return (uint16_t)(3u + data_len);
}

uint16_t nkey_proto_encode_evt(uint8_t *buf, uint16_t cap, uint8_t cmd2,
                               const uint8_t *data, uint16_t data_len) {
    if (cap < 2u || (uint32_t)2u + data_len > cap) {
        return 0;
    }
    buf[0] = NKEY_CMD1_EVT;
    buf[1] = cmd2;
    if (data_len > 0 && data != NULL) {
        memcpy(buf + 2, data, data_len);
    }
    return (uint16_t)(2u + data_len);
}

bool nkey_proto_parse_req(const uint8_t *buf, uint16_t len, nkey_req_t *out) {
    if (buf == NULL || out == NULL || len < 2u) {
        return false;
    }
    out->cmd1 = buf[0];
    out->cmd2 = buf[1];
    out->data = (len > 2u) ? (buf + 2) : NULL;
    out->data_len = (uint16_t)(len > 2u ? len - 2u : 0u);
    return true;
}
