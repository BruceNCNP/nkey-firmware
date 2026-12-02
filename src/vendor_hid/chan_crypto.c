/*
 * Vendor HID channel crypto.
 */

#include "chan_crypto.h"

#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"

#include "random.h"

#include <string.h>
#include <stdio.h>

#ifndef PICO_FIDO_VERSION_MAJOR
#define PICO_FIDO_VERSION_MAJOR 0
#endif
#ifndef PICO_FIDO_VERSION_MINOR
#define PICO_FIDO_VERSION_MINOR 0
#endif

static uint8_t g_chan_key[CHAN_KEY_LEN];
static bool g_chan_established;
static uint8_t g_chan_pending[CHAN_KEY_LEN];
static uint8_t g_chan_pending_tag[CHAN_GCM_TAG_LEN];
static bool g_chan_pending_valid;

static void clear_pending(void) {
    mbedtls_platform_zeroize(g_chan_pending, sizeof(g_chan_pending));
    mbedtls_platform_zeroize(g_chan_pending_tag, sizeof(g_chan_pending_tag));
    g_chan_pending_valid = false;
}

void chan_sec_clear(void) {
    mbedtls_platform_zeroize(g_chan_key, sizeof(g_chan_key));
    g_chan_established = false;
    clear_pending();
}

int chan_sec_commit_pending(const uint8_t tag[CHAN_GCM_TAG_LEN]) {
    if (!g_chan_pending_valid || tag == NULL ||
        memcmp(g_chan_pending_tag, tag, CHAN_GCM_TAG_LEN) != 0) {
        clear_pending();
        return -1;
    }
    chan_sec_set_key(g_chan_pending);
    clear_pending();
    return 0;
}

void chan_sec_set_key(const uint8_t key[CHAN_KEY_LEN]) {
    memcpy(g_chan_key, key, CHAN_KEY_LEN);
    g_chan_established = true;
}

bool chan_sec_established(void) {
    return g_chan_established;
}

uint32_t chan_sec_key_id(void) {
    if (!g_chan_established) {
        return 0;
    }
    uint8_t dig[32];
    mbedtls_sha256(g_chan_key, CHAN_KEY_LEN, dig, 0);
    return ((uint32_t)dig[0] << 24) | ((uint32_t)dig[1] << 16) |
           ((uint32_t)dig[2] << 8) | (uint32_t)dig[3];
}

void chan_aad(uint8_t out[6], uint32_t cid, uint16_t bcnt) {
    out[0] = (uint8_t)(cid >> 24);
    out[1] = (uint8_t)(cid >> 16);
    out[2] = (uint8_t)(cid >> 8);
    out[3] = (uint8_t)cid;
    out[4] = (uint8_t)(bcnt >> 8);
    out[5] = (uint8_t)bcnt;
}

uint16_t chan_encrypt(uint32_t cid, const uint8_t *plain, uint16_t plain_len,
                      uint8_t *wire_out, uint16_t wire_cap) {
    if (!g_chan_established || wire_out == NULL) {
        return 0;
    }
    if ((uint32_t)plain_len + CHAN_GCM_OVERHEAD > wire_cap) {
        return 0;
    }
    if (plain_len > 0 && plain == NULL) {
        return 0;
    }
    uint16_t bcnt = (uint16_t)(plain_len + CHAN_GCM_OVERHEAD);
    uint8_t aad[6];
    chan_aad(aad, cid, bcnt);

    uint8_t *nonce = wire_out;
    uint8_t *ct = wire_out + CHAN_GCM_NONCE_LEN;
    uint8_t *tag = wire_out + CHAN_GCM_NONCE_LEN + plain_len;
    random_fill_buffer(BYTE_ARRAY(nonce, CHAN_GCM_NONCE_LEN));

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, g_chan_key, 128);
    if (rc != 0) {
        mbedtls_gcm_free(&gcm);
        return 0;
    }
    rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain_len, nonce,
                                   CHAN_GCM_NONCE_LEN, aad, 6, plain, ct, CHAN_GCM_TAG_LEN, tag);
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        mbedtls_platform_zeroize(wire_out, bcnt);
        return 0;
    }
    return bcnt;
}

uint16_t chan_decrypt(uint32_t cid, const uint8_t *wire, uint16_t wire_len,
                      uint8_t *plain_out, uint16_t plain_cap) {
    if (!g_chan_established || wire == NULL || plain_out == NULL) {
        return 0;
    }
    if (wire_len < CHAN_GCM_OVERHEAD) {
        return 0;
    }
    uint16_t plain_len = (uint16_t)(wire_len - CHAN_GCM_OVERHEAD);
    if (plain_len > plain_cap) {
        return 0;
    }
    uint8_t aad[6];
    chan_aad(aad, cid, wire_len);
    const uint8_t *nonce = wire;
    const uint8_t *ct = wire + CHAN_GCM_NONCE_LEN;
    const uint8_t *tag = wire + wire_len - CHAN_GCM_TAG_LEN;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, g_chan_key, 128);
    if (rc != 0) {
        mbedtls_gcm_free(&gcm);
        return 0;
    }
    rc = mbedtls_gcm_auth_decrypt(&gcm, plain_len, nonce, CHAN_GCM_NONCE_LEN, aad, 6, tag,
                                  CHAN_GCM_TAG_LEN, ct, plain_out);
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
        mbedtls_platform_zeroize(plain_out, plain_len);
        return 0;
    }
    return plain_len;
}

bool chan_key_verify_tag(const uint8_t key[CHAN_KEY_LEN], uint8_t tag_out[CHAN_GCM_TAG_LEN]) {
    uint8_t nonce[CHAN_GCM_NONCE_LEN];
    memset(nonce, 0, sizeof(nonce));
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (rc != 0) {
        mbedtls_gcm_free(&gcm);
        return false;
    }
    uint8_t dummy = 0;
    rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, 0, nonce, CHAN_GCM_NONCE_LEN,
                                   (const uint8_t *)CHAN_CONFIRM_AAD, sizeof(CHAN_CONFIRM_AAD) - 1u,
                                   &dummy, &dummy, CHAN_GCM_TAG_LEN, tag_out);
    mbedtls_gcm_free(&gcm);
    return rc == 0;
}

bool chan_key_verify_tag_check(const uint8_t key[CHAN_KEY_LEN], const uint8_t tag[CHAN_GCM_TAG_LEN]) {
    uint8_t expect[CHAN_GCM_TAG_LEN];
    if (!chan_key_verify_tag(key, expect)) {
        return false;
    }
    return memcmp(expect, tag, CHAN_GCM_TAG_LEN) == 0;
}

static int derive_chan_key(const uint8_t *z, size_t z_len, const uint8_t host_nonce[16],
                           const uint8_t dev_nonce[16], uint8_t out_key[CHAN_KEY_LEN]) {
    uint8_t salt[32];
    memcpy(salt, host_nonce, 16);
    memcpy(salt + 16, dev_nonce, 16);
    char info[32];
    int n = snprintf(info, sizeof(info), "nkey-%u.%u",
                     (unsigned)PICO_FIDO_VERSION_MAJOR, (unsigned)PICO_FIDO_VERSION_MINOR);
    if (n <= 0 || (size_t)n >= sizeof(info)) {
        return -1;
    }
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return -1;
    }
    return mbedtls_hkdf(md, salt, sizeof(salt), z, z_len, (const uint8_t *)info, (size_t)n, out_key,
                        CHAN_KEY_LEN);
}

int chan_exchange_device(const uint8_t host_pub[65], const uint8_t host_nonce[16],
                         uint8_t resp_body[97]) {
    if (host_pub == NULL || host_nonce == NULL || resp_body == NULL || host_pub[0] != 0x04u) {
        return -1;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q_host;
    mbedtls_ecp_point Q_dev;
    mbedtls_mpi z;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q_host);
    mbedtls_ecp_point_init(&Q_dev);
    mbedtls_mpi_init(&z);

    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecp_point_read_binary(&grp, &Q_host, host_pub, 65);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecp_check_pubkey(&grp, &Q_host);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecdh_gen_public(&grp, &d, &Q_dev, random_fill_iterator, NULL);
    if (ret != 0) {
        goto cleanup;
    }
    ret = mbedtls_ecdh_compute_shared(&grp, &z, &Q_host, &d, random_fill_iterator, NULL);
    if (ret != 0) {
        goto cleanup;
    }

    uint8_t z_bytes[32];
    memset(z_bytes, 0, sizeof(z_bytes));
    size_t zolen = mbedtls_mpi_size(&z);
    if (zolen > sizeof(z_bytes)) {
        ret = -1;
        goto cleanup;
    }
    ret = mbedtls_mpi_write_binary(&z, z_bytes + (sizeof(z_bytes) - zolen), zolen);
    if (ret != 0) {
        goto cleanup;
    }

    uint8_t dev_nonce[16];
    random_fill_buffer(BYTE_ARRAY(dev_nonce, sizeof(dev_nonce)));

    uint8_t key[CHAN_KEY_LEN];
    ret = derive_chan_key(z_bytes, sizeof(z_bytes), host_nonce, dev_nonce, key);
    mbedtls_platform_zeroize(z_bytes, sizeof(z_bytes));
    if (ret != 0) {
        goto cleanup;
    }

    uint8_t tag[CHAN_GCM_TAG_LEN];
    if (!chan_key_verify_tag(key, tag)) {
        mbedtls_platform_zeroize(key, sizeof(key));
        ret = -1;
        goto cleanup;
    }

    size_t olen = 0;
    ret = mbedtls_ecp_point_write_binary(&grp, &Q_dev, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen,
                                         resp_body, 65);
    if (ret != 0 || olen != 65) {
        mbedtls_platform_zeroize(key, sizeof(key));
        ret = -1;
        goto cleanup;
    }
    memcpy(resp_body + 65, dev_nonce, 16);
    memcpy(resp_body + 81, tag, 16);
    /* Stage only. The active key changes in chan_sec_commit_pending. */
    clear_pending();
    memcpy(g_chan_pending, key, CHAN_KEY_LEN);
    memcpy(g_chan_pending_tag, tag, CHAN_GCM_TAG_LEN);
    g_chan_pending_valid = true;
    mbedtls_platform_zeroize(key, sizeof(key));
    ret = 0;

cleanup:
    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&Q_dev);
    mbedtls_ecp_point_free(&Q_host);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}
