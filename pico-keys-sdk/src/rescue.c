/*
 * This file is part of the Pico Keys SDK distribution (https://github.com/polhenarejos/pico-keys-sdk).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "picokeys.h"
#include "serial.h"
#include "led/led.h"
#include "apdu.h"
#include "picokeys_version.h"
#include "otp.h"
#include "mbedtls/ecdsa.h"
#include "random.h"
#include "crypto_utils.h"
#include "button.h"
#include "usb.h"
#include "nkey_build_patch.h"
/* Runtime PHY / DIAG / REBOOT moved to Vendor HID; rescue keeps KEYDEV_SIGN / SECURE only. */

static int rescue_process_apdu(void);
static int rescue_unload(void);
int rescue_migrate_keydev(void);

const uint8_t rescue_aid[] = {
    8,
    0xA0, 0x58, 0x3F, 0xC1, 0x9B, 0x7E, 0x4F, 0x21
};

#ifdef PICO_RP2350
const uint8_t PICO_MCU = 1;
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
const uint8_t PICO_MCU = 2;
#elif defined(ENABLE_EMULATION)
const uint8_t PICO_MCU = 3;
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
const uint8_t PICO_MCU = 4;
#else
const uint8_t PICO_MCU = 0;
#endif

#define EF_DEVCERT_KEY 0xE0C1
#define DEVCERT_KEY_FORMAT_GCM 0x01
#define DEVCERT_KEY_PLAIN_SIZE 32
#define DEVCERT_KEY_GCM_SIZE (1 + PIN_KDF_SIZE(DEVCERT_KEY_PLAIN_SIZE))

extern uint8_t PICO_PRODUCT;
extern uint8_t PICO_VERSION_MAJOR;
extern uint8_t PICO_VERSION_MINOR;

static int rescue_select(app_t *a, uint8_t force) {
    a->process_apdu = rescue_process_apdu;
    a->unload = rescue_unload;
    res_APDU_size = 0;
    res_APDU[res_APDU_size++] = PICO_MCU;
    res_APDU[res_APDU_size++] = PICO_PRODUCT;
    res_APDU[res_APDU_size++] = PICO_VERSION_MAJOR;
    res_APDU[res_APDU_size++] = PICO_VERSION_MINOR;
    memcpy(res_APDU + res_APDU_size, pico_serial.id, sizeof(pico_serial.id));
    res_APDU_size += sizeof(pico_serial.id);
    put_uint32_be(NKEY_BUILD_PATCH, res_APDU + res_APDU_size);
    res_APDU_size += 4;
    apdu.ne = res_APDU_size;
    if (force) {
        //file_scan_flash();
    }
    return PICOKEYS_OK;
}

const uint8_t atr_rescue[] = {
    24,
    0x3B, 0xFE, 0x18, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x45, 0x80, 0x31, 0x81, 0x54, 0x48, 0x53, 0x4D,
    0x31, 0x73, 0x80, 0x21, 0x40, 0x81, 0x07, 0xFA
};

extern const uint8_t *ccid_atr;
WEAK int set_atr(void) {
    ccid_atr = atr_rescue;
    return 0;
}

INITIALIZER ( rescue_ctor ) {
    register_app(rescue_select, rescue_aid);
}

static int rescue_unload(void) {
    return PICOKEYS_OK;
}

static int encrypt_internal_keydev(file_t *ef_devcert_key, const uint8_t pkey[DEVCERT_KEY_PLAIN_SIZE]) {
    uint8_t record[DEVCERT_KEY_GCM_SIZE] = { 0 };
    uint8_t kbase[32] = { 0 };
    record[0] = DEVCERT_KEY_FORMAT_GCM;
    derive_kbase(kbase);
    int ret = encrypt_with_aad(kbase, CONST_BYTE_ARRAY(pkey, DEVCERT_KEY_PLAIN_SIZE), PIN_KDF_V2, record + 1);
    mbedtls_platform_zeroize(kbase, sizeof(kbase));
    if (ret == PICOKEYS_OK) {
        ret = file_put_data(ef_devcert_key, CONST_BYTE_ARRAY(record, sizeof(record)));
    }
    mbedtls_platform_zeroize(record, sizeof(record));
    return ret;
}

static int decrypt_internal_keydev(file_t *ef_devcert_key, uint8_t pkey[DEVCERT_KEY_PLAIN_SIZE], bool *legacy) {
    uint32_t record_len = file_get_size(ef_devcert_key);
    const uint8_t *record = file_get_data(ef_devcert_key);
    uint8_t kbase[32] = { 0 };
    derive_kbase(kbase);
    int ret = PICOKEYS_EXEC_ERROR;

    if (record_len == DEVCERT_KEY_GCM_SIZE && record[0] == DEVCERT_KEY_FORMAT_GCM) {
        ret = decrypt_with_aad(kbase, CONST_BYTE_ARRAY(record + 1, record_len - 1), PIN_KDF_V2, pkey);
        *legacy = false;
    }
    else if (record_len == DEVCERT_KEY_PLAIN_SIZE) {
        memcpy(pkey, record, DEVCERT_KEY_PLAIN_SIZE);
        ret = aes_decrypt(CONST_BYTE_ARRAY(kbase, sizeof(kbase)), pico_serial_hash, PICOKEYS_AES_MODE_CBC, BYTE_ARRAY(pkey, DEVCERT_KEY_PLAIN_SIZE));
        *legacy = true;
    }
    mbedtls_platform_zeroize(kbase, sizeof(kbase));
    return ret;
}

static int load_internal_keydev(mbedtls_ecp_keypair *ecp, mbedtls_ecp_group_id ec_id) {
    file_t *ef_devcert_key = file_new(EF_DEVCERT_KEY);
    if (!ef_devcert_key) {
        return SW_FILE_NOT_FOUND();
    }
    if (file_has_data(ef_devcert_key)) {
        uint8_t pkey[DEVCERT_KEY_PLAIN_SIZE] = { 0 };
        bool legacy = false;
        int ret = decrypt_internal_keydev(ef_devcert_key, pkey, &legacy);
        if (ret != PICOKEYS_OK) {
            mbedtls_platform_zeroize(pkey, sizeof(pkey));
            return SW_EXEC_ERROR();
        }
        ret = mbedtls_ecp_read_key(ec_id, ecp, pkey, sizeof(pkey));
        if (ret == 0 && legacy) {
            ret = encrypt_internal_keydev(ef_devcert_key, pkey);
            if (ret == PICOKEYS_OK) {
                flash_commit();
            }
        }
        mbedtls_platform_zeroize(pkey, sizeof(pkey));
        if (ret != 0) {
            return SW_EXEC_ERROR();
        }
    }
    else {
        // Generate new key
        uint8_t pkey[MBEDTLS_ECP_MAX_BYTES] = {0};
        size_t olen = 0;
        int ret = mbedtls_ecp_gen_key(ec_id, ecp, random_fill_iterator, NULL);
        if (ret == 0) {
            ret = mbedtls_ecp_write_key_ext(ecp, &olen, pkey, sizeof(pkey));
        }

        if (ret != 0 || olen != DEVCERT_KEY_PLAIN_SIZE || encrypt_internal_keydev(ef_devcert_key, pkey) != PICOKEYS_OK) {
            mbedtls_platform_zeroize(pkey, sizeof(pkey));
            return SW_EXEC_ERROR();
        }
        mbedtls_platform_zeroize(pkey, sizeof(pkey));
        flash_commit();
    }
    return PICOKEYS_OK;
}

int rescue_migrate_keydev(void) {
    file_t *ef_devcert_key = file_search(EF_DEVCERT_KEY);
    if (!file_has_data(ef_devcert_key)) {
        return PICOKEYS_OK;
    }
    if (file_get_size(ef_devcert_key) == DEVCERT_KEY_GCM_SIZE) {
        return file_get_data(ef_devcert_key)[0] == DEVCERT_KEY_FORMAT_GCM ? PICOKEYS_OK : PICOKEYS_WRONG_DATA;
    }
    if (file_get_size(ef_devcert_key) != DEVCERT_KEY_PLAIN_SIZE) {
        return PICOKEYS_WRONG_DATA;
    }

    mbedtls_ecp_keypair ecp;
    mbedtls_ecp_keypair_init(&ecp);
    int ret = load_internal_keydev(&ecp, MBEDTLS_ECP_DP_SECP256K1);
    mbedtls_ecp_keypair_free(&ecp);
    return ret == PICOKEYS_OK ? PICOKEYS_OK : PICOKEYS_EXEC_ERROR;
}

static bool rescue_wait_button(uint32_t seconds, bool paint) {
#ifdef ENABLE_EMULATION
    (void)seconds;
    (void)paint;
    return true;
#else
    bool previous_force = force_button_wait;
#ifdef FORCE_BUTTON_WAIT
    force_button_wait = true;
#endif
    button_set_wait_feedback(paint);
    uint32_t event = EV_PRESS_BUTTON_WITH_TIMEOUT(seconds);
    queue_add_blocking(&card_to_usb_q, &event);
    int waited = button_wait_core_event(&event);
    force_button_wait = previous_force;
    button_set_wait_feedback(true);
    return waited == 0;
#endif
}

static bool rescue_require_user_presence(void) {
    return rescue_wait_button(button_timeout_seconds(), true);
}

static int cmd_keydev_sign(void) {
    uint8_t p1 = P1(apdu);
    if (p1 == 0x01) {
        if (apdu.nc != 32) {
            return SW_WRONG_LENGTH();
        }
        if (!rescue_require_user_presence()) {
            return SW_CONDITIONS_NOT_SATISFIED();
        }
        mbedtls_ecp_keypair ecp;
        mbedtls_ecp_keypair_init(&ecp);
        mbedtls_ecp_group_id ec_id = MBEDTLS_ECP_DP_SECP256K1;
        if (!otp_key_2) {
            int ret = load_internal_keydev(&ecp, ec_id);
            if (ret != PICOKEYS_OK) {
                mbedtls_ecp_keypair_free(&ecp);
                return ret;
            }
        }
        else {
            int ret = mbedtls_ecp_read_key(ec_id, &ecp, otp_key_2, 32);
            if (ret != 0) {
                mbedtls_ecp_keypair_free(&ecp);
                return SW_EXEC_ERROR();
            }
        }
        uint16_t key_size = 2 * (int)((mbedtls_ecp_curve_info_from_grp_id(ec_id)->bit_size + 7) / 8);
        mbedtls_mpi r, s;
        mbedtls_mpi_init(&r);
        mbedtls_mpi_init(&s);

        int ret = mbedtls_ecdsa_sign(&ecp.MBEDTLS_PRIVATE(grp), &r, &s, &ecp.MBEDTLS_PRIVATE(d), apdu.data, apdu.nc, random_fill_iterator, NULL);
        if (ret != 0) {
            mbedtls_ecp_keypair_free(&ecp);
            mbedtls_mpi_free(&r);
            mbedtls_mpi_free(&s);
            return SW_EXEC_ERROR();
        }

        mbedtls_mpi_write_binary(&r, res_APDU, key_size / 2); res_APDU_size = key_size / 2;
        mbedtls_mpi_write_binary(&s, res_APDU + res_APDU_size, key_size / 2); res_APDU_size += key_size / 2;
        mbedtls_ecp_keypair_free(&ecp);
        mbedtls_mpi_free(&r);
        mbedtls_mpi_free(&s);
    }
    else if (p1 == 0x02) {
        // Return public key
        if (apdu.nc != 0) {
            return SW_WRONG_LENGTH();
        }
        mbedtls_ecp_keypair ecp;
        mbedtls_ecp_keypair_init(&ecp);
        mbedtls_ecp_group_id ec_id = MBEDTLS_ECP_DP_SECP256K1;
        if (!otp_key_2) {
            int ret = load_internal_keydev(&ecp, ec_id);
            if (ret != PICOKEYS_OK) {
                mbedtls_ecp_keypair_free(&ecp);
                return ret;
            }
        }
        else {
            int ret = mbedtls_ecp_read_key(ec_id, &ecp, otp_key_2, 32);
            if (ret != 0) {
                mbedtls_ecp_keypair_free(&ecp);
                return SW_EXEC_ERROR();
            }
        }
        int ret = mbedtls_ecp_keypair_calc_public(&ecp, random_fill_iterator, NULL);
        if (ret != 0) {
            mbedtls_ecp_keypair_free(&ecp);
            return SW_EXEC_ERROR();
        }
        size_t olen = 0;
        ret = mbedtls_ecp_point_write_binary(&ecp.MBEDTLS_PRIVATE(grp), &ecp.MBEDTLS_PRIVATE(Q), MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, res_APDU, 2038);
        if (ret != 0) {
            mbedtls_ecp_keypair_free(&ecp);
            return SW_EXEC_ERROR();
        }
        res_APDU_size = (uint16_t)olen;
        mbedtls_ecp_keypair_free(&ecp);
    }
    else if (p1 == 0x03) {
        // Upload device attestation certificate
        if (apdu.nc == 0) {
            return SW_WRONG_LENGTH();
        }
        if (!rescue_require_user_presence()) {
            return SW_CONDITIONS_NOT_SATISFIED();
        }
        file_t *ef_devcert = file_new(0x2F02); // EF_DEVCERT
        if (!ef_devcert) {
            return SW_FILE_NOT_FOUND();
        }
        file_put_data(ef_devcert, CONST_BYTE_ARRAY(apdu.data, (uint16_t)apdu.nc));
        res_APDU_size = 0;
        flash_commit();
    }
    else {
        return SW_INCORRECT_P1P2();
    }
    return SW_OK();
}

#if defined(PICO_RP2350) || defined(ESP_PLATFORM)
static int cmd_secure(void) {
    if (apdu.nc != 0) {
        return SW_WRONG_LENGTH();
    }

    uint8_t bootkey = P1(apdu);
    if (bootkey >= 6) {
        return SW_INCORRECT_P1P2();
    }
    bool secure_lock = P2(apdu) == 0x1;

    if (!rescue_require_user_presence()) {
        return SW_CONDITIONS_NOT_SATISFIED();
    }

    int ret = otp_enable_secure_boot(bootkey, secure_lock);
    if (ret != PICOKEYS_OK) {
        return SW_EXEC_ERROR();
    }
#ifndef ENABLE_EMULATION
    led_authorization_success();
#endif
    return SW_OK();
}
#endif

/* Dispatched INS only: KEYDEV_SIGN + SECURE. PHY/DIAG/WRITE/READ/REBOOT → VHID / hardware BOOTSEL. */
#define INS_KEYDEV_SIGN 0x10
#define INS_SECURE      0x1D

static const cmd_t cmds[] = {
    { INS_KEYDEV_SIGN, cmd_keydev_sign },
#if defined(PICO_RP2350) || defined(ESP_PLATFORM)
    { INS_SECURE, cmd_secure },
#endif
    { 0x00, 0x0 }
};

static int rescue_process_apdu(void) {
    if (CLA(apdu) != 0x80) {
        return sw_cla_not_supported(CLA_REJECT_RESCUE);
    }
    for (const cmd_t *cmd = cmds; cmd->ins != 0x00; cmd++) {
        if (cmd->ins == INS(apdu)) {
            int r = cmd->cmd_handler();
            return r;
        }
    }
    return SW_INS_NOT_SUPPORTED();
}
