/*
 * Custom Vendor HID interface glue (Usage Page 0xFF00).
 */

#ifndef NKEY_VENDOR_HID_H
#define NKEY_VENDOR_HID_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

void vendor_hid_init(void);
void vendor_hid_task(void);

/* Called from tud_hid_set_report_cb when itf == ITF_HID_VENDOR. */
void vendor_hid_on_report(const uint8_t *report, uint16_t len);

/* Clear chan_key on USB bus reset / disconnect. */
void vendor_hid_on_usb_reset(void);

/* True while a Vendor HID auth wait is outstanding. */
bool vendor_hid_auth_pending(void);

#ifdef __cplusplus
}
#endif

#endif
