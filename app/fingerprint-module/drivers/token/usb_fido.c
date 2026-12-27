/*
 * FIDO HID interface (usage page 0xF1D0) on the second HID instance
 * ("HID_1"; ZMK's keyboard is "HID_0"). Reports go to a worker thread that
 * runs CTAPHID/CTAP2; that thread may block while waiting for a finger.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>
#include <zephyr/usb/usb_device.h>
#include <zephyr/usb/class/usb_hid.h>
#include <string.h>

#include "tok/ctap.h"
#include "token_internal.h"

LOG_MODULE_DECLARE(token, CONFIG_ZMK_TOKEN_LOG_LEVEL);

BUILD_ASSERT(CONFIG_USB_HID_DEVICE_COUNT >= 2, "FIDO needs CONFIG_USB_HID_DEVICE_COUNT=2");
BUILD_ASSERT(CONFIG_HID_INTERRUPT_EP_MPS >= 64, "FIDO needs CONFIG_HID_INTERRUPT_EP_MPS=64");
BUILD_ASSERT(IS_ENABLED(CONFIG_ENABLE_HID_INT_OUT_EP), "FIDO needs CONFIG_ENABLE_HID_INT_OUT_EP");

static const uint8_t fido_report_desc[] = {
    0x06, 0xd0, 0xf1, /* Usage Page (FIDO Alliance) */
    0x09, 0x01,       /* Usage (CTAPHID) */
    0xa1, 0x01,       /* Collection (Application) */
    0x09, 0x20,       /*   Usage (Data In) */
    0x15, 0x00,       /*   Logical Min 0 */
    0x26, 0xff, 0x00, /*   Logical Max 255 */
    0x75, 0x08,       /*   Report Size 8 */
    0x95, 0x40,       /*   Report Count 64 */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0x09, 0x21,       /*   Usage (Data Out) */
    0x15, 0x00,       /*   Logical Min 0 */
    0x26, 0xff, 0x00, /*   Logical Max 255 */
    0x75, 0x08,       /*   Report Size 8 */
    0x95, 0x40,       /*   Report Count 64 */
    0x91, 0x02,       /*   Output (Data, Var, Abs) */
    0xc0,             /* End Collection */
};

static const struct device *fido_dev;
static K_SEM_DEFINE(in_sem, 1, 1);
K_MSGQ_DEFINE(fido_rx_q, CTAPHID_REPORT_SIZE, 16, 4);

static void in_ready(const struct device *dev) {
    ARG_UNUSED(dev);
    k_sem_give(&in_sem);
}

static void queue_report(const uint8_t *r) {
    if (ctaphid_check_cancel(r)) {
        return;
    }
    if (k_msgq_put(&fido_rx_q, r, K_NO_WAIT)) {
        LOG_WRN("fido: rx queue full, report dropped");
    }
}

static void out_ready(const struct device *dev) {
    uint8_t r[CTAPHID_REPORT_SIZE];
    uint32_t n = 0;
    memset(r, 0, sizeof(r));
    if (hid_int_ep_read(dev, r, sizeof(r), &n) || n == 0) {
        return;
    }
    queue_report(r);
}

/* Output reports can also arrive as SET_REPORT on the control pipe. */
static int set_report(const struct device *dev, struct usb_setup_packet *setup, int32_t *len,
                      uint8_t **data) {
    ARG_UNUSED(dev);
    ARG_UNUSED(setup);
    uint8_t r[CTAPHID_REPORT_SIZE];
    memset(r, 0, sizeof(r));
    memcpy(r, *data, MIN((size_t)*len, sizeof(r)));
    queue_report(r);
    return 0;
}

/* The nRF USB driver DMAs straight from the buffer given to
 * hid_int_ep_write() and does not copy it, so the report must stay untouched
 * until int_in_ready: copy it into a static buffer owned by the endpoint. */
static uint8_t tx_report[CTAPHID_REPORT_SIZE] __aligned(4);

static void send_report(const uint8_t report[CTAPHID_REPORT_SIZE]) {
    if (k_sem_take(&in_sem, K_MSEC(500))) {
        LOG_WRN("fido: IN endpoint stuck, report dropped");
        return; /* the previous report may still be in flight: do not overwrite */
    }
    memcpy(tx_report, report, CTAPHID_REPORT_SIZE);
    if (hid_int_ep_write(fido_dev, tx_report, CTAPHID_REPORT_SIZE, NULL)) {
        k_sem_give(&in_sem);
    }
}

static const struct hid_ops fido_ops = {
    .int_in_ready = in_ready,
    .int_out_ready = out_ready,
    .set_report = set_report,
};

static void fido_thread(void *a, void *b, void *c) {
    uint8_t r[CTAPHID_REPORT_SIZE];
    while (true) {
        k_msgq_get(&fido_rx_q, r, K_FOREVER);
        if (!token_ready()) {
            continue;
        }
        ctaphid_handle_report(r);
    }
}

K_THREAD_DEFINE(fido_tid, CONFIG_ZMK_TOKEN_FIDO_STACK_SIZE, fido_thread, NULL, NULL, NULL,
                K_PRIO_PREEMPT(9), 0, 0);

/* Registered before USB is enabled (ZMK enables it at
 * CONFIG_ZMK_USB_INIT_PRIORITY, APPLICATION level). */
static int fido_hid_init(void) {
    fido_dev = device_get_binding("HID_1");
    if (!fido_dev) {
        LOG_ERR("fido: HID_1 not found");
        return -ENODEV;
    }
    usb_hid_register_device(fido_dev, fido_report_desc, sizeof(fido_report_desc), &fido_ops);
    int rc = usb_hid_init(fido_dev);
    ctaphid_init(send_report);
    ctap2_init();
    return rc;
}

SYS_INIT(fido_hid_init, APPLICATION, CONFIG_ZMK_TOKEN_USB_INIT_PRIORITY);
