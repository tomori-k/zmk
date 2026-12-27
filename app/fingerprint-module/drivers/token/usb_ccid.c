/*
 * USB CCID (smart-card reader) class for Zephyr's legacy USB device stack,
 * which is what ZMK uses. The reader holds one always-present card: the PIV
 * applet.
 *
 * The class descriptor and the message handling follow OpenHanko's
 * src/usb_descriptors.c and src/usb_ccid.c (MIT, Copyright (c) 2026 Zimeng
 * Xiong, Copyright (c) 2026 OpenHanko), which were tuned against macOS; the
 * pinpad (PC_to_RDR_Secure) path is left out because Apple's pivtoken never
 * uses it, so bPINSupport is 0 here.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/usb/usb_device.h>
#include <usb_descriptor.h>
#include <string.h>

#include "token_internal.h"

LOG_MODULE_DECLARE(token, CONFIG_ZMK_TOKEN_LOG_LEVEL);

#define CCID_EP_OUT 0x01
#define CCID_EP_IN 0x81
#define CCID_MPS 64
#define CCID_MAX_MSG 2048

struct ccid_class_descriptor {
    uint8_t bLength;
    uint8_t bDescriptorType;
    uint8_t body[52];
} __packed;

struct usb_ccid_config {
    struct usb_if_descriptor if0;
    struct ccid_class_descriptor ccid;
    struct usb_ep_descriptor out_ep;
    struct usb_ep_descriptor in_ep;
} __packed;

USBD_CLASS_DESCR_DEFINE(primary, 0)
struct usb_ccid_config ccid_cfg = {
    .if0 =
        {
            .bLength = sizeof(struct usb_if_descriptor),
            .bDescriptorType = USB_DESC_INTERFACE,
            .bInterfaceNumber = 0,
            .bAlternateSetting = 0,
            .bNumEndpoints = 2,
            .bInterfaceClass = 0x0b, /* Smart Card */
            .bInterfaceSubClass = 0,
            .bInterfaceProtocol = 0,
            .iInterface = 0,
        },
    .ccid =
        {
            .bLength = 54,
            .bDescriptorType = 0x21,
            .body =
                {
                    0x10, 0x01,             /* bcdCCID 1.10 */
                    0x00,                   /* bMaxSlotIndex */
                    0x07,                   /* bVoltageSupport 5/3/1.8 V */
                    0x02, 0x00, 0x00, 0x00, /* dwProtocols: T=1 */
                    0x80, 0x25, 0x00, 0x00, /* dwDefaultClock */
                    0x80, 0x25, 0x00, 0x00, /* dwMaximumClock */
                    0x00,                   /* bNumClockSupported */
                    0x80, 0x25, 0x00, 0x00, /* dwDataRate */
                    0x80, 0x25, 0x00, 0x00, /* dwMaxDataRate */
                    0x00,                   /* bNumDataRatesSupported */
                    0xfe, 0x00, 0x00, 0x00, /* dwMaxIFSD */
                    0x00, 0x00, 0x00, 0x00, /* dwSynchProtocols */
                    0x00, 0x00, 0x00, 0x00, /* dwMechanical */
                    0x3e, 0x00, 0x02, 0x00, /* dwFeatures: auto, short+extended APDU */
                    0x00, 0x08, 0x00, 0x00, /* dwMaxCCIDMessageLength 2048 */
                    0x00,                   /* bClassGetResponse */
                    0x00,                   /* bClassEnvelope */
                    0x00, 0x00,             /* wLcdLayout */
                    0x00,                   /* bPINSupport: none */
                    0x01,                   /* bMaxCCIDBusySlots */
                },
        },
    .out_ep =
        {
            .bLength = sizeof(struct usb_ep_descriptor),
            .bDescriptorType = USB_DESC_ENDPOINT,
            .bEndpointAddress = CCID_EP_OUT,
            .bmAttributes = USB_DC_EP_BULK,
            .wMaxPacketSize = sys_cpu_to_le16(CCID_MPS),
            .bInterval = 0,
        },
    .in_ep =
        {
            .bLength = sizeof(struct usb_ep_descriptor),
            .bDescriptorType = USB_DESC_ENDPOINT,
            .bEndpointAddress = CCID_EP_IN,
            .bmAttributes = USB_DC_EP_BULK,
            .wMaxPacketSize = sys_cpu_to_le16(CCID_MPS),
            .bInterval = 0,
        },
};

static void ccid_out_cb(uint8_t ep, enum usb_dc_ep_cb_status_code status);

static struct usb_ep_cfg_data ccid_ep[] = {
    {.ep_cb = ccid_out_cb, .ep_addr = CCID_EP_OUT},
    {.ep_cb = usb_transfer_ep_callback, .ep_addr = CCID_EP_IN},
};

static uint8_t rx_buf[CCID_MAX_MSG];
static size_t rx_len;
static bool rx_busy; /* a message is being processed */
static uint8_t tx_buf[CCID_MAX_MSG];
static uint32_t ccid_waits, ccid_errors;

void token_ccid_stats(uint32_t *waits, uint32_t *errors) {
    *waits = ccid_waits;
    *errors = ccid_errors;
}

static K_THREAD_STACK_DEFINE(ccid_stack, CONFIG_ZMK_TOKEN_CCID_STACK_SIZE);
static struct k_work_q ccid_q;
static struct k_work ccid_work;

static void send_ccid(uint8_t type, uint8_t slot, uint8_t seq, uint8_t status, uint8_t error,
                      const uint8_t *data, size_t len) {
    /* The request has been consumed: accept the next one before the reply goes
     * out. The host sends its next command the moment it sees this reply,
     * often before usb_transfer_sync() returns, and it must not be dropped. */
    rx_len = 0;
    rx_busy = false;
    tx_buf[0] = type;
    sys_put_le32(len, tx_buf + 1);
    tx_buf[5] = slot;
    tx_buf[6] = seq;
    tx_buf[7] = status;
    tx_buf[8] = error;
    tx_buf[9] = 0;
    if (len && data != tx_buf + 10) {
        memcpy(tx_buf + 10, data, len);
    }
    /* usb_transfer_sync() fails at once with -ENOMEM when all transfer slots
     * (CONFIG_USB_MAX_NUM_TRANSFERS) are taken, e.g. by CDC ACM reads that
     * stay pending until the host opens the serial port. Retry instead of
     * dropping the reply, which makes the host time out the reader. */
    int rc;
    for (int tries = 0;; tries++) {
        rc = usb_transfer_sync(ccid_ep[1].ep_addr, tx_buf, 10 + len, USB_TRANS_WRITE);
        if (rc >= 0 || tries >= 100 || (rc != -ENOMEM && rc != -EBUSY && rc != -EAGAIN)) {
            break;
        }
        k_msleep(5);
    }
    if (rc < 0) {
        LOG_ERR("ccid: reply 0x%02x seq %u lost: %d", type, seq, rc);
    }
}

static void handle_message(void) {
    uint8_t *m = rx_buf;
    uint8_t type = m[0];
    uint32_t len = sys_get_le32(m + 1);
    uint8_t slot = m[5], seq = m[6];

    switch (type) {
    case 0x62: { /* PC_to_RDR_IccPowerOn. ATR: T=1, no historical bytes, valid TCK */
        static const uint8_t atr[] = {0x3b, 0x80, 0x80, 0x01, 0x01};
        token_piv_card_reset();
        send_ccid(0x80, slot, seq, 0x00, 0x00, atr, sizeof(atr));
        break;
    }
    case 0x63: /* PC_to_RDR_IccPowerOff */
        token_piv_card_reset();
        send_ccid(0x81, slot, seq, 0x00, 0x00, NULL, 0);
        break;
    case 0x65: /* PC_to_RDR_GetSlotStatus */
        send_ccid(0x81, slot, seq, 0x00, 0x00, NULL, 0);
        break;
    case 0x61:   /* SetParameters */
    case 0x6c:   /* GetParameters */
    case 0x6d: { /* ResetParameters */
        static const uint8_t t1[] = {0x11, 0x10, 0x00, 0x45, 0x00, 0xfe, 0x00};
        send_ccid(0x82, slot, seq, 0x00, 0x00, t1, sizeof(t1));
        break;
    }
    case 0x72: /* Abort */
        send_ccid(0x81, slot, seq, 0x00, 0x00, NULL, 0);
        break;
    case 0x6f: { /* PC_to_RDR_XfrBlock: one APDU */
        size_t rl = 0;
        /* macOS probes the card ~0.1 s after enumeration and does not retry, so
         * wait for the identity to load (seconds on first boot, while the keys
         * are generated) and ask the host for more time meanwhile. */
        int64_t next_ext = k_uptime_get() + 500;
        while (!token_ready()) {
            ccid_waits++;
            if (k_uptime_get() >= next_ext) {
                next_ext = k_uptime_get() + 500;
                /* bmCommandStatus = 2 (time extension), bError = BWI multiplier */
                send_ccid(0x80, slot, seq, 0x80, 0x01, NULL, 0);
                rx_busy = true; /* still the same command */
            }
            k_msleep(20);
        }
        if (token_piv_apdu(m + 10, len, tx_buf + 10, &rl, sizeof(tx_buf) - 10) != 0) {
            ccid_errors++;
            static const uint8_t busy[] = {0x6f, 0x00};
            send_ccid(0x80, slot, seq, 0x00, 0x00, busy, sizeof(busy));
        } else {
            send_ccid(0x80, slot, seq, 0x00, 0x00, tx_buf + 10, rl);
        }
        break;
    }
    default:
        LOG_WRN("ccid: unsupported message 0x%02x", type);
        send_ccid(0x81, slot, seq, 0x42, 0x00, NULL, 0); /* command not supported */
        break;
    }
}

static void ccid_work_handler(struct k_work *work) {
    ARG_UNUSED(work);
    handle_message(); /* send_ccid() re-opens reception before replying */
}

static void ccid_out_cb(uint8_t ep, enum usb_dc_ep_cb_status_code status) {
    uint32_t n = 0;
    ARG_UNUSED(status);
    if (rx_busy) {
        /* CCID is one command at a time; drop anything sent meanwhile. */
        uint8_t junk[CCID_MPS];
        usb_read(ep, junk, sizeof(junk), &n);
        return;
    }
    if (usb_read(ep, rx_buf + rx_len, MIN(CCID_MPS, sizeof(rx_buf) - rx_len), &n) < 0) {
        rx_len = 0;
        return;
    }
    rx_len += n;
    if (rx_len < 10) {
        return;
    }
    uint32_t want = 10 + sys_get_le32(rx_buf + 1);
    if (want > sizeof(rx_buf)) {
        LOG_WRN("ccid: message too long (%u)", want);
        rx_len = 0;
        return;
    }
    if (rx_len >= want || n < CCID_MPS) {
        rx_busy = true;
        k_work_submit_to_queue(&ccid_q, &ccid_work);
    }
}

static void ccid_status_cb(struct usb_cfg_data *cfg, enum usb_dc_status_code status,
                           const uint8_t *param) {
    ARG_UNUSED(cfg);
    ARG_UNUSED(param);
    if (status == USB_DC_RESET || status == USB_DC_DISCONNECTED) {
        rx_len = 0;
        usb_cancel_transfer(ccid_ep[1].ep_addr);
    }
}

static void ccid_interface_config(struct usb_desc_header *head, uint8_t bInterfaceNumber) {
    ARG_UNUSED(head);
    ccid_cfg.if0.bInterfaceNumber = bInterfaceNumber;
}

static int ccid_class_handler(struct usb_setup_packet *setup, int32_t *len, uint8_t **data) {
    /* ABORT (0x01), GET_CLOCK_FREQUENCIES (0x02), GET_DATA_RATES (0x03): nothing to do */
    if (setup->bRequest == 0x01) {
        return 0;
    }
    return -ENOTSUP;
}

USBD_DEFINE_CFG_DATA(ccid_config) = {
    .usb_device_description = NULL,
    .interface_config = ccid_interface_config,
    .interface_descriptor = &ccid_cfg.if0,
    .cb_usb_status = ccid_status_cb,
    .interface =
        {
            .class_handler = ccid_class_handler,
            .custom_handler = NULL,
            .vendor_handler = NULL,
        },
    .num_endpoints = ARRAY_SIZE(ccid_ep),
    .endpoint = ccid_ep,
};

static int ccid_init(void) {
    k_work_queue_init(&ccid_q);
    k_work_queue_start(&ccid_q, ccid_stack, K_THREAD_STACK_SIZEOF(ccid_stack), K_PRIO_PREEMPT(8),
                       &(struct k_work_queue_config){.name = "ccid"});
    k_work_init(&ccid_work, ccid_work_handler);
    return 0;
}

SYS_INIT(ccid_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
