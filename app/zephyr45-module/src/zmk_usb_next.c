/*
 * ZMK's USB endpoint (zmk_usb_*, zmk_usb_hid_*) on Zephyr's new USB device
 * stack. Replaces app/src/usb.c and app/src/usb_hid.c, which only work with
 * the legacy stack.
 *
 * The HID instance is the devicetree node labelled zmk_usb_hid. All other
 * USB classes in the image (CCID, FIDO HID, CDC ACM) are registered here too.
 *
 * The buffering of input reports follows freather-keyspensory's
 * zmk-nrf54lm20a (firmware/port/compat/usb_next.c, MIT), which has been
 * tested on an nRF54LM20A.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/usb/class/usbd_hid.h>
#include <zephyr/usb/usbd.h>
#include <string.h>

#include <zmk/endpoints_types.h>
#include <zmk/event_manager.h>
#include <zmk/events/usb_conn_state_changed.h>
#include <zmk/hid.h>
#include <zmk/usb.h>
#include <zmk/usb_hid.h>
#if IS_ENABLED(CONFIG_ZMK_POINTING_SMOOTH_SCROLLING)
#include <zmk/pointing/resolution_multipliers.h>
#endif
#if IS_ENABLED(CONFIG_ZMK_HID_INDICATORS)
#include <zmk/hid_indicators.h>
#endif

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_LOG_LEVEL);

/* ---- device ---- */

USBD_DEVICE_DEFINE(zmk_usbd, DEVICE_DT_GET(DT_NODELABEL(zephyr_udc0)), CONFIG_ZMK_USB_NEXT_VID,
                   CONFIG_ZMK_USB_NEXT_PID);
USBD_DESC_LANG_DEFINE(zmk_usbd_lang);
USBD_DESC_MANUFACTURER_DEFINE(zmk_usbd_mfr, CONFIG_ZMK_USB_NEXT_MANUFACTURER);
USBD_DESC_PRODUCT_DEFINE(zmk_usbd_product, CONFIG_ZMK_KEYBOARD_NAME);
IF_ENABLED(CONFIG_HWINFO, (USBD_DESC_SERIAL_NUMBER_DEFINE(zmk_usbd_sn);))

USBD_DESC_CONFIG_DEFINE(zmk_usbd_fs_desc, "FS");
USBD_CONFIGURATION_DEFINE(zmk_usbd_fs, USB_SCD_REMOTE_WAKEUP, CONFIG_ZMK_USB_NEXT_MAX_POWER,
                          &zmk_usbd_fs_desc);
USBD_DESC_CONFIG_DEFINE(zmk_usbd_hs_desc, "HS");
USBD_CONFIGURATION_DEFINE(zmk_usbd_hs, USB_SCD_REMOTE_WAKEUP, CONFIG_ZMK_USB_NEXT_MAX_POWER,
                          &zmk_usbd_hs_desc);

/* ---- connection state ---- */

static atomic_t vbus, configured, suspended;
static enum usb_dc_status_code status = USB_DC_UNKNOWN;

static void notify_handler(struct k_work *work) {
    ARG_UNUSED(work);
    raise_zmk_usb_conn_state_changed(
        (struct zmk_usb_conn_state_changed){.conn_state = zmk_usb_get_conn_state()});
}

static K_WORK_DEFINE(notify_work, notify_handler);

enum usb_dc_status_code zmk_usb_get_status(void) { return status; }

/* As with the legacy stack, a suspended bus still counts as connected: the
 * next key press wakes the host. */
enum zmk_usb_conn_state zmk_usb_get_conn_state(void) {
    if (atomic_get(&configured)) {
        return ZMK_USB_CONN_HID;
    }
    return atomic_get(&vbus) ? ZMK_USB_CONN_POWERED : ZMK_USB_CONN_NONE;
}

bool zmk_usb_is_hid_ready(void) { return atomic_get(&configured) != 0; }

static void usb_msg(struct usbd_context *const ctx, const struct usbd_msg *const msg) {
    switch (msg->type) {
    case USBD_MSG_VBUS_READY:
        atomic_set(&vbus, 1);
        status = USB_DC_CONNECTED;
        if (usbd_can_detect_vbus(ctx) && usbd_enable(ctx)) {
            LOG_ERR("usbd_enable failed");
        }
        break;
    case USBD_MSG_VBUS_REMOVED:
        atomic_clear(&vbus);
        atomic_clear(&configured);
        atomic_clear(&suspended);
        status = USB_DC_DISCONNECTED;
        if (usbd_can_detect_vbus(ctx) && usbd_disable(ctx)) {
            LOG_ERR("usbd_disable failed");
        }
        break;
    case USBD_MSG_RESET:
        atomic_clear(&configured);
        atomic_clear(&suspended);
        status = USB_DC_RESET;
        break;
    case USBD_MSG_CONFIGURATION:
        atomic_set(&configured, msg->status != 0);
        status = msg->status ? USB_DC_CONFIGURED : USB_DC_RESET;
        break;
    case USBD_MSG_SUSPEND:
        atomic_set(&suspended, 1);
        status = USB_DC_SUSPEND;
        break;
    case USBD_MSG_RESUME:
        atomic_clear(&suspended);
        status = USB_DC_RESUME;
        break;
    case USBD_MSG_UDC_ERROR:
    case USBD_MSG_STACK_ERROR:
        atomic_clear(&configured);
        status = USB_DC_ERROR;
        break;
    default:
        return;
    }
    LOG_DBG("usb: %s", usbd_msg_type_string(msg->type));
    k_work_submit(&notify_work);
}

/* ---- keyboard / consumer / mouse reports ---- */

static const struct device *const hid_dev = DEVICE_DT_GET(DT_NODELABEL(zmk_usb_hid));

/* The stack transmits straight from the buffer it is given, so every report
 * in flight has its own. The first bytes hold the report. */
#define TX_COUNT 4
#define TX_SIZE 64
UDC_STATIC_BUF_DEFINE(tx_mem, TX_COUNT * TX_SIZE);
static atomic_t tx_used;
static K_SEM_DEFINE(tx_free, TX_COUNT, TX_COUNT);

BUILD_ASSERT(CONFIG_USBD_HID_IN_BUF_COUNT >= TX_COUNT,
             "set CONFIG_USBD_HID_IN_BUF_COUNT=4 (or more)");
BUILD_ASSERT(sizeof(struct zmk_hid_keyboard_report) <=
                 DT_PROP(DT_NODELABEL(zmk_usb_hid), in_report_size),
             "in-report-size is too small");

static void tx_release(int i) {
    atomic_clear_bit(&tx_used, i);
    k_sem_give(&tx_free);
}

static void report_done(const struct device *dev, const uint8_t *const report) {
    ARG_UNUSED(dev);
    if (report >= tx_mem && report < tx_mem + sizeof(tx_mem)) {
        tx_release((report - tx_mem) / TX_SIZE);
    }
}

static int send_report(const void *data, size_t len) {
    if (!zmk_usb_is_hid_ready()) {
        return -ENODEV;
    }
    if (atomic_get(&suspended)) {
        return usbd_wakeup_request(&zmk_usbd);
    }
    if (len > TX_SIZE) {
        return -EINVAL;
    }
    if (k_sem_take(&tx_free, K_MSEC(30))) {
        return -EBUSY;
    }
    int i = 0;
    while (atomic_test_and_set_bit(&tx_used, i)) {
        i = (i + 1) % TX_COUNT; /* the semaphore guarantees a free one */
    }
    uint8_t *buf = tx_mem + i * TX_SIZE;
    memcpy(buf, data, len);
    int err = hid_device_submit_report(hid_dev, len, buf);
    if (err) {
        tx_release(i);
    }
    return err;
}

int zmk_usb_hid_send_keyboard_report(void) {
    struct zmk_hid_keyboard_report *r = zmk_hid_get_keyboard_report();
    return send_report(r, sizeof(*r));
}

int zmk_usb_hid_send_consumer_report(void) {
    struct zmk_hid_consumer_report *r = zmk_hid_get_consumer_report();
    return send_report(r, sizeof(*r));
}

#if IS_ENABLED(CONFIG_ZMK_POINTING)
int zmk_usb_hid_send_mouse_report(void) {
    struct zmk_hid_mouse_report *r = zmk_hid_get_mouse_report();
    return send_report(r, sizeof(*r));
}
#endif

void zmk_usb_hid_set_protocol(uint8_t protocol) { ARG_UNUSED(protocol); /* no boot protocol */ }

#define USB_ENDPOINT                                                                               \
    ((struct zmk_endpoint_instance){                                                               \
        .transport = ZMK_TRANSPORT_USB,                                                            \
    })

/* Fills buf (when not NULL) and returns the size of the report. */
static int read_report(uint8_t type, uint8_t id, uint8_t *buf, size_t cap) {
    const void *src;
    size_t n;
    if (type == HID_REPORT_TYPE_INPUT && id == ZMK_HID_REPORT_ID_KEYBOARD) {
        src = zmk_hid_get_keyboard_report();
        n = sizeof(struct zmk_hid_keyboard_report);
    } else if (type == HID_REPORT_TYPE_INPUT && id == ZMK_HID_REPORT_ID_CONSUMER) {
        src = zmk_hid_get_consumer_report();
        n = sizeof(struct zmk_hid_consumer_report);
#if IS_ENABLED(CONFIG_ZMK_POINTING_SMOOTH_SCROLLING)
    } else if (type == HID_REPORT_TYPE_FEATURE && id == ZMK_HID_REPORT_ID_MOUSE) {
        static struct zmk_hid_mouse_resolution_feature_report res;
        struct zmk_pointing_resolution_multipliers mult =
            zmk_pointing_resolution_multipliers_get_profile(USB_ENDPOINT);
        res.report_id = ZMK_HID_REPORT_ID_MOUSE;
        res.body.wheel_res = mult.wheel;
        res.body.hwheel_res = mult.hor_wheel;
        src = &res;
        n = sizeof(res);
#endif
    } else {
        return -ENOTSUP;
    }
    if (buf) {
        n = MIN(n, cap);
        memcpy(buf, src, n);
    }
    return n;
}

static int get_report_size(const struct device *dev, const uint8_t type, const uint8_t id) {
    ARG_UNUSED(dev);
    return read_report(type, id, NULL, 0);
}

static int get_report(const struct device *dev, const uint8_t type, const uint8_t id,
                      const uint16_t len, uint8_t *const buf) {
    ARG_UNUSED(dev);
    return read_report(type, id, buf, len);
}

/* buf includes the report ID, like ZMK's report structs. */
static int set_report(const struct device *dev, const uint8_t type, const uint8_t id,
                      const uint16_t len, const uint8_t *const buf) {
    ARG_UNUSED(dev);
#if IS_ENABLED(CONFIG_ZMK_POINTING_SMOOTH_SCROLLING)
    if (type == HID_REPORT_TYPE_FEATURE && id == ZMK_HID_REPORT_ID_MOUSE) {
        struct zmk_hid_mouse_resolution_feature_report r;
        if (len != sizeof(r)) {
            return -EINVAL;
        }
        memcpy(&r, buf, sizeof(r));
        zmk_pointing_resolution_multipliers_process_report(&r.body, USB_ENDPOINT);
        return 0;
    }
#endif
#if IS_ENABLED(CONFIG_ZMK_HID_INDICATORS)
    if (type == HID_REPORT_TYPE_OUTPUT && id == ZMK_HID_REPORT_ID_LEDS) {
        struct zmk_hid_led_report r;
        if (len != sizeof(r)) {
            return -EINVAL;
        }
        memcpy(&r, buf, sizeof(r));
        zmk_hid_indicators_process_report(&r.body, USB_ENDPOINT);
        return 0;
    }
#endif
    return -ENOTSUP;
}

/* Reports are only sent on change; an idle rate other than "indefinite" is
 * remembered for GET_IDLE but not acted on (as in ZMK's legacy driver). */
static uint32_t idle_ms;

static void set_idle(const struct device *dev, const uint8_t id, const uint32_t duration) {
    ARG_UNUSED(dev);
    ARG_UNUSED(id);
    idle_ms = duration;
}

static uint32_t get_idle(const struct device *dev, const uint8_t id) {
    ARG_UNUSED(dev);
    ARG_UNUSED(id);
    return idle_ms;
}

static const struct hid_device_ops ops = {
    .get_report_size = get_report_size,
    .get_report = get_report,
    .set_report = set_report,
    .set_idle = set_idle,
    .get_idle = get_idle,
    .input_report_done = report_done,
};

/* ---- start-up ---- */

/* Classes with several interfaces (CDC ACM) come with an interface
 * association, which requires this device class triple. */
static void set_class_triple(enum usbd_speed speed) {
    if (IS_ENABLED(CONFIG_USBD_CDC_ACM_CLASS)) {
        usbd_device_set_code_triple(&zmk_usbd, speed, USB_BCC_MISCELLANEOUS, 0x02, 0x01);
    } else {
        usbd_device_set_code_triple(&zmk_usbd, speed, 0, 0, 0);
    }
}

static int add_speed(enum usbd_speed speed, struct usbd_config_node *cfg) {
    int err = usbd_add_configuration(&zmk_usbd, speed, cfg);
    if (!err) {
        err = usbd_register_all_classes(&zmk_usbd, speed, 1, NULL);
    }
    set_class_triple(speed);
    return err;
}

static int usb_next_init(void) {
    if (!device_is_ready(hid_dev)) {
        return -ENODEV;
    }
    int err = hid_device_register(hid_dev, zmk_hid_report_desc, sizeof(zmk_hid_report_desc), &ops);
    if (!err) {
        err = usbd_add_descriptor(&zmk_usbd, &zmk_usbd_lang);
    }
    if (!err) {
        err = usbd_add_descriptor(&zmk_usbd, &zmk_usbd_mfr);
    }
    if (!err) {
        err = usbd_add_descriptor(&zmk_usbd, &zmk_usbd_product);
    }
#if IS_ENABLED(CONFIG_HWINFO)
    if (!err) {
        err = usbd_add_descriptor(&zmk_usbd, &zmk_usbd_sn);
    }
#endif
    if (!err && USBD_SUPPORTS_HIGH_SPEED && usbd_caps_speed(&zmk_usbd) == USBD_SPEED_HS) {
        err = add_speed(USBD_SPEED_HS, &zmk_usbd_hs);
    }
    if (!err) {
        err = add_speed(USBD_SPEED_FS, &zmk_usbd_fs);
    }
    if (!err) {
        err = usbd_msg_register_cb(&zmk_usbd, usb_msg);
    }
    if (!err) {
        err = usbd_init(&zmk_usbd);
    }
    if (!err && !usbd_can_detect_vbus(&zmk_usbd)) {
        atomic_set(&vbus, 1);
        err = usbd_enable(&zmk_usbd);
    }
    if (err) {
        LOG_ERR("USB init failed: %d", err);
    }
    return err;
}

SYS_INIT(usb_next_init, APPLICATION, CONFIG_ZMK_USB_INIT_PRIORITY);
