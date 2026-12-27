/*
 * FPC2534 (Fingerprint Cards AllKey Pro) fingerprint sensor over UART for ZMK.
 *
 * Power strategy: the UART receiver is off while idle. The sensor raises HOST_IRQ
 * about 1-2 ms before it starts sending ("UART IRQ before TX", enabled by default),
 * so the IRQ edge turns the receiver on, and it is turned off again once IRQ is low
 * and the line has been quiet for a moment. IRQ is watched with level interrupts
 * (nRF SENSE), which do not keep a GPIOTE channel running.
 *
 * The sensor itself only sleeps between commands when "stop mode for UART" is set
 * in its system configuration (factory default: off, 5.2 mA all the time). So every
 * start goes: boot status -> read the configuration -> set that one flag if it is
 * missing -> list the templates. Only then is the link "up". A sleeping sensor must
 * be woken before each command: see wake_sensor(). Every command starts a timer, and
 * a sensor that does not answer is asked again and then reset, so a lost message
 * never leaves it awake or the driver waiting.
 *
 * Plain (unencrypted) protocol only. This driver never sends crypto keys or factory
 * reset, and changes nothing in the system configuration but the stop mode flag.
 *
 * SPDX-License-Identifier: MIT
 */

#define DT_DRV_COMPAT fpc_fpc2534

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/logging/log.h>
#include <string.h>

#include "fpc_api.h"
#include <zmk_fpc2534/fpc2534.h>

#include <zmk/behavior.h>
#include <zmk/behavior_queue.h>
#include <zmk/keymap.h>
#include <zmk/events/position_state_changed.h>

LOG_MODULE_REGISTER(fpc2534, CONFIG_FPC2534_LOG_LEVEL);

#define RX_CHUNK 64
#define RING_SIZE 1024
#define MAX_FRAME 600
#define RX_TIMEOUT_US 300
#define IDLE_OFF_MS 10
#define TX_TIMEOUT_MS 100
#define WAKE_LOW_US 25     /* a break is > 1 character: ~10 us at 921600 baud */
#define WAKE_SETTLE_US 600 /* the sensor needs 500 us before the first byte */
#define WAKE_QUIET_MS 50   /* longest wait for the sensor to finish sending */
#define LINK_REPLY_MS 500  /* a command without an answer is retried after this */
#define LINK_TRIES 4       /* then the sensor is reset */
#define LINK_BOOT_MS 400   /* boot takes 150 ms; doubled after each failed reset */
#define LINK_BOOT_MAX_MS 60000
#define CFG_SETTLE_MS 200    /* from the answer to "set configuration" to the reset */
#define CFG_MAX_WRITES 2     /* without seeing the flag set afterwards */
#define FINGER_DOWN_POLLS 10 /* re-arm attempts before asking if it is still there */
#define FPC_FRAME_HDR_SIZE 8 /* version, type, flags, payload_size (all u16) */

struct fpc2534_config {
    const struct device *uart;
    struct gpio_dt_spec irq;
    struct gpio_dt_spec reset;
    struct gpio_dt_spec wakeup;
    const struct zmk_behavior_binding *bindings;
    size_t bindings_len;
};

enum fpc_mode {
    MODE_IDLE,
    MODE_IDENTIFY,
    MODE_ENROLL,
};

enum link_phase {
    LINK_BOOT,     /* waiting for a status that says the sensor is ready */
    LINK_GET_CFG,  /* waiting for the system configuration */
    LINK_SET_CFG,  /* waiting for the answer to the new configuration */
    LINK_CFG_DONE, /* configuration written, reset follows */
    LINK_LIST,     /* waiting for the number of templates */
    LINK_UP,
    LINK_ENCRYPTED, /* the sensor only speaks the encrypted protocol: give up */
};

struct fpc2534_data {
    const struct device *dev;
    struct gpio_callback irq_cb;
    bool irq_armed_high; /* true: waiting for IRQ to go high */

    uint8_t rx_bufs[2][RX_CHUNK];
    uint8_t rx_next;
    volatile bool rx_on;
    struct ring_buf ring;
    uint8_t ring_mem[RING_SIZE];

    struct k_work parse_work;
    struct k_work_delayable idle_work;
    struct k_work_delayable rearm_work;

    struct k_work_delayable link_work; /* runs when an answer is overdue */
    enum link_phase link;
    uint8_t link_tries;
    bool link_retried; /* the frame being handled answers a retry */
    uint32_t boot_wait_ms;
    uint16_t cfg_type;
    uint8_t cfg_writes;
    uint8_t finger_polls;

    struct k_sem tx_done;
    struct k_mutex tx_lock;
    uint8_t tx_buf[64];

    uint8_t frame[MAX_FRAME];
    size_t frame_len;

    enum fpc_mode mode;
    bool loop_enabled;
    int64_t irq_cycles;

    struct fpc2534_stats st;
};

/* ------------------------------------------------------------------ RX control */

static void start_rx(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;

    if (data->rx_on) {
        return;
    }
    data->rx_next = 1;
    int err = uart_rx_enable(cfg->uart, data->rx_bufs[0], RX_CHUNK, RX_TIMEOUT_US);
    if (err == 0 || err == -EBUSY) {
        data->rx_on = true;
        data->st.rx_enable_count++;
        data->st.last_irq_to_rx_us =
            k_cyc_to_us_floor64(k_cycle_get_64() - (uint64_t)data->irq_cycles);
    }
}

static void irq_set_trigger(const struct device *dev, bool wait_high) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;

    data->irq_armed_high = wait_high;
    gpio_pin_interrupt_configure_dt(&cfg->irq,
                                    wait_high ? GPIO_INT_LEVEL_ACTIVE : GPIO_INT_LEVEL_INACTIVE);
}

static void irq_handler(const struct device *port, struct gpio_callback *cb, uint32_t pins) {
    struct fpc2534_data *data = CONTAINER_OF(cb, struct fpc2534_data, irq_cb);
    const struct device *dev = data->dev;

    if (data->irq_armed_high) {
        data->irq_cycles = (int64_t)k_cycle_get_64();
        data->st.irq_count++;
        start_rx(dev);
        irq_set_trigger(dev, false);
    } else {
        irq_set_trigger(dev, true);
        k_work_reschedule(&data->idle_work, K_MSEC(IDLE_OFF_MS));
    }
}

static void idle_work_handler(struct k_work *work) {
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct fpc2534_data *data = CONTAINER_OF(dwork, struct fpc2534_data, idle_work);
    const struct fpc2534_config *cfg = data->dev->config;

    if (!data->rx_on || gpio_pin_get_dt(&cfg->irq) == 1) {
        return; /* IRQ high again: the falling edge will reschedule us */
    }
    if (!ring_buf_is_empty(&data->ring)) {
        k_work_reschedule(dwork, K_MSEC(IDLE_OFF_MS));
        return;
    }
    if (data->frame_len > 0) {
        LOG_WRN("dropping partial frame (%u bytes)", (unsigned)data->frame_len);
        data->frame_len = 0;
        data->st.frames_bad++;
    }
    uart_rx_disable(cfg->uart);
}

static void uart_cb(const struct device *uart, struct uart_event *evt, void *user_data) {
    const struct device *dev = user_data;
    struct fpc2534_data *data = dev->data;

    switch (evt->type) {
    case UART_RX_RDY: {
        uint32_t n =
            ring_buf_put(&data->ring, evt->data.rx.buf + evt->data.rx.offset, evt->data.rx.len);
        data->st.rx_bytes += evt->data.rx.len;
        if (n < evt->data.rx.len) {
            data->st.frames_bad++;
        }
        k_work_submit(&data->parse_work);
        break;
    }
    case UART_RX_BUF_REQUEST:
        uart_rx_buf_rsp(uart, data->rx_bufs[data->rx_next], RX_CHUNK);
        data->rx_next ^= 1;
        break;
    case UART_RX_DISABLED: {
        const struct fpc2534_config *cfg = dev->config;
        data->rx_on = false;
        /* IRQ may have gone high while we were shutting RX down: start_rx() saw
         * rx_on == true and did nothing, so turn RX back on here. */
        if (gpio_pin_get_dt(&cfg->irq) == 1) {
            data->st.rx_reenable++;
            start_rx(dev);
        }
        break;
    }
    case UART_RX_STOPPED:
        LOG_WRN("UART RX stopped, reason %d", evt->data.rx_stop.reason);
        break;
    case UART_TX_DONE:
    case UART_TX_ABORTED:
        k_sem_give(&data->tx_done);
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------ TX */

/* The UART only gives its TX pin back to the GPIO while RX is off as well, so a
 * break on that pin needs RX off. Wait until the sensor has finished sending. */
static bool uart_quiet(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;
    uint32_t seen = data->st.rx_bytes;
    int quiet_ms = 0;

    for (int i = 0; i < WAKE_QUIET_MS; i++) {
        if (!data->rx_on && gpio_pin_get_dt(&cfg->irq) == 0) {
            return true;
        }
        k_msleep(1);
        if (gpio_pin_get_dt(&cfg->irq) == 1 || data->st.rx_bytes != seen) {
            seen = data->st.rx_bytes;
            quiet_ms = 0;
        } else if (++quiet_ms == 3 && data->rx_on) {
            uart_rx_disable(cfg->uart);
        }
    }
    return false;
}

/* Pull SYS_WU low for a moment, then give the sensor time to wake up. wakeup-gpios
 * is either a pin of its own or the UART's TX pin (SYS_WU tied to the sensor's RX):
 * the UART is disabled between transfers, so the pulse is the break character that
 * the datasheet asks for. */
static void wake_sensor(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;

    if (!cfg->wakeup.port || data->st.stop_mode == FPC2534_STOP_MODE_OFF) {
        return;
    }
    /* Not known yet if it sleeps: try with a break first, then without. */
    if (data->st.stop_mode == FPC2534_STOP_MODE_UNKNOWN && (data->link_tries & 1)) {
        return;
    }
    if (!uart_quiet(dev)) {
        return; /* it is still sending, so it is awake */
    }
    gpio_pin_set_dt(&cfg->wakeup, 1);
    k_busy_wait(WAKE_LOW_US);
    gpio_pin_set_dt(&cfg->wakeup, 0);
    k_usleep(WAKE_SETTLE_US);
}

static int send_cmd(const struct device *dev, uint16_t cmd_id, const void *extra,
                    size_t extra_len) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;
    size_t payload = sizeof(fpc_cmd_hdr_t) + extra_len;
    size_t total = FPC_FRAME_HDR_SIZE + payload;

    if (total > sizeof(data->tx_buf)) {
        return -EINVAL;
    }

    k_mutex_lock(&data->tx_lock, K_FOREVER);
    uint16_t *h = (uint16_t *)data->tx_buf;
    h[0] = FPC_FRAME_PROTOCOL_VERSION;
    h[1] = FPC_FRAME_TYPE_CMD_REQUEST;
    h[2] = FPC_FRAME_FLAG_SENDER_HOST;
    h[3] = (uint16_t)payload;
    h[4] = cmd_id;
    h[5] = FPC_FRAME_TYPE_CMD_REQUEST;
    if (extra_len) {
        memcpy(&data->tx_buf[FPC_FRAME_HDR_SIZE + sizeof(fpc_cmd_hdr_t)], extra, extra_len);
    }

    wake_sensor(dev);
    k_work_reschedule(&data->link_work, K_MSEC(LINK_REPLY_MS));
    k_sem_reset(&data->tx_done);
    int err = uart_tx(cfg->uart, data->tx_buf, total, SYS_FOREVER_US);
    if (err == 0 && k_sem_take(&data->tx_done, K_MSEC(TX_TIMEOUT_MS)) != 0) {
        uart_tx_abort(cfg->uart);
        err = -ETIMEDOUT;
    }
    k_mutex_unlock(&data->tx_lock);

    if (err) {
        LOG_ERR("send cmd 0x%04x failed: %d", cmd_id, err);
    } else {
        LOG_DBG(">>> cmd 0x%04x", cmd_id);
    }
    return err;
}

/* ------------------------------------------------------------------ link */

static void link_restart(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    const struct fpc2534_config *cfg = dev->config;

    k_work_cancel_delayable(&data->rearm_work);
    data->link = LINK_BOOT;
    data->link_tries = 0;
    data->mode = MODE_IDLE;
    data->st.ready = false;
    data->st.last_state = 0;
    data->st.resets++;
    if (cfg->reset.port) {
        gpio_pin_set_dt(&cfg->reset, 1);
        k_msleep(10);
        gpio_pin_set_dt(&cfg->reset, 0);
    } else {
        send_cmd(dev, CMD_RESET, NULL, 0);
    }
    data->st.stop_mode = FPC2534_STOP_MODE_UNKNOWN;
    k_work_reschedule(&data->link_work, K_MSEC(data->boot_wait_ms));
}

static void link_get_config(const struct device *dev, uint16_t type) {
    struct fpc2534_data *data = dev->data;

    data->link = LINK_GET_CFG;
    data->cfg_type = type;
    send_cmd(dev, CMD_GET_SYSTEM_CONFIG, &type, sizeof(type));
}

static void link_list(const struct device *dev) {
    struct fpc2534_data *data = dev->data;

    data->link = LINK_LIST;
    data->link_tries = 0;
    fpc2534_request_list(dev);
}

static void link_encrypted(struct fpc2534_data *data) {
    LOG_ERR("sensor has encryption enabled; this driver only speaks plain protocol");
    data->link = LINK_ENCRYPTED;
    k_work_cancel_delayable(&data->link_work);
    k_work_cancel_delayable(&data->rearm_work);
}

static void link_work_handler(struct k_work *work) {
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct fpc2534_data *data = CONTAINER_OF(dwork, struct fpc2534_data, link_work);
    const struct device *dev = data->dev;

    if (data->link == LINK_ENCRYPTED) {
        return;
    }
    if (data->link == LINK_CFG_DONE) {
        link_restart(dev); /* read it back after a reset */
        return;
    }

    data->st.timeouts++;
    if (++data->link_tries > LINK_TRIES) {
        data->boot_wait_ms = MIN(data->boot_wait_ms * 2, LINK_BOOT_MAX_MS);
        LOG_WRN("sensor does not answer, resetting it (next check in %u ms)", data->boot_wait_ms);
        link_restart(dev);
        return;
    }
    switch (data->link) {
    case LINK_GET_CFG:
    case LINK_SET_CFG: /* the answer got lost: look at what it has now */
        link_get_config(dev, data->cfg_type);
        break;
    case LINK_LIST:
        fpc2534_request_list(dev);
        break;
    default:
        fpc2534_request_status(dev);
        break;
    }
}

static void handle_config(const struct device *dev, const uint8_t *p, size_t len) {
    struct fpc2534_data *data = dev->data;
    fpc_system_config_t sys;

    if (data->link != LINK_GET_CFG) {
        return;
    }
    if (len < sizeof(fpc_cmd_get_config_response_t)) {
        LOG_ERR("system configuration: unexpected size %u", (unsigned)len);
        link_list(dev);
        return;
    }
    memcpy(&sys, p + offsetof(fpc_cmd_get_config_response_t, cfg), sizeof(sys));
    if (sys.version != CFG_VERSION) {
        LOG_ERR("system configuration: unknown version %u, left alone", sys.version);
        link_list(dev);
        return;
    }

    if (sys.sys_flags & CFG_SYS_FLAG_UART_IN_STOP_MODE) {
        data->st.stop_mode = FPC2534_STOP_MODE_ON;
        data->cfg_writes = 0;
        LOG_INF("stop mode is on: the sensor sleeps when idle");
        link_list(dev);
        return;
    }

    data->st.stop_mode = FPC2534_STOP_MODE_OFF;
    if (!((const struct fpc2534_config *)dev->config)->wakeup.port) {
        LOG_ERR("no wakeup-gpios: stop mode left off, the sensor stays awake (5.2 mA)");
        link_list(dev);
        return;
    }
    if (data->cfg_writes >= CFG_MAX_WRITES) {
        LOG_ERR("the sensor does not keep stop mode, it stays awake (5.2 mA)");
        link_list(dev);
        return;
    }
    LOG_INF("stop mode is off, turning it on");
    sys.sys_flags |= CFG_SYS_FLAG_UART_IN_STOP_MODE;
    data->cfg_writes++;
    data->st.cfg_writes++;
    data->link = LINK_SET_CFG;
    send_cmd(dev, CMD_SET_SYSTEM_CONFIG, &sys, sizeof(sys));
    data->st.stop_mode = FPC2534_STOP_MODE_UNKNOWN; /* it may sleep from now on */
}

/* A status arrived before the link is up. */
static void link_status(const struct device *dev, const fpc_cmd_status_response_t *r) {
    struct fpc2534_data *data = dev->data;
    bool failed = r->event == EVENT_CMD_FAILED || r->app_fail_code != 0;

    switch (data->link) {
    case LINK_BOOT:
        if (data->st.ready) {
            LOG_INF("sensor ready");
            data->link_tries = 0;
            link_get_config(dev, FPC_SYS_CFG_TYPE_CUSTOM);
        }
        break;
    case LINK_GET_CFG:
        if (!failed) {
            break; /* late answer to a status request */
        }
        if (data->cfg_type == FPC_SYS_CFG_TYPE_CUSTOM) {
            link_get_config(dev, FPC_SYS_CFG_TYPE_DEFAULT); /* nothing stored yet */
        } else {
            LOG_ERR("cannot read the system configuration (%u)", r->app_fail_code);
            link_list(dev);
        }
        break;
    case LINK_SET_CFG:
        if (failed) {
            LOG_ERR("the sensor refused stop mode (%u)", r->app_fail_code);
        }
        data->cfg_type = FPC_SYS_CFG_TYPE_CUSTOM;
        if (data->cfg_writes == 1) {
            data->link = LINK_CFG_DONE;
            k_work_reschedule(&data->link_work, K_MSEC(CFG_SETTLE_MS));
        } else {
            /* It was gone after the reset last time: check without one. */
            link_get_config(dev, data->cfg_type);
        }
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------ actions */

/* Another module (the PIV/FIDO token) can take over what a match does by
 * defining this; returning true skips the devicetree bindings. */
__weak bool fpc2534_match_hook(const struct device *dev, uint16_t template_id) {
    ARG_UNUSED(dev);
    ARG_UNUSED(template_id);
    return false;
}

static void run_bindings(const struct device *dev) {
    const struct fpc2534_config *cfg = dev->config;

    for (size_t i = 0; i < cfg->bindings_len; i++) {
        struct zmk_behavior_binding_event ev = {
            .layer = zmk_keymap_highest_layer_active(),
            .position = 0,
            .timestamp = k_uptime_get(),
#if IS_ENABLED(CONFIG_ZMK_SPLIT)
            .source = ZMK_POSITION_STATE_CHANGE_SOURCE_LOCAL,
#endif
        };
        zmk_behavior_queue_add(&ev, cfg->bindings[i], true, 30);
        zmk_behavior_queue_add(&ev, cfg->bindings[i], false, 30);
    }
}

static void schedule_rearm(struct fpc2534_data *data, int delay_ms, bool force) {
    if (!data->loop_enabled || data->mode == MODE_ENROLL) {
        return;
    }
    if (force) {
        k_work_reschedule(&data->rearm_work, K_MSEC(delay_ms));
    } else {
        k_work_schedule(&data->rearm_work, K_MSEC(delay_ms));
    }
}

static void rearm_work_handler(struct k_work *work) {
    struct k_work_delayable *dwork = k_work_delayable_from_work(work);
    struct fpc2534_data *data = CONTAINER_OF(dwork, struct fpc2534_data, rearm_work);
    uint16_t s = data->st.last_state;

    if (!data->loop_enabled || data->mode == MODE_ENROLL || data->link != LINK_UP ||
        data->st.templates == 0) {
        return;
    }
    if (s & (STATE_ENROLL | STATE_IDENTIFY | STATE_NAVIGATION | STATE_CAPTURE)) {
        return; /* already busy */
    }
    if (s & STATE_FINGER_DOWN) {
        if (++data->finger_polls >= FINGER_DOWN_POLLS) {
            data->finger_polls = 0;
            fpc2534_request_status(data->dev); /* in case "finger lost" got lost */
        }
        k_work_reschedule(dwork, K_MSEC(CONFIG_FPC2534_REARM_DELAY_MS));
        return;
    }
    data->finger_polls = 0;
    fpc2534_identify(data->dev);
}

/* ------------------------------------------------------------------ frame handling */

static void handle_status(const struct device *dev, const fpc_cmd_status_response_t *r) {
    struct fpc2534_data *data = dev->data;

    data->st.last_state = r->state;
    data->st.ready = (r->state & STATE_APP_FW_READY) != 0;

    LOG_INF("status: event=%u state=0x%04x%s%s%s%s fail=%u", r->event, r->state,
            (r->state & STATE_FINGER_DOWN) ? " FINGER" : "",
            (r->state & STATE_ENROLL) ? " ENROLL" : "",
            (r->state & STATE_IDENTIFY) ? " IDENTIFY" : "",
            (r->state & STATE_SECURE_INTERFACE) ? " SECURE" : "", r->app_fail_code);

    if (r->state & STATE_SECURE_INTERFACE) {
        link_encrypted(data);
        return;
    }
    if (data->link != LINK_UP) {
        link_status(dev, r);
        return;
    }
    if (!data->st.ready) {
        LOG_WRN("sensor is not ready any more");
        data->link = LINK_BOOT;
        k_work_reschedule(&data->link_work, K_MSEC(LINK_REPLY_MS));
        return;
    }

    if (r->app_fail_code == FPC_RESULT_IDENTIFY_LOCKOUT) {
        LOG_WRN("identify lockout, retry in %d ms", CONFIG_FPC2534_LOCKOUT_RETRY_MS);
        schedule_rearm(data, CONFIG_FPC2534_LOCKOUT_RETRY_MS, true);
    }

    if (data->mode == MODE_ENROLL && data->link_retried && !(r->state & STATE_ENROLL)) {
        LOG_WRN("enroll did not start, try again");
        data->mode = MODE_IDLE;
    }

    if (!(r->state & (STATE_ENROLL | STATE_IDENTIFY | STATE_NAVIGATION))) {
        if (data->mode == MODE_IDENTIFY) {
            data->mode = MODE_IDLE;
        }
        schedule_rearm(data, CONFIG_FPC2534_REARM_DELAY_MS, false);
    }
}

static void handle_frame(const struct device *dev, uint16_t flags, const uint8_t *p, size_t len) {
    struct fpc2534_data *data = dev->data;

    if (flags & FPC_FRAME_FLAG_SECURE) {
        data->st.frames_bad++;
        link_encrypted(data);
        return;
    }
    if (len < sizeof(fpc_cmd_hdr_t)) {
        data->st.frames_bad++;
        return;
    }
    const fpc_cmd_hdr_t *hdr = (const fpc_cmd_hdr_t *)p;
    data->st.frames_ok++;

    data->link_retried = data->link_tries > 0;
    if (data->link == LINK_UP) {
        data->link_tries = 0;
        k_work_cancel_delayable(&data->link_work);
    }

    switch (hdr->cmd_id) {
    case CMD_STATUS:
        if (len >= sizeof(fpc_cmd_status_response_t)) {
            handle_status(dev, (const fpc_cmd_status_response_t *)p);
        }
        break;

    case CMD_VERSION:
        if (len >= sizeof(fpc_cmd_version_response_t)) {
            const fpc_cmd_version_response_t *v = (const fpc_cmd_version_response_t *)p;
            size_t n = MIN((size_t)v->version_str_len, len - sizeof(*v));
            LOG_INF("version: %.*s", (int)n, v->version_str);
        }
        break;

    case CMD_ENROLL:
        if (len >= sizeof(fpc_cmd_enroll_status_response_t)) {
            const fpc_cmd_enroll_status_response_t *e = (const void *)p;
            LOG_INF("enroll: feedback=%u remaining=%u id=%u", e->feedback, e->samples_remaining,
                    e->id);
            if (e->samples_remaining == 0 && e->feedback == ENROLL_FEEDBACK_DONE) {
                LOG_INF("enroll done (id %u)", e->id);
                data->mode = MODE_IDLE;
                fpc2534_request_list(dev);
            }
        }
        break;

    case CMD_IDENTIFY:
        if (len >= sizeof(fpc_cmd_identify_status_response_t)) {
            const fpc_cmd_identify_status_response_t *r = (const void *)p;
            if (r->match == IDENTIFY_RESULT_MATCH) {
                data->st.matches++;
                LOG_INF("identify: MATCH id=%u", r->tpl_id.id);
                if (!fpc2534_match_hook(dev, r->tpl_id.id)) {
                    run_bindings(dev);
                }
            } else {
                data->st.no_matches++;
                LOG_INF("identify: no match");
            }
        }
        break;

    case CMD_LIST_TEMPLATES:
        if (len >= sizeof(fpc_cmd_template_info_response_t)) {
            const fpc_cmd_template_info_response_t *t = (const void *)p;
            data->st.templates = t->number_of_templates;
            LOG_INF("templates: %u", t->number_of_templates);
            if (data->link == LINK_LIST) {
                data->link = LINK_UP;
                data->link_tries = 0;
                data->boot_wait_ms = LINK_BOOT_MS;
                k_work_cancel_delayable(&data->link_work);
            }
            schedule_rearm(data, CONFIG_FPC2534_REARM_DELAY_MS, false);
        }
        break;

    case CMD_GET_SYSTEM_CONFIG:
        handle_config(dev, p, len);
        break;

    default:
        LOG_INF("frame cmd 0x%04x (%u bytes)", hdr->cmd_id, (unsigned)len);
        break;
    }
}

static void parse_work_handler(struct k_work *work) {
    struct fpc2534_data *data = CONTAINER_OF(work, struct fpc2534_data, parse_work);

    while (true) {
        if (data->frame_len < FPC_FRAME_HDR_SIZE) {
            data->frame_len += ring_buf_get(&data->ring, &data->frame[data->frame_len],
                                            FPC_FRAME_HDR_SIZE - data->frame_len);
            if (data->frame_len < FPC_FRAME_HDR_SIZE) {
                return;
            }
        }

        uint16_t ver = sys_get_le16(&data->frame[0]);
        uint16_t type = sys_get_le16(&data->frame[2]);
        uint16_t flags = sys_get_le16(&data->frame[4]);
        uint16_t size = sys_get_le16(&data->frame[6]);

        if (ver != FPC_FRAME_PROTOCOL_VERSION ||
            (type != FPC_FRAME_TYPE_CMD_RESPONSE && type != FPC_FRAME_TYPE_CMD_EVENT) ||
            size > MAX_FRAME - FPC_FRAME_HDR_SIZE) {
            /* resync: drop one byte */
            memmove(data->frame, data->frame + 1, data->frame_len - 1);
            data->frame_len--;
            data->st.frames_bad++;
            continue;
        }

        size_t want = FPC_FRAME_HDR_SIZE + size;
        data->frame_len +=
            ring_buf_get(&data->ring, &data->frame[data->frame_len], want - data->frame_len);
        if (data->frame_len < want) {
            return;
        }

        handle_frame(data->dev, flags, &data->frame[FPC_FRAME_HDR_SIZE], size);
        data->frame_len = 0;
    }
}

/* ------------------------------------------------------------------ public API */

int fpc2534_request_status(const struct device *dev) { return send_cmd(dev, CMD_STATUS, NULL, 0); }

int fpc2534_request_version(const struct device *dev) {
    return send_cmd(dev, CMD_VERSION, NULL, 0);
}

int fpc2534_request_list(const struct device *dev) {
    return send_cmd(dev, CMD_LIST_TEMPLATES, NULL, 0);
}

int fpc2534_abort(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    data->mode = MODE_IDLE;
    return send_cmd(dev, CMD_ABORT, NULL, 0);
}

int fpc2534_enroll(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    fpc_id_type_t id = {.type = ID_TYPE_GENERATE_NEW, .id = 0};

    if (data->link != LINK_UP) {
        return -EAGAIN;
    }
    k_work_cancel_delayable(&data->rearm_work);
    if (data->st.last_state & (STATE_IDENTIFY | STATE_NAVIGATION)) {
        send_cmd(dev, CMD_ABORT, NULL, 0);
        k_msleep(100);
    }
    data->mode = MODE_ENROLL;
    data->st.last_state |= STATE_ENROLL;
    return send_cmd(dev, CMD_ENROLL, &id, sizeof(id));
}

int fpc2534_identify(const struct device *dev) {
    struct fpc2534_data *data = dev->data;
    struct __packed {
        fpc_id_type_t id;
        uint16_t tag;
    } req = {.id = {.type = ID_TYPE_ALL, .id = 0}, .tag = 1};

    if (data->link != LINK_UP) {
        return -EAGAIN;
    }
    data->mode = MODE_IDENTIFY;
    data->st.last_state |= STATE_IDENTIFY;
    return send_cmd(dev, CMD_IDENTIFY, &req, sizeof(req));
}

int fpc2534_delete_all(const struct device *dev) {
    fpc_id_type_t id = {.type = ID_TYPE_ALL, .id = 0};
    return send_cmd(dev, CMD_DELETE_TEMPLATE, &id, sizeof(id));
}

int fpc2534_delete(const struct device *dev, uint16_t tid) {
    fpc_id_type_t id = {.type = ID_TYPE_SPECIFIED, .id = tid};
    return send_cmd(dev, CMD_DELETE_TEMPLATE, &id, sizeof(id));
}

int fpc2534_hw_reset(const struct device *dev) {
    struct fpc2534_data *data = dev->data;

    data->boot_wait_ms = LINK_BOOT_MS;
    link_restart(dev);
    return 0;
}

int fpc2534_set_identify_loop(const struct device *dev, bool on) {
    struct fpc2534_data *data = dev->data;
    data->loop_enabled = on;
    if (on) {
        schedule_rearm(data, 10, true);
    } else {
        k_work_cancel_delayable(&data->rearm_work);
        if (data->mode == MODE_IDENTIFY) {
            fpc2534_abort(dev);
        }
    }
    return 0;
}

void fpc2534_get_stats(const struct device *dev, struct fpc2534_stats *out) {
    struct fpc2534_data *data = dev->data;
    *out = data->st;
    out->rx_on = data->rx_on;
    out->identify_loop = data->loop_enabled;
    out->link_up = data->link == LINK_UP;
}

/* ------------------------------------------------------------------ init */

static int fpc2534_init(const struct device *dev) {
    const struct fpc2534_config *cfg = dev->config;
    struct fpc2534_data *data = dev->data;
    int err;

    data->dev = dev;
    data->loop_enabled = IS_ENABLED(CONFIG_FPC2534_IDENTIFY_LOOP);
    ring_buf_init(&data->ring, sizeof(data->ring_mem), data->ring_mem);
    k_work_init(&data->parse_work, parse_work_handler);
    k_work_init_delayable(&data->idle_work, idle_work_handler);
    k_work_init_delayable(&data->rearm_work, rearm_work_handler);
    k_work_init_delayable(&data->link_work, link_work_handler);
    data->boot_wait_ms = LINK_BOOT_MS;
    k_sem_init(&data->tx_done, 0, 1);
    k_mutex_init(&data->tx_lock);

    if (!device_is_ready(cfg->uart) || !gpio_is_ready_dt(&cfg->irq)) {
        LOG_ERR("UART or IRQ GPIO not ready");
        return -ENODEV;
    }

    if (cfg->wakeup.port) {
        gpio_pin_configure_dt(&cfg->wakeup, GPIO_OUTPUT_INACTIVE); /* SYS_WU high */
    }
    if (cfg->reset.port) {
        gpio_pin_configure_dt(&cfg->reset, GPIO_OUTPUT_ACTIVE); /* hold in reset */
    }

    err = uart_callback_set(cfg->uart, uart_cb, (void *)dev);
    if (err) {
        LOG_ERR("uart_callback_set failed: %d (async API missing?)", err);
        return err;
    }

    gpio_pin_configure_dt(&cfg->irq, GPIO_INPUT);
    gpio_init_callback(&data->irq_cb, irq_handler, BIT(cfg->irq.pin));
    gpio_add_callback(cfg->irq.port, &data->irq_cb);
    irq_set_trigger(dev, true);

    if (cfg->reset.port) {
        k_busy_wait(10000);
        gpio_pin_set_dt(&cfg->reset, 0); /* release; sensor sends status when ready */
    }
    k_work_reschedule(&data->link_work, K_MSEC(LINK_BOOT_MS));
    return 0;
}

#define FPC_BINDINGS(n)                                                                            \
    COND_CODE_1(DT_INST_NODE_HAS_PROP(n, bindings),                                                \
                (static const struct zmk_behavior_binding fpc_bindings_##n[] = {LISTIFY(           \
                     DT_INST_PROP_LEN(n, bindings), FPC_BINDING_ENTRY, (, ), n)};),                \
                (static const struct zmk_behavior_binding *const fpc_bindings_##n = NULL;))

#define FPC_BINDING_ENTRY(idx, n)                                                                  \
    {                                                                                              \
        .behavior_dev = DEVICE_DT_NAME(DT_INST_PHANDLE_BY_IDX(n, bindings, idx)),                  \
        .param1 = COND_CODE_0(DT_INST_PHA_HAS_CELL_AT_IDX(n, bindings, idx, param1), (0),          \
                              (DT_INST_PHA_BY_IDX(n, bindings, idx, param1))),                     \
        .param2 = COND_CODE_0(DT_INST_PHA_HAS_CELL_AT_IDX(n, bindings, idx, param2), (0),          \
                              (DT_INST_PHA_BY_IDX(n, bindings, idx, param2))),                     \
    }

#define FPC2534_DEFINE(n)                                                                          \
    FPC_BINDINGS(n)                                                                                \
    static struct fpc2534_data fpc2534_data_##n;                                                   \
    static const struct fpc2534_config fpc2534_config_##n = {                                      \
        .uart = DEVICE_DT_GET(DT_INST_BUS(n)),                                                     \
        .irq = GPIO_DT_SPEC_INST_GET(n, irq_gpios),                                                \
        .reset = GPIO_DT_SPEC_INST_GET_OR(n, reset_gpios, {0}),                                    \
        .wakeup = GPIO_DT_SPEC_INST_GET_OR(n, wakeup_gpios, {0}),                                  \
        .bindings = fpc_bindings_##n,                                                              \
        .bindings_len = DT_INST_PROP_LEN_OR(n, bindings, 0),                                       \
    };                                                                                             \
    DEVICE_DT_INST_DEFINE(n, fpc2534_init, NULL, &fpc2534_data_##n, &fpc2534_config_##n,           \
                          POST_KERNEL, CONFIG_FPC2534_INIT_PRIORITY, NULL);

DT_INST_FOREACH_STATUS_OKAY(FPC2534_DEFINE)
