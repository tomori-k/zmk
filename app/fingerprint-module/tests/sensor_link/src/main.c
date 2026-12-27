/*
 * The FPC2534 driver against a simulated sensor that sleeps like the datasheet says:
 * asleep it hears nothing until SYS_WU is pulled low for more than one character and
 * 500 us have passed. Each case is one start of the keyboard; the case is chosen on
 * the command line (run.sh runs them all).
 *
 * The behaviour of the sensor is taken from the datasheet and fpc_api.h, not from a
 * real one.
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio/gpio_emul.h>
#include <zephyr/drivers/serial/uart_emul.h>
#include <zephyr/sys/printk.h>
#include <string.h>
#include <stdlib.h>
#include <cmdline.h>
#include <posix_board_if.h>
#include <posix_native_task.h>

#include <fpc_api.h>
#include <zmk_fpc2534/fpc2534.h>

#define PIN_RST 3
#define PIN_IRQ 5
#define PIN_WAKE 15

#define FACTORY_FLAGS (CFG_SYS_FLAG_STATUS_EVT_AT_BOOT | CFG_SYS_FLAG_UART_IRQ_BEFORE_TX)

static const struct device *const gpio = DEVICE_DT_GET(DT_NODELABEL(gpio0));
static const struct device *const uart = DEVICE_DT_GET(DT_NODELABEL(sensor_uart));
static const struct device *const fpc = DEVICE_DT_GET(DT_NODELABEL(fpc2534));

/* ---------------------------------------------------------------- simulated sensor */

static struct {
    /* how it behaves */
    bool no_boot_status;
    int dead_boots; /* does not run at all after this many resets */
    bool custom_missing;
    bool cfg_volatile; /* forgets the configuration in a reset */
    bool cfg_ignored;
    bool encrypted;
    int lose_identify; /* ignores this many identify commands */
    int lose_replies;
    uint16_t templates;

    /* what it is doing */
    fpc_system_config_t cfg;
    bool running;
    bool asleep;
    uint16_t state;
    int64_t awake_at; /* us */

    /* what happened */
    int boots, writes, commands, unheard, identifies, blocked_breaks;
} sim;

static fpc_system_config_t factory;

struct msg {
    bool boot;
    uint16_t len;
    uint8_t b[64];
};
K_MSGQ_DEFINE(to_sensor, sizeof(struct msg), 16, 4);

static int64_t now_us(void) { return k_ticks_to_us_floor64(k_uptime_ticks()); }

static void sample_reset(struct k_timer *t) {
    static bool was_reset;
    bool in_reset = gpio_emul_output_get(gpio, PIN_RST) == 0;

    if (in_reset) {
        sim.running = false;
    } else if (was_reset) {
        struct msg m = {.boot = true};
        k_msgq_put(&to_sensor, &m, K_NO_WAIT);
    }
    was_reset = in_reset;
}
K_TIMER_DEFINE(reset_timer, sample_reset, NULL);

/* CMakeLists.txt puts this in place of the driver's k_busy_wait(): the driver uses it
 * for the length of the wake pulse, too short for a timer to see. */
void sim_busy_wait(uint32_t us) {
    k_busy_wait(us);
    if (gpio_emul_output_get(gpio, PIN_WAKE) == 0 && us > 10) {
        struct fpc2534_stats s;

        fpc2534_get_stats(fpc, &s);
        if (s.rx_on) {
            sim.blocked_breaks++; /* the nRF's UART would hold the pin high */
        } else if (sim.asleep) {
            sim.asleep = false;
            sim.awake_at = now_us() + 500;
        }
    }
}

static void on_host_tx(const struct device *dev, size_t size, void *user_data) {
    struct msg m = {0};

    m.len = uart_emul_get_tx_data(dev, m.b, sizeof(m.b));
    if (!sim.running || sim.asleep || now_us() < sim.awake_at) {
        sim.unheard++;
        return;
    }
    k_msgq_put(&to_sensor, &m, K_NO_WAIT);
}

static void reply(uint16_t type, uint16_t flags, const void *payload, uint16_t len) {
    uint8_t f[128];
    uint16_t h[4] = {FPC_FRAME_PROTOCOL_VERSION, type, FPC_FRAME_FLAG_SENDER_FW_APP | flags, len};

    memcpy(f, h, sizeof(h));
    memcpy(f + sizeof(h), payload, len);
    if (sim.lose_replies > 0) {
        sim.lose_replies--;
        return;
    }
    gpio_emul_input_set(gpio, PIN_IRQ, 1);
    k_msleep(1);
    uart_emul_put_rx_data(uart, f, sizeof(h) + len);
    k_usleep(300);
    gpio_emul_input_set(gpio, PIN_IRQ, 0);
}

static void send_status(uint16_t event, uint16_t fail) {
    fpc_cmd_status_response_t r = {
        .cmd = {.cmd_id = CMD_STATUS, .type = FPC_FRAME_TYPE_CMD_EVENT},
        .event = event,
        .state = sim.state,
        .app_fail_code = fail,
    };
    reply(FPC_FRAME_TYPE_CMD_EVENT, sim.encrypted ? FPC_FRAME_FLAG_SECURE : 0, &r, sizeof(r));
}

static void handle(const struct msg *m) {
    const fpc_cmd_hdr_t *hdr = (const void *)&m->b[8];

    sim.commands++;
    if (sim.encrypted) {
        send_status(EVENT_CMD_FAILED, 0);
        return;
    }
    switch (hdr->cmd_id) {
    case CMD_GET_SYSTEM_CONFIG: {
        const fpc_cmd_get_config_request_t *q = (const void *)hdr;
        fpc_cmd_get_config_response_t r = {
            .cmd = {.cmd_id = CMD_GET_SYSTEM_CONFIG, .type = FPC_FRAME_TYPE_CMD_RESPONSE},
            .config_type = q->config_type,
            .cfg = q->config_type == FPC_SYS_CFG_TYPE_CUSTOM ? sim.cfg : factory,
        };
        if (q->config_type == FPC_SYS_CFG_TYPE_CUSTOM && sim.custom_missing) {
            send_status(EVENT_CMD_FAILED, FPC_RESULT_DATA_NOT_SET);
        } else {
            reply(FPC_FRAME_TYPE_CMD_RESPONSE, 0, &r, sizeof(r));
        }
        break;
    }
    case CMD_SET_SYSTEM_CONFIG:
        sim.writes++;
        if (!sim.cfg_ignored) {
            sim.cfg = ((const fpc_cmd_set_config_request_t *)hdr)->cfg;
            sim.custom_missing = false;
        }
        send_status(EVENT_NONE, 0);
        break;
    case CMD_LIST_TEMPLATES: {
        fpc_cmd_template_info_response_t r = {
            .cmd = {.cmd_id = CMD_LIST_TEMPLATES, .type = FPC_FRAME_TYPE_CMD_RESPONSE},
            .number_of_templates = sim.templates,
        };
        reply(FPC_FRAME_TYPE_CMD_RESPONSE, 0, &r, sizeof(r));
        break;
    }
    case CMD_IDENTIFY:
        if (sim.lose_identify > 0) {
            sim.lose_identify--;
            break;
        }
        sim.identifies++;
        sim.state |= STATE_IDENTIFY;
        send_status(EVENT_NONE, 0);
        break;
    case CMD_ABORT:
        sim.state &= ~STATE_IDENTIFY;
        send_status(EVENT_IDLE, 0);
        break;
    default:
        send_status(EVENT_NONE, 0);
        break;
    }
}

static void sensor_thread(void) {
    struct msg m;

    while (true) {
        k_msgq_get(&to_sensor, &m, K_FOREVER);
        if (m.boot) {
            sim.boots++;
            if (sim.boots <= sim.dead_boots) {
                continue;
            }
            k_msleep(150);
            sim.running = true;
            sim.asleep = false;
            sim.state = STATE_APP_FW_READY;
            if (sim.cfg_volatile) {
                sim.cfg = factory;
            }
            if (!sim.no_boot_status) {
                send_status(EVENT_NONE, 0);
            }
        } else {
            handle(&m);
        }
        sim.asleep = (sim.cfg.sys_flags & CFG_SYS_FLAG_UART_IN_STOP_MODE) != 0;
    }
}
K_THREAD_DEFINE(sensor, 4096, sensor_thread, NULL, NULL, NULL, K_PRIO_COOP(2), 0, 0);

/* ---------------------------------------------------------------- cases */

static char *arg_case;

static void add_args(void) {
    static struct args_struct_t args[] = {
        {.option = "case", .name = "name", .type = 's', .dest = (void *)&arg_case},
        ARG_TABLE_ENDMARKER,
    };
    native_add_command_line_opts(args);
}
NATIVE_TASK(add_args, PRE_BOOT_1, 1);

static bool is(const char *name) { return arg_case && strcmp(arg_case, name) == 0; }

static int failures;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        if (!(c)) {                                                                                \
            printk("  failed: %s (line %d)\n", #c, __LINE__);                                      \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

/* Runs before the driver releases the sensor from reset. */
static int sim_init(void) {
    factory = (fpc_system_config_t){
        .version = CFG_VERSION,
        .finger_scan_interval_ms = 34,
        .sys_flags = FACTORY_FLAGS,
        .uart_delay_before_irq_ms = 1,
        .uart_baudrate = CFG_UART_BAUDRATE_921600,
        .idfy_max_consecutive_fails = 5,
        .idfy_lockout_time_s = 15,
        .enroll_touches = 12,
        .enroll_immobile_touches = 3,
        .i2c_address = 0x24,
    };
    sim.cfg = factory;

    if (is("second_start") || is("second_start_no_boot_status") || is("lost_replies") ||
        is("fingers") || is("lost_identify") || is("loop_off")) {
        sim.cfg.sys_flags |= CFG_SYS_FLAG_UART_IN_STOP_MODE;
    }
    sim.no_boot_status = is("no_boot_status") || is("second_start_no_boot_status");
    sim.dead_boots = is("late_sensor") ? 4 : is("no_sensor") ? 1000000 : 0;
    sim.custom_missing = is("custom_missing");
    sim.cfg_volatile = is("cfg_volatile");
    sim.cfg_ignored = is("cfg_ignored");
    sim.encrypted = is("encrypted");
    sim.lose_replies = is("lost_replies") ? 3 : 0;
    sim.lose_identify = is("lost_identify") ? 1 : 0;
    sim.templates = is("fingers") || is("lost_identify") || is("loop_off") ? 2 : 0;

    uart_emul_callback_tx_data_ready_set(uart, on_host_tx, NULL);
    k_timer_start(&reset_timer, K_MSEC(1), K_MSEC(1));
    return 0;
}
SYS_INIT(sim_init, POST_KERNEL, 85); /* the driver is at 90 */

int main(void) {
    struct fpc2534_stats s;
    fpc_system_config_t want = factory;

    want.sys_flags |= CFG_SYS_FLAG_UART_IN_STOP_MODE;
    k_msleep(is("late_sensor") || is("no_sensor") ? 60000 : 10000);
    fpc2534_get_stats(fpc, &s);
    printk("%s: link=%d stop=%d writes=%d boots=%d commands=%d unheard=%d timeouts=%u\n", arg_case,
           s.link_up, s.stop_mode, sim.writes, sim.boots, sim.commands, sim.unheard, s.timeouts);

    if (is("no_sensor")) {
        CHECK(!s.link_up && sim.boots > 1 && sim.boots < 12);
    } else if (is("encrypted")) {
        CHECK(!s.link_up && sim.commands == 0 && sim.boots == 1 && sim.writes == 0);
    } else if (is("cfg_ignored")) {
        CHECK(s.link_up && s.stop_mode == FPC2534_STOP_MODE_OFF && sim.writes == 2);
    } else {
        CHECK(s.link_up);
        CHECK(s.stop_mode == FPC2534_STOP_MODE_ON);
        CHECK(sim.asleep);
        CHECK(!s.rx_on);
        CHECK(memcmp(&sim.cfg, &want, sizeof(want)) == 0);
        bool had_it = is("second_start") || is("second_start_no_boot_status") ||
                      is("lost_replies") || sim.templates > 0;
        CHECK(sim.writes == (had_it ? 0 : is("cfg_volatile") ? 2 : 1));
        if (is("first_start") || is("second_start")) {
            CHECK(sim.unheard == 0 && s.timeouts == 0);
        }

        /* A sleeping sensor hears every command, also right after its last answer. */
        int unheard = sim.unheard;
        int commands = sim.commands;
        for (int i = 0; i < 20; i++) {
            CHECK(fpc2534_request_status(fpc) == 0);
            k_msleep(i % 4);
        }
        k_msleep(2000);
        CHECK(sim.unheard == unheard && sim.commands == commands + 20);
        CHECK(sim.asleep);

        CHECK(sim.identifies == (sim.templates ? 1 : 0));
        if (is("loop_off")) {
            fpc2534_set_identify_loop(fpc, false);
            k_msleep(1000);
            CHECK(!(sim.state & STATE_IDENTIFY) && sim.asleep);
        }
        /* Nothing keeps talking to it once it is settled. */
        commands = sim.commands;
        k_msleep(60000);
        CHECK(sim.commands == commands);
    }

    CHECK(sim.blocked_breaks == 0);
    CHECK(gpio_emul_output_get(gpio, PIN_WAKE) == 1);

    printk("%s %s\n", failures ? "FAIL" : "PASS", arg_case);
    posix_exit(failures ? 1 : 0);
    return 0;
}
