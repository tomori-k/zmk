/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#define DT_DRV_COMPAT zmk_input_processor_rate_limit

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <drivers/input_processor.h>

#include <zephyr/logging/log.h>

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_LOG_LEVEL);

struct rate_limit_config {
    uint8_t type;
    size_t codes_len;
    const uint16_t *codes;
    int32_t *held; /* movement not passed on yet, for each code */
};

struct rate_limit_data {
    int64_t last_report;
    bool in_report;
    bool pass;
};

/* The decision is made once for each report (the events up to the one with sync), so
 * that X and Y stay together. */
static int rate_limit_handle_event(const struct device *dev, struct input_event *event,
                                   uint32_t param1, uint32_t param2,
                                   struct zmk_input_processor_state *state) {
    const struct rate_limit_config *cfg = dev->config;
    struct rate_limit_data *data = dev->data;

    if (event->type != cfg->type) {
        return ZMK_INPUT_PROC_CONTINUE;
    }

    for (size_t i = 0; i < cfg->codes_len; i++) {
        if (cfg->codes[i] != event->code) {
            continue;
        }

        if (!data->in_report) {
            int64_t now = k_uptime_get();

            data->pass = data->last_report == 0 || now - data->last_report >= param1;
            if (data->pass) {
                data->last_report = now;
            }
        }
        data->in_report = !event->sync;

        cfg->held[i] += event->value;
        if (!data->pass) {
            return ZMK_INPUT_PROC_STOP;
        }
        event->value = cfg->held[i];
        cfg->held[i] = 0;
        return ZMK_INPUT_PROC_CONTINUE;
    }

    return ZMK_INPUT_PROC_CONTINUE;
}

static struct zmk_input_processor_driver_api rate_limit_driver_api = {
    .handle_event = rate_limit_handle_event,
};

#define RATE_LIMIT_INST(n)                                                                         \
    static const uint16_t rate_limit_codes_##n[] = DT_INST_PROP(n, codes);                         \
    static int32_t rate_limit_held_##n[DT_INST_PROP_LEN(n, codes)];                                \
    static struct rate_limit_data rate_limit_data_##n;                                             \
    static const struct rate_limit_config rate_limit_config_##n = {                                \
        .type = DT_INST_PROP(n, type),                                                             \
        .codes_len = DT_INST_PROP_LEN(n, codes),                                                   \
        .codes = rate_limit_codes_##n,                                                             \
        .held = rate_limit_held_##n,                                                               \
    };                                                                                             \
    DEVICE_DT_INST_DEFINE(n, NULL, NULL, &rate_limit_data_##n, &rate_limit_config_##n,             \
                          POST_KERNEL, CONFIG_KERNEL_INIT_PRIORITY_DEFAULT,                        \
                          &rate_limit_driver_api);

DT_INST_FOREACH_STATUS_OKAY(RATE_LIMIT_INST)
