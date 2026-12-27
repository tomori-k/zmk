/*
 * Copyright (c) 2026 The ZMK Contributors
 *
 * SPDX-License-Identifier: MIT
 */

#define DT_DRV_COMPAT zmk_input_processor_rotate

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/sys/util.h>
#include <drivers/input_processor.h>

#include <zephyr/logging/log.h>

LOG_MODULE_DECLARE(zmk, CONFIG_ZMK_LOG_LEVEL);

#define ONE 32768

/* sin(0..90 degrees) * ONE */
static const uint16_t sine[91] = {
    0,     572,   1144,  1715,  2286,  2856,  3425,  3993,  4560,  5126,  5690,  6252,  6813,
    7371,  7927,  8481,  9032,  9580,  10126, 10668, 11207, 11743, 12275, 12803, 13328, 13848,
    14365, 14876, 15384, 15886, 16384, 16877, 17364, 17847, 18324, 18795, 19261, 19720, 20174,
    20622, 21063, 21498, 21926, 22348, 22763, 23170, 23571, 23965, 24351, 24730, 25102, 25466,
    25822, 26170, 26510, 26842, 27166, 27482, 27789, 28088, 28378, 28660, 28932, 29197, 29452,
    29698, 29935, 30163, 30382, 30592, 30792, 30983, 31164, 31336, 31499, 31651, 31795, 31928,
    32052, 32166, 32270, 32365, 32449, 32524, 32588, 32643, 32688, 32723, 32748, 32763, 32768,
};

struct rotate_config {
    uint8_t type;
    uint16_t x_code;
    uint16_t y_code;
};

struct rotate_data {
    /* Rotated movement not reported yet, in 1/ONE counts. */
    int64_t x;
    int64_t y;
};

static int32_t sin_deg(uint32_t deg) {
    deg %= 360;
    if (deg >= 180) {
        return -sin_deg(deg - 180);
    }
    return sine[deg <= 90 ? deg : 180 - deg];
}

static int32_t take(int64_t *acc) {
    int32_t counts = (int32_t)(*acc / ONE);

    *acc -= (int64_t)counts * ONE;
    return counts;
}

/* X and Y arrive as separate events, but each of them moves the pointer along both
 * axes after the rotation. An event adds its share to both, and carries out what has
 * been added up for its own axis. The part that does not fit in this event goes out
 * with the next one, so no movement is lost, however slow. */
static int rotate_handle_event(const struct device *dev, struct input_event *event, uint32_t param1,
                               uint32_t param2, struct zmk_input_processor_state *state) {
    const struct rotate_config *cfg = dev->config;
    struct rotate_data *data = dev->data;

    if (event->type != cfg->type) {
        return ZMK_INPUT_PROC_CONTINUE;
    }

    int32_t s = sin_deg(param1);
    int32_t c = sin_deg(param1 + 90);

    /* Y points down, so this turns counter-clockwise on the screen. */
    if (event->code == cfg->x_code) {
        data->x += (int64_t)event->value * c;
        data->y -= (int64_t)event->value * s;
        event->value = take(&data->x);
    } else if (event->code == cfg->y_code) {
        data->x += (int64_t)event->value * s;
        data->y += (int64_t)event->value * c;
        event->value = take(&data->y);
    }

    return ZMK_INPUT_PROC_CONTINUE;
}

static struct zmk_input_processor_driver_api rotate_driver_api = {
    .handle_event = rotate_handle_event,
};

#define ROTATE_INST(n)                                                                             \
    static struct rotate_data rotate_data_##n;                                                     \
    static const struct rotate_config rotate_config_##n = {                                        \
        .type = DT_INST_PROP(n, type),                                                             \
        .x_code = DT_INST_PROP(n, x_code),                                                         \
        .y_code = DT_INST_PROP(n, y_code),                                                         \
    };                                                                                             \
    DEVICE_DT_INST_DEFINE(n, NULL, NULL, &rotate_data_##n, &rotate_config_##n, POST_KERNEL,        \
                          CONFIG_KERNEL_INIT_PRIORITY_DEFAULT, &rotate_driver_api);

DT_INST_FOREACH_STATUS_OKAY(ROTATE_INST)
