/* The few ZMK declarations fpc2534.c uses, so that it builds without ZMK.
 * SPDX-License-Identifier: MIT */
#pragma once
#include <stdbool.h>
#include <stdint.h>

struct zmk_behavior_binding {
    const char *behavior_dev;
    uint32_t param1;
    uint32_t param2;
};

struct zmk_behavior_binding_event {
    int layer;
    uint32_t position;
    int64_t timestamp;
};

static inline int zmk_behavior_queue_add(const struct zmk_behavior_binding_event *event,
                                         const struct zmk_behavior_binding binding, bool press,
                                         uint32_t wait) {
    return 0;
}

static inline int zmk_keymap_highest_layer_active(void) { return 0; }
