/*
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <zephyr/device.h>
#include <stdint.h>

/* "Stop mode for UART" in the sensor's system configuration. Off: it draws 5.2 mA
 * whenever it is not looking for a finger. */
enum fpc2534_stop_mode {
    FPC2534_STOP_MODE_UNKNOWN,
    FPC2534_STOP_MODE_OFF,
    FPC2534_STOP_MODE_ON,
};

struct fpc2534_stats {
    uint32_t irq_count;
    uint32_t rx_enable_count;
    uint32_t frames_ok;
    uint32_t frames_bad;
    uint32_t rx_bytes;
    uint32_t rx_reenable; /* RX restarted because IRQ rose during rx_disable */
    uint32_t matches;
    uint32_t no_matches;
    uint32_t timeouts;   /* commands without an answer in time */
    uint32_t resets;     /* resets after the first start */
    uint32_t cfg_writes; /* times the stop mode flag was written */
    enum fpc2534_stop_mode stop_mode;
    bool link_up; /* configuration checked and templates listed */
    uint16_t last_state;
    uint16_t templates;
    bool ready;
    bool rx_on;
    bool identify_loop;
    int64_t last_irq_to_rx_us; /* IRQ edge -> uart_rx_enable() returned */
};

int fpc2534_request_status(const struct device *dev);
int fpc2534_request_version(const struct device *dev);
int fpc2534_request_list(const struct device *dev);
int fpc2534_enroll(const struct device *dev);
int fpc2534_identify(const struct device *dev);
int fpc2534_abort(const struct device *dev);
int fpc2534_delete_all(const struct device *dev);
int fpc2534_delete(const struct device *dev, uint16_t id);
int fpc2534_hw_reset(const struct device *dev);
int fpc2534_set_identify_loop(const struct device *dev, bool on);
void fpc2534_get_stats(const struct device *dev, struct fpc2534_stats *out);

/* Called on every identify match (from the driver's work context). Define it
 * to take over the action; return true to skip the devicetree bindings. */
bool fpc2534_match_hook(const struct device *dev, uint16_t template_id);
