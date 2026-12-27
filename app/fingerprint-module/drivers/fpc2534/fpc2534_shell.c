/*
 * Shell commands for the FPC2534 driver: "fp help"
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/shell/shell.h>
#include <zephyr/device.h>
#include <stdlib.h>
#include <zmk_fpc2534/fpc2534.h>

#define FPC_NODE DT_COMPAT_GET_ANY_STATUS_OKAY(fpc_fpc2534)

static const struct device *fp_dev(const struct shell *sh) {
    const struct device *dev = DEVICE_DT_GET(FPC_NODE);
    if (!device_is_ready(dev)) {
        shell_error(sh, "fpc2534 not ready");
        return NULL;
    }
    return dev;
}

#define SIMPLE_CMD(name, fn)                                                                       \
    static int cmd_##name(const struct shell *sh, size_t argc, char **argv) {                      \
        const struct device *dev = fp_dev(sh);                                                     \
        if (!dev) {                                                                                \
            return -ENODEV;                                                                        \
        }                                                                                          \
        int err = fn(dev);                                                                         \
        shell_print(sh, "%s", err ? "error" : "sent (result is logged)");                          \
        return err;                                                                                \
    }

SIMPLE_CMD(status, fpc2534_request_status)
SIMPLE_CMD(version, fpc2534_request_version)
SIMPLE_CMD(list, fpc2534_request_list)
SIMPLE_CMD(enroll, fpc2534_enroll)
SIMPLE_CMD(identify, fpc2534_identify)
SIMPLE_CMD(abort, fpc2534_abort)
SIMPLE_CMD(reset, fpc2534_hw_reset)

static int cmd_delete(const struct shell *sh, size_t argc, char **argv) {
    const struct device *dev = fp_dev(sh);
    if (!dev) {
        return -ENODEV;
    }
    if (argc < 2) {
        shell_print(sh, "usage: fp delete all|<id>");
        return -EINVAL;
    }
    int err = strcmp(argv[1], "all") == 0 ? fpc2534_delete_all(dev)
                                          : fpc2534_delete(dev, (uint16_t)atoi(argv[1]));
    if (!err) {
        fpc2534_request_list(dev);
    }
    shell_print(sh, "%s", err ? "error" : "sent");
    return err;
}

static int cmd_loop(const struct shell *sh, size_t argc, char **argv) {
    const struct device *dev = fp_dev(sh);
    if (!dev) {
        return -ENODEV;
    }
    if (argc < 2) {
        shell_print(sh, "usage: fp loop on|off");
        return -EINVAL;
    }
    bool on = strcmp(argv[1], "on") == 0;
    fpc2534_set_identify_loop(dev, on);
    shell_print(sh, "identify loop %s", on ? "on" : "off");
    return 0;
}

static int cmd_stats(const struct shell *sh, size_t argc, char **argv) {
    const struct device *dev = fp_dev(sh);
    if (!dev) {
        return -ENODEV;
    }
    struct fpc2534_stats s;
    fpc2534_get_stats(dev, &s);
    shell_print(sh, "ready=%d state=0x%04x templates=%u loop=%d rx_on=%d", s.ready, s.last_state,
                s.templates, s.identify_loop, s.rx_on);
    shell_print(sh, "irq=%u rx_enable=%u rx_reenable=%u last_irq_to_rx=%lld us rx_bytes=%u",
                s.irq_count, s.rx_enable_count, s.rx_reenable, s.last_irq_to_rx_us, s.rx_bytes);
    shell_print(sh, "frames ok=%u bad=%u  match=%u no_match=%u", s.frames_ok, s.frames_bad,
                s.matches, s.no_matches);
    shell_print(sh, "link=%s sleep_when_idle=%s cfg_writes=%u timeouts=%u resets=%u",
                s.link_up ? "up" : "down",
                s.stop_mode == FPC2534_STOP_MODE_ON    ? "on"
                : s.stop_mode == FPC2534_STOP_MODE_OFF ? "OFF (5.2 mA)"
                                                       : "unknown",
                s.cfg_writes, s.timeouts, s.resets);
    return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(fp_cmds, SHELL_CMD(status, NULL, "request status", cmd_status),
                               SHELL_CMD(version, NULL, "request firmware version", cmd_version),
                               SHELL_CMD(list, NULL, "list templates", cmd_list),
                               SHELL_CMD(enroll, NULL, "enroll a new finger", cmd_enroll),
                               SHELL_CMD(identify, NULL, "identify once", cmd_identify),
                               SHELL_CMD(abort, NULL, "abort enroll/identify", cmd_abort),
                               SHELL_CMD(delete, NULL, "delete all|<id>", cmd_delete),
                               SHELL_CMD(loop, NULL, "identify loop on|off", cmd_loop),
                               SHELL_CMD(reset, NULL, "hardware reset", cmd_reset),
                               SHELL_CMD(stats, NULL, "driver counters", cmd_stats),
                               SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(fp, &fp_cmds, "FPC2534 fingerprint sensor", NULL);
