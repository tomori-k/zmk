/*
 * Glue between the fingerprint driver, the PIV applet and the FIDO2
 * authenticator, plus a few shell commands.
 *
 * What a fingerprint match does:
 *   - if a FIDO2 request is waiting for the user: it answers that request;
 *   - otherwise: it opens the PIV signing window and types a PIN + Enter
 *     (macOS asks for the PIN before it talks to the card at all, and the
 *     applet accepts any PIN, so the digits are random and not a secret).
 *
 * SPDX-License-Identifier: MIT
 */
#include <zephyr/kernel.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>
#include <zephyr/settings/settings.h>
#include <zephyr/shell/shell.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/reboot.h>
#include <dt-bindings/zmk/reset.h>
#if IS_ENABLED(CONFIG_RETENTION_BOOT_MODE)
#include <zephyr/retention/bootmode.h>
#endif

#include <dt-bindings/zmk/keys.h>
#include <zmk/behavior.h>
#include <zmk/behavior_queue.h>
#include <zmk/endpoints.h>
#include <zmk/events/position_state_changed.h>
#include <zmk/keymap.h>
#include <zmk/usb.h>

#include <zmk_fpc2534/fpc2534.h>

#include "tok/keystore.h"
#include "tok/piv.h"
#include "tok/port.h"
#include "token_internal.h"

LOG_MODULE_DECLARE(token, CONFIG_ZMK_TOKEN_LOG_LEVEL);

#define FPC_NODE DT_COMPAT_GET_ANY_STATUS_OKAY(fpc_fpc2534)
static const struct device *fpc = DEVICE_DT_GET_OR_NULL(FPC_NODE);

static atomic_t ready;
static K_MUTEX_DEFINE(piv_lock);

bool token_ready(void) { return atomic_get(&ready) != 0; }

bool token_finger_enrolled(void) {
    if (!fpc) {
        return false;
    }
    struct fpc2534_stats st;
    fpc2534_get_stats(fpc, &st);
    return st.templates > 0;
}

int token_piv_apdu(const uint8_t *apdu, size_t len, uint8_t *resp, size_t *resp_len, size_t cap) {
    k_mutex_lock(&piv_lock, K_FOREVER);
    piv_set_setup_incomplete(!token_finger_enrolled());
    bool ok = piv_handle_apdu(apdu, len, resp, resp_len, cap);
    k_mutex_unlock(&piv_lock);
    return ok ? 0 : -EIO;
}

void token_piv_card_reset(void) {
    k_mutex_lock(&piv_lock, K_FOREVER);
    piv_reset_session();
    k_mutex_unlock(&piv_lock);
}

/* ---- typing the PIN ---- */

#if IS_ENABLED(CONFIG_ZMK_TOKEN_PIV_TYPE_PIN)
static void tap(uint32_t keycode) {
    struct zmk_behavior_binding b = {
        .behavior_dev = DEVICE_DT_NAME(DT_NODELABEL(kp)),
        .param1 = keycode,
    };
    struct zmk_behavior_binding_event ev = {
        .layer = 0,
        .position = 0,
        .timestamp = k_uptime_get(),
#if IS_ENABLED(CONFIG_ZMK_SPLIT)
        .source = ZMK_POSITION_STATE_CHANGE_SOURCE_LOCAL,
#endif
    };
    zmk_behavior_queue_add(&ev, b, true, 15);
    zmk_behavior_queue_add(&ev, b, false, 15);
}

/* The card is on USB. Typing into a Bluetooth host would only put stray digits
 * and an Enter there. */
static bool typing_reaches_usb(void) {
    return zmk_endpoint_get_selected().transport == ZMK_TRANSPORT_USB && zmk_usb_is_hid_ready();
}

/* Types random digits + Enter and makes those digits the only PIN the card
 * accepts for this match (a one-time code). */
static void type_pin(void) {
    static const uint32_t keys[10] = {N0, N1, N2, N3, N4, N5, N6, N7, N8, N9};
    uint8_t code[8];
    size_t n = MIN(CONFIG_ZMK_TOKEN_PIN_DIGITS, sizeof(code));
    if (n) {
        sys_csrand_get(code, n);
    }
    for (size_t i = 0; i < n; i++) {
        code[i] = '0' + code[i] % 10;
    }
    k_mutex_lock(&piv_lock, K_FOREVER);
    piv_note_user_presence(code, n);
    k_mutex_unlock(&piv_lock);
    for (size_t i = 0; i < n; i++) {
        tap(keys[code[i] - '0']);
    }
    if (IS_ENABLED(CONFIG_ZMK_TOKEN_PIN_ENTER)) {
        tap(ENTER);
    }
}
#endif

bool fpc2534_match_hook(const struct device *dev, uint16_t template_id) {
    ARG_UNUSED(dev);
    ARG_UNUSED(template_id);
    if (token_uv_waiting()) {
        LOG_INF("match -> FIDO2 request");
        token_uv_matched();
        return true;
    }
#if IS_ENABLED(CONFIG_ZMK_TOKEN_PIV_TYPE_PIN)
    if (!typing_reaches_usb()) {
        LOG_INF("match ignored (keyboard output is not USB)");
        return true;
    }
    LOG_INF("match -> PIV: typing a %d-digit one-time PIN", CONFIG_ZMK_TOKEN_PIN_DIGITS);
    type_pin();
#else
    /* Without typing there is no code to accept: PIV stays locked. */
    LOG_INF("match ignored (PIN typing disabled)");
#endif
    return true;
}

/* ---- start-up ---- */

static struct k_work_delayable init_work;

static void init_handler(struct k_work *work) {
    ARG_UNUSED(work);
    settings_subsys_init();
    if (ks_init()) {
        LOG_ERR("the keys are in a secure element that does not answer");
    }
    k_mutex_lock(&piv_lock, K_FOREVER);
    int rc = piv_init(); /* first boot: generates keys + certificates (a few seconds) */
    k_mutex_unlock(&piv_lock);
    if (rc) {
        LOG_ERR("PIV init failed: %d", rc);
    } else {
        LOG_INF("token ready: \"%s\", keys in %s", piv_identity_name(), ks_backend_name());
    }
    atomic_set(&ready, 1);
}

K_THREAD_STACK_DEFINE(init_stack, CONFIG_ZMK_TOKEN_CCID_STACK_SIZE);
static struct k_work_q init_q;

static int token_init(void) {
    k_work_queue_init(&init_q);
    k_work_queue_start(&init_q, init_stack, K_THREAD_STACK_SIZEOF(init_stack), K_PRIO_PREEMPT(10),
                       &(struct k_work_queue_config){.name = "tok_init"});
    k_work_init_delayable(&init_work, init_handler);
    k_work_schedule_for_queue(&init_q, &init_work, K_MSEC(20));
    return 0;
}

SYS_INIT(token_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);

/* ---- shell ---- */

#if IS_ENABLED(CONFIG_SHELL)
static int cmd_status(const struct shell *sh, size_t argc, char **argv) {
    struct piv_stats st;
    piv_get_stats(&st);
    shell_print(sh, "ready=%d identity=\"%s\" finger_enrolled=%d keys=%s", token_ready(),
                piv_identity_name(), token_finger_enrolled(), ks_backend_name());
    shell_print(sh, "piv: apdus=%u verifies=%u last_pin_len=%d signatures=%u ecdh=%u refused=%u",
                st.apdus, st.verifies, st.last_verify_pin_len, st.signatures, st.ecdh, st.refused);
    uint32_t waits, errors;
    token_ccid_stats(&waits, &errors);
    shell_print(sh, "ccid: waited_for_ready=%u (x20ms) apdu_errors=%u", waits, errors);
    return 0;
}

static int cmd_regen(const struct shell *sh, size_t argc, char **argv) {
    shell_print(sh, "generating a new PIV identity (the Mac must be paired again)...");
    k_mutex_lock(&piv_lock, K_FOREVER);
    int rc = piv_regenerate();
    k_mutex_unlock(&piv_lock);
    if (rc) {
        shell_print(sh, "failed: %d", rc);
    } else {
        shell_print(sh, "done: \"%s\"", piv_identity_name());
    }
    return rc;
}

static void erase_passkeys(void) {
    char n[12];
    for (int i = 0; i < 16; i++) {
        snprintf(n, sizeof(n), "fido/rk%02d", i);
        tok_store_delete(n);
    }
}

static int cmd_fido_wipe(const struct shell *sh, size_t argc, char **argv) {
    erase_passkeys();
    int rc = ks_master_rotate();
    shell_print(sh, rc ? "failed: %d" : "all FIDO2 credentials erased", rc);
    return rc;
}

static int cmd_se_status(const struct shell *sh, size_t argc, char **argv) {
    shell_print(sh, "keys in: %s, secure element: %s", ks_backend_name(), ks_se_status());
    return 0;
}

static int cmd_se_provision(const struct shell *sh, size_t argc, char **argv) {
    if (strcmp(argv[1], "LOCK-FOREVER") != 0) {
        shell_error(sh, "This permanently locks the chip's configuration. To go ahead:");
        shell_error(sh, "  tok se provision LOCK-FOREVER");
        return -EINVAL;
    }
    int rc = ks_se_provision();
    if (rc) {
        shell_error(sh, "failed: %d", rc);
        return rc;
    }
    shell_print(sh, "done, the chip is %s. Next: tok se use", ks_se_status());
    return 0;
}

/* Moving between the chip and flash: the keys cannot move, so the PIV identity
 * is replaced and the passkeys go. */
static int switch_backend(const struct shell *sh, const char *confirm, int (*use)(void)) {
    if (strcmp(confirm, "yes") != 0) {
        shell_error(sh, "This erases the PIV identity and all passkeys. Add \"yes\" to go ahead.");
        return -EINVAL;
    }
    k_mutex_lock(&piv_lock, K_FOREVER);
    int rc = use();
    if (rc == 0) {
        erase_passkeys();
        rc = piv_regenerate();
    }
    k_mutex_unlock(&piv_lock);
    if (rc) {
        shell_error(sh, "failed: %d (keys in: %s)", rc, ks_backend_name());
    } else {
        shell_print(sh, "done: \"%s\", keys in %s", piv_identity_name(), ks_backend_name());
    }
    return rc;
}

static int cmd_se_use(const struct shell *sh, size_t argc, char **argv) {
    return switch_backend(sh, argv[1], ks_use_se);
}

static int cmd_se_leave(const struct shell *sh, size_t argc, char **argv) {
    return switch_backend(sh, argv[1], ks_use_flash);
}

/* Same as ZMK's &bootloader. The xiao_ble//zmk board uses Zephyr's boot-mode
 * retention (GPREGRET), so the reboot type argument alone is ignored. */
static int cmd_bootloader(const struct shell *sh, size_t argc, char **argv) {
    shell_print(sh, "rebooting into the UF2 bootloader...");
    k_msleep(100);
#if IS_ENABLED(CONFIG_RETENTION_BOOT_MODE)
    int rc = bootmode_set(BOOT_MODE_TYPE_BOOTLOADER);
    if (rc < 0) {
        shell_error(sh, "bootmode_set failed: %d", rc);
        return rc;
    }
    sys_reboot(SYS_REBOOT_WARM);
#else
    sys_reboot(RST_UF2);
#endif
    return 0;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
    se_cmds, SHELL_CMD(status, NULL, "where the keys are, and the chip's state", cmd_se_status),
    SHELL_CMD_ARG(provision, NULL, "IRREVERSIBLE: set up a new ATECC608 and lock it",
                  cmd_se_provision, 2, 0),
    SHELL_CMD_ARG(use, NULL, "move to the chip (new identity): use yes", cmd_se_use, 2, 0),
    SHELL_CMD_ARG(leave, NULL, "go back to flash (new identity): leave yes", cmd_se_leave, 2, 0),
    SHELL_SUBCMD_SET_END);

SHELL_STATIC_SUBCMD_SET_CREATE(tok_cmds,
                               SHELL_CMD(status, NULL, "PIV/FIDO status", cmd_status),
                               SHELL_CMD(regen, NULL, "new PIV keys and certificates", cmd_regen),
                               SHELL_CMD(fido-wipe, NULL, "erase all FIDO2 credentials",
                                         cmd_fido_wipe),
                               SHELL_CMD(se, &se_cmds, "optional ATECC608 secure element", NULL),
                               SHELL_CMD(bootloader, NULL, "reboot into the UF2 bootloader",
                                         cmd_bootloader),
                               SHELL_SUBCMD_SET_END);
SHELL_CMD_REGISTER(tok, &tok_cmds, "PIV smart card + FIDO2", NULL);
#endif
