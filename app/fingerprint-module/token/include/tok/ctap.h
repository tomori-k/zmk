/*
 * FIDO2 authenticator: CTAPHID transport (64-byte HID reports) and the CTAP2
 * commands, with the fingerprint as built-in user verification.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CTAPHID_REPORT_SIZE 64

typedef void (*ctaphid_send_fn)(const uint8_t report[CTAPHID_REPORT_SIZE]);

void ctaphid_init(ctaphid_send_fn send);
/* Process one OUT report. Runs in a worker context: it may block for up to
 * 30 s while waiting for a finger (sending KEEPALIVE meanwhile). */
void ctaphid_handle_report(const uint8_t report[CTAPHID_REPORT_SIZE]);
/* Call from the receive path before queueing a report. Returns true when the
 * report is a CANCEL for the request in progress: the wait is aborted and the
 * report must be dropped. */
bool ctaphid_check_cancel(const uint8_t report[CTAPHID_REPORT_SIZE]);
/* True while a request is waiting for a finger. The fingerprint glue uses
 * this so that the match goes to FIDO and does not also type the PIV PIN. */
bool ctap_waiting_for_user(void);

int ctap2_init(void);
/* One CTAP2 request (command byte + CBOR) in, status byte + CBOR out. */
size_t ctap2_request(const uint8_t *req, size_t len, uint8_t *resp, size_t cap);

/* Internal: keepalive callback used by ctap2 while waiting for a finger. */
bool ctaphid_keepalive(void *ctx);
