/* SPDX-License-Identifier: MIT */
#pragma once
#include <zephyr/kernel.h>
void sim_busy_wait(uint32_t us);
#define k_busy_wait sim_busy_wait
