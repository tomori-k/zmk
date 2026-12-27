#!/bin/bash
# From the west workspace:
#   west build -p -d build/link -b native_sim/native/64 app/fingerprint-module/tests/sensor_link
#   app/fingerprint-module/tests/sensor_link/run.sh build/link/zephyr/zephyr.exe
rc=0
for c in first_start second_start no_boot_status second_start_no_boot_status late_sensor no_sensor \
    custom_missing cfg_volatile cfg_ignored lost_replies encrypted fingers lost_identify loop_off; do
    out=$("$1" -no-rt --case=$c 2>&1) || { echo "$out"; rc=1; }
    echo "$out" | grep -E "^(PASS|$c:)"
done
exit $rc
