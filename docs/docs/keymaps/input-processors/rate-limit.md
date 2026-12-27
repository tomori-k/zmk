---
title: Rate Limit Input Processor
sidebar_label: Rate Limit
---

## Overview

The rate limit input processor adds up movement and passes it on at most once in the given number of milliseconds. It is meant for a pointing device on a [split peripheral](usage.md), where every event is sent over the air.

```dts
#include <input/processors.dtsi>

&trackball_split {
    input-processors = <&zip_xy_rate_limit 12>;
};
```

Movement that is held back goes out with the next report after the interval. The processor keeps state: if several devices need it, define one instance for each of them.

## User Defined Instances

```dts
#include <zephyr/dt-bindings/input/input-event-codes.h>

/ {
    input_processors {
        scroll_rate_limit: scroll_rate_limit {
            compatible = "zmk,input-processor-rate-limit";
            #input-processor-cells = <1>;
            type = <INPUT_EV_REL>;
            codes = <INPUT_REL_WHEEL INPUT_REL_HWHEEL>;
        };
    };
};
```
