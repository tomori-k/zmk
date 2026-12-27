---
title: Rotate Input Processor
sidebar_label: Rotate
---

## Overview

The rotate input processor turns X/Y movement by an angle, for a sensor that is not mounted straight. It takes one parameter: the angle in degrees, counter-clockwise on the screen. For a clockwise rotation, use 360 minus the angle.

```dts
#include <input/processors.dtsi>

&trackball_listener {
    input-processors = <&zip_xy_rotate 30>;
};
```

Fractions of a count are kept for the next event, so slow movement is not lost. This makes the processor keep state: if several devices need a rotation, define one instance for each of them.

## User Defined Instances

```dts
#include <zephyr/dt-bindings/input/input-event-codes.h>

/ {
    input_processors {
        second_ball_rotate: second_ball_rotate {
            compatible = "zmk,input-processor-rotate";
            #input-processor-cells = <1>;
            type = <INPUT_EV_REL>;
            x-code = <INPUT_REL_X>;
            y-code = <INPUT_REL_Y>;
        };
    };
};
```
