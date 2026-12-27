# zephyr45-module（作業途中、保留中）

ZMK を Zephyr 4.5.1 と XIAO nRF54LM20A V2.0 で動かすためのブランチです。lea が nRF52840 に決まったので止めています。

- `src/zmk_usb_next.c`：ZMK の USB キーボードを Zephyr の新しい USB スタックで動かす。
- `include/zephyr/drivers/kscan.h`：Zephyr 4.5 でなくなった kscan の置き換え。
- `setup/west.yml`：取得するリポジトリの一覧。`setup/zephyr-4.5.1.patch` は、取得した Zephyr に当てる。
- ZMK 付属のシールドと `board.yml` は、Zephyr 4.5 で読み込めないので消してある。

シールドは [fpc2534-zmk-test](https://github.com/tomori-k/fpc2534-zmk-test) の `lea54_left` と `lea54_right`。ビルドが通ったのは、右手と、`CONFIG_ZMK_TOKEN` を外した左手だけで、実機では未確認。PIV と FIDO2 は、新しい USB スタックへの移植がまだ終わっていない。
