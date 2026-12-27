# fingerprint-module

FPC2534 fingerprint sensor for ZMK, plus a PIV smart card and FIDO2 authenticator on USB that the fingerprint unlocks. ZMK loads this module by itself; it does nothing until a devicetree node with `compatible = "fpc,fpc2534"` exists.

- `drivers/fpc2534/`: UART driver, `fp ...` shell commands. `fpc_api.h` is Fingerprint Cards' file (Apache-2.0, license next to it).
- `drivers/token/`: USB CCID and FIDO HID classes, `tok ...` shell commands. Enabled by `CONFIG_ZMK_TOKEN`.
- `token/`: PIV and FIDO2 core with host tests ([README, Japanese](token/README.md)).

The shields that use it are in [fpc2534-zmk-test](https://github.com/tomori-k/fpc2534-zmk-test).
