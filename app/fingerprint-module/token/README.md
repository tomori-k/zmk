# PIV スマートカード + FIDO2（指紋で認証）

XIAO nRF52840 + FPC2534 を「キーボード + スマートカード（CCID/PIV）+ FIDO2（HID）」の USB 複合デバイスにするファームウェアです。

- **PIV**：macOS のスマートカードログイン用。9A（ログインの署名）と 9D（ログインキーチェーンを開く ECDH）に P-256 の鍵と自己署名証明書を、初回起動時にデバイス内で作ります。
- **FIDO2**：パスキー / セキュリティキー用（CTAP2、`FIDO_2_0`、指紋を内蔵のユーザー確認として使用、resident key 16 件）。
- 鍵は、設定済みの ATECC608 がつながっていればその中に、なければ **内部フラッシュに平文**で置きます（決まり方は [docs/lea_firmware.md](https://github.com/tomori-k/fpc2534-zmk-test/blob/HEAD/docs/lea_firmware.md) の「鍵の保存先」）。ATECC608 は実物では未確認です。

PIV 部分は [OpenHanko](https://github.com/openhanko/openhanko-firmware)（MIT）の `piv.c` / `identity.c` / CCID ディスクリプタからの移植です。

## 指紋が一致したときの動き

| 状態                         | 動き                                                                                                                                               |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| FIDO2 の要求が指を待っている | その要求に答える（PIN は打たない）                                                                                                                 |
| それ以外                     | **ランダムな数字 6 桁 + Enter を打ち、その 6 桁だけを今回の PIN として受け付ける**（ワンタイムコード。macOS 26.2 は空 PIN を受け付けなかったため） |

macOS の `pivtoken` は PIN が入力されるまでカードに何も送ってこないので（OpenHanko の実測）、「指 → PIN 自動入力 → VERIFY → 署名」の順になります。カードが受け付けるのは、直前の一致のときに打った 6 桁だけです。

- 最初の VERIFY は一致から 10 秒以内。そこから 15 秒間のセッションで 9A の署名 1 回、9D の ECDH は何回でも。
- セッション中は同じ 6 桁の VERIFY を何回でも受け付けます（macOS 26.2 はロック解除 1 回で VERIFY を 3 回送ってくる）。延長はしません。
- 違う数字は拒否しますが、セッションは閉じません。
- macOS のロック解除は 9D の ECDH だけを使うので、9D もこのセッションの中だけです。

**注意：いまはどこで指を置いても 6 桁 + Enter を打ちます。** チャットアプリなどにフォーカスがあると送信されます。試すときはターミナルかロック画面で。

## 実機の結果（2026-12-20、macOS 26.2、d5774c4 debug 版）

| 項目                                   | 結果                                                                                   |
| -------------------------------------- | -------------------------------------------------------------------------------------- |
| カードとして認識・`sc_auth` ペアリング | OK（ペアリング画面は空 PIN を受け付けない → 6 桁を採用）                               |
| `sudo -k && sudo -v`                   | OK（指 1 回で VERIFY 1・署名 1）                                                       |
| ロック画面                             | 指で解除 OK。指なしの手打ち（123456）は拒否                                            |
| FIDO2（Safari / webauthn.io）          | 登録・認証 OK、操作ごとに指 1 回                                                       |
| `tok bootloader`                       | OK（UF2 ドライブが出る。ペアリングは保持）                                             |
| 未確認                                 | Mac 再起動後のログイン画面（FileVault）、`fp_token.uf2`（通常版）、15 秒制限の実機確認 |

## ファームウェア

| ファイル             | 内容                                                              |
| -------------------- | ----------------------------------------------------------------- |
| `fp_token_debug.uf2` | USB シリアルにログとシェル（`tok ...` と `fp ...`）。最初はこちら |
| `fp_token.uf2`       | ログ・シェルなし                                                  |

指紋のテンプレートはセンサー側に保存されているので、書き換えても登録し直す必要はありません。

## Mac での試験手順

YubiKey があれば、先に同じ手順を YubiKey で通しておくと「Mac 側の仕様か、こちらのバグか」を切り分けられます。

1. **書き込み**：XIAO のリセットを 2 回押し、出てきたドライブに `fp_token_debug.uf2` をコピー。
2. **状態確認**：`screen /dev/cu.usbmodem* 115200` を開いて `tok status`。
   `ready=1 identity="FPKey #xxxxxx" finger_enrolled=1` ならOK（初回は鍵の生成に数秒かかります）。
3. **カードとして見えるか**：
   ```sh
   system_profiler SPSmartCardsDataType
   sc_auth identities          # "FPKey #xxxxxx" が Unpaired に出る
   ```
4. **ペアリング**：通知が出ればそれで。出なければ
   ```sh
   sc_auth pair -u "$USER" -h <sc_auth identities に出たハッシュ>
   ```
   **「スマートカード専用」モードにはしないでください**（締め出し防止）。
5. **sudo で試す**（ロックせずに確認できる）：
   ```sh
   sudo -k && sudo -v
   ```
   PIN を聞かれたら指を置く → 6 桁 + Enter が打たれて通るはず。`tok status` で `last_pin_len=6` と `signatures` を確認。
   （空 PIN + Enter は macOS 26.2 のペアリング画面で受け付けられないことを確認済み：`verifies` が増えない）
6. **ロック画面**：Ctrl+Cmd+Q でロック → PIN 欄が出たら指を置く。ログイン後、キーチェーンのパスワードを別に聞かれなければ 9D の ECDH も成功しています（`tok status` の `ecdh`）。
7. **FileVault 起動直後**：再起動して、最初の画面で指を置く。
8. **FIDO2**：Chrome か Safari で https://webauthn.io → Register（Authenticator: security key / cross-platform）→ 指を置く → Authenticate → 指を置く。

元に戻すとき：`sc_auth unpair -u "$USER"`、そして `fp_test_debug.uf2` を書き込む。

### シェルコマンド（debug 版）

| コマンド         | 動作                                                                                             |
| ---------------- | ------------------------------------------------------------------------------------------------ |
| `tok status`     | 準備状態、識別名、指の登録有無、PIV のカウンタ（VERIFY 回数、最後の PIN 桁数、署名、ECDH、拒否） |
| `tok regen`      | PIV の鍵と証明書を作り直す（Mac は再ペアリングが必要）                                           |
| `tok fido-wipe`  | FIDO2 のクレデンシャルを全部消す                                                                 |
| `tok se ...`     | 鍵の保存先（ATECC608）の状態と切り替え                                                           |
| `tok bootloader` | UF2 ブートローダーで再起動（リセット 2 回押しの代わり）                                          |
| `fp ...`         | 指紋センサー（登録・照合など、従来どおり）                                                       |

## 既知の制限

- フラッシュの鍵は平文（APPROTECT なし、UF2 ブートローダーも残っている）。XIAO を持ち出されると鍵を読まれます。
- センサーとの通信も平文。配線に触れる人は「一致」を偽装できます。
- PIV と FIDO2 は USB のみ。`fp_token` では BLE を切ってあります。
- FIDO HID のために HID の OUT エンドポイントを全 HID で有効にしているので、キーボード側の LED（Caps Lock など）の出力レポートは処理されません。
- FIDO2 は self attestation（機器証明書なし）、clientPIN なし、hmac-secret などの拡張なし。
- PIV は P-256 のみ。管理鍵での PUT DATA / GENERATE は未対応（鍵と証明書はデバイスが自分で作る）。

## PC での試験（Linux）

```sh
cd app/fingerprint-module/token/host && make
# PIV: pcscd + vsmartcard-vpcd + OpenSC が必要（コンテナでは pcscd -f --disable-polkit）
../tests/test_piv.sh
# FIDO2: libfido2 で CTAPHID/CTAP2 をプロセス内で叩く
TOK_STORE=$(mktemp -d) TOK_QUIET=1 build-mbedtls/fido_test
```

ファームウェアが使う PSA の暗号設定は、エミュレーターで試せます（ZMK のワークスペースで実行）：

```sh
west build -b mps2/an386 -d build/ttest app/fingerprint-module/token/tests/zephyr
qemu-system-arm -machine mps2-an386 -cpu cortex-m4 -nographic -kernel build/ttest/zephyr/zephyr.elf
```

## ファイル

| パス                                                                                                      | 内容                                                            |
| --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `include/tok/port.h`                                                                                      | プラットフォーム依存部（乱数・時刻・保存・ログ・指紋待ち）      |
| `include/tok/keystore.h`, `src/keystore.c`                                                                | 鍵スロットと保存先の選択                                        |
| `src/keystore_sw.c`                                                                                       | フラッシュに置く場合                                            |
| `src/keystore_se.c`, `src/atecc608.c`                                                                     | ATECC608 に置く場合                                             |
| `include/tok/crypto.h`, `src/crypto_psa.c`                                                                | 暗号（ファームウェアは PSA。`crypto_mbedtls.c` は PC の試験用） |
| `src/piv.c`                                                                                               | PIV アプレット（OpenHanko から移植）                            |
| `src/ctaphid.c`, `src/ctap2.c`, `src/cbor.c`                                                              | FIDO2                                                           |
| `host/`                                                                                                   | Linux 用の試験ハーネス（仮想カード、libfido2 テスト）           |
| `../drivers/token/`                                                                                       | Zephyr 側：CCID クラス、FIDO HID、指紋とのつなぎ、シェル        |
| `zmk-config/boards/shields/fp_token/`（[fpc2534-zmk-test](https://github.com/tomori-k/fpc2534-zmk-test)） | シールド                                                        |
