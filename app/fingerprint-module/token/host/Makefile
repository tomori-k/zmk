# Linux test harness for the token core.
#   make            Mbed TLS 3.6 backend (crypto_mbedtls.c, host only)
#   make CRYPTO=psa PSA backend (crypto_psa.c, what the firmware uses); needs a
#                   TF-PSA-Crypto checkout in PSA_SRC
# ZMK's pre-commit check replaces tabs with spaces.
.RECIPEPREFIX = >

CRYPTO ?= mbedtls
MBED_SRC ?= $(HOME)/deps/mbedtls-3.6.2
PSA_SRC ?= $(HOME)/src/ws/modules/crypto/tf-psa-crypto
O = build-$(CRYPTO)

CFLAGS += -O1 -g -Wall -Wextra -Wno-unused-parameter -I../include \
          -fsanitize=address,undefined
ifeq ($(CRYPTO),psa)
CFLAGS += -I$(PSA_SRC)/include -I$(PSA_SRC)/drivers/builtin/include -I$(PSA_SRC)/dispatch/include -I$(O)/lib/include
LIBS = $(O)/lib/core/libtfpsacrypto.a
else
CFLAGS += -I$(MBED_SRC)/include -DMBEDTLS_CONFIG_FILE='"tok_mbedtls_config.h"'
LIBS = $(O)/lib/library/libmbedcrypto.a
endif

KS = ../src/keystore.c ../src/keystore_sw.c ../src/keystore_se.c ../src/atecc608.c \
     ../src/der.c ../src/crypto_$(CRYPTO).c port_host.c atecc_sim.c
HDRS = $(wildcard ../include/tok/*.h)

all: $(O)/vpcd_card $(O)/fido_test $(O)/keystore_test

$(O)/lib/library/libmbedcrypto.a:
>cmake -S $(MBED_SRC) -B $(O)/lib -G Ninja -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
      -DMBEDTLS_CONFIG_FILE=$(abspath ../include/tok_mbedtls_config.h) >/dev/null
>ninja -C $(O)/lib >/dev/null

$(O)/lib/core/libtfpsacrypto.a:
>cmake -S $(PSA_SRC) -B $(O)/lib -G Ninja -DGEN_FILES=OFF -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF >/dev/null
>ninja -C $(O)/lib >/dev/null

$(O)/vpcd_card: vpcd_card.c ../src/piv.c $(KS) $(HDRS) $(LIBS)
>$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LIBS)

$(O)/fido_test: fido_test.c ../src/ctaphid.c ../src/ctap2.c ../src/cbor.c $(KS) $(HDRS) $(LIBS)
>$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LIBS) -lfido2

$(O)/keystore_test: keystore_test.c ../src/piv.c $(KS) $(HDRS) $(LIBS)
>$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LIBS) -lcrypto

clean:
>rm -rf build-mbedtls build-psa

.PHONY: all clean
