cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(token_target_test)

set(T ${CMAKE_CURRENT_SOURCE_DIR}/../..)
target_include_directories(app PRIVATE ${T}/include)
target_sources(app PRIVATE src/main.c
  ${T}/src/piv.c ${T}/src/keystore.c ${T}/src/keystore_sw.c ${T}/src/keystore_se.c
  ${T}/src/atecc608.c ${T}/src/crypto_psa.c ${T}/src/der.c ${T}/src/cbor.c
  ${T}/src/ctaphid.c ${T}/src/ctap2.c)
target_link_libraries(app PRIVATE mbedTLS)
