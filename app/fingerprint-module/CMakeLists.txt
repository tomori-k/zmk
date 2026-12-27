if(CONFIG_FPC2534)
  zephyr_library()
  zephyr_library_include_directories(include drivers/fpc2534)
  zephyr_library_include_directories(${APPLICATION_SOURCE_DIR}/include)
  zephyr_library_sources(drivers/fpc2534/fpc2534.c)
  zephyr_library_sources_ifdef(CONFIG_FPC2534_SHELL drivers/fpc2534/fpc2534_shell.c)
endif()

if(CONFIG_ZMK_TOKEN)
  set(TOKEN_DIR ${CMAKE_CURRENT_LIST_DIR}/token)
  zephyr_library_named(zmk_token)
  zephyr_library_include_directories(${TOKEN_DIR}/include include drivers/token)
  zephyr_library_include_directories(${APPLICATION_SOURCE_DIR}/include)
  zephyr_library_sources(
    ${TOKEN_DIR}/src/piv.c
    ${TOKEN_DIR}/src/keystore.c
    ${TOKEN_DIR}/src/keystore_sw.c
    ${TOKEN_DIR}/src/keystore_se.c
    ${TOKEN_DIR}/src/atecc608.c
    ${TOKEN_DIR}/src/crypto_psa.c
    ${TOKEN_DIR}/src/der.c
    ${TOKEN_DIR}/src/cbor.c
    ${TOKEN_DIR}/src/ctaphid.c
    ${TOKEN_DIR}/src/ctap2.c
    drivers/token/port_zephyr.c
    drivers/token/usb_ccid.c
    drivers/token/usb_fido.c
    drivers/token/token_main.c
  )
  zephyr_library_link_libraries(mbedTLS)
endif()
