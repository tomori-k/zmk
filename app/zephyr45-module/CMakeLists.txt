# The kscan driver API was removed from Zephyr after 4.1; ZMK still needs it.
zephyr_include_directories(include)
zephyr_syscall_header(${CMAKE_CURRENT_LIST_DIR}/include/zephyr/drivers/kscan.h)

if(CONFIG_ZMK_USB_NEXT)
  zephyr_library()
  zephyr_library_sources(src/zmk_usb_next.c)
endif()
