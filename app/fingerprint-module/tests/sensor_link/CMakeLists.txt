# Runs the FPC2534 driver against a simulated sensor on native_sim. See src/main.c.
cmake_minimum_required(VERSION 3.20.0)
set(DTS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(fpc2534_sensor_link)

set(M ${CMAKE_CURRENT_SOURCE_DIR}/../..)
target_include_directories(app PRIVATE include ${M}/include ${M}/drivers/fpc2534)
target_sources(app PRIVATE src/main.c ${M}/drivers/fpc2534/fpc2534.c)
set_source_files_properties(${M}/drivers/fpc2534/fpc2534.c PROPERTIES
  COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/include/sim_busy_wait.h")
