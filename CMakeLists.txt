cmake_minimum_required(VERSION 3.18)
project(bluetooth_hfp_fix C)

add_library(bluetooth_hfp_fix SHARED plugin.c)
target_compile_options(bluetooth_hfp_fix PRIVATE -O2 -Wall -Wextra -fvisibility=hidden)
target_link_libraries(bluetooth_hfp_fix PRIVATE dl)
