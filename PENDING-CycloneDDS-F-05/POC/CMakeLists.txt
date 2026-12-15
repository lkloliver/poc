cmake_minimum_required(VERSION 3.20)
project(wp2_defrag_growth C)

if(NOT DEFINED CYCLONEDDS_SOURCE OR NOT DEFINED CYCLONEDDS_BUILD)
  message(FATAL_ERROR "set CYCLONEDDS_SOURCE and CYCLONEDDS_BUILD")
endif()

add_executable(wp2_defrag_growth defrag_growth.c)
target_compile_features(wp2_defrag_growth PRIVATE c_std_11)
target_compile_options(wp2_defrag_growth PRIVATE -Wall -Wextra -Werror)
target_include_directories(wp2_defrag_growth PRIVATE
  "${CYCLONEDDS_SOURCE}/src/core/ddsi/include"
  "${CYCLONEDDS_SOURCE}/src/core/ddsi/src"
  "${CYCLONEDDS_SOURCE}/src/core/ddsc/include"
  "${CYCLONEDDS_SOURCE}/src/ddsrt/include"
  "${CYCLONEDDS_BUILD}/src/core"
  "${CYCLONEDDS_BUILD}/src/core/include"
  "${CYCLONEDDS_BUILD}/src/ddsrt/include")
target_link_libraries(wp2_defrag_growth PRIVATE
  "${CYCLONEDDS_BUILD}/lib/libddsc.dylib")
set_target_properties(wp2_defrag_growth PROPERTIES
  BUILD_RPATH "${CYCLONEDDS_BUILD}/lib")

if(ENABLE_ASAN)
  target_compile_options(wp2_defrag_growth PRIVATE -fsanitize=address -fno-omit-frame-pointer)
  target_link_options(wp2_defrag_growth PRIVATE -fsanitize=address)
endif()
