cmake_minimum_required(VERSION 3.20)
project(imp_tcp_smoke LANGUAGES C)
add_subdirectory(../../src/imp-tcp imp-tcp)
enable_testing()
foreach(kind IN ITEMS static shared)
  add_executable(check_${kind} roundtrip.c)
  target_link_libraries(check_${kind} PRIVATE ImpTcp::${kind} ws2_32)
  add_test(NAME roundtrip_${kind} COMMAND check_${kind})
  set_tests_properties(roundtrip_${kind} PROPERTIES TIMEOUT 30 RUN_SERIAL ON)
endforeach()
add_custom_command(TARGET check_shared POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_FILE:ImpTcp::shared> $<TARGET_FILE_DIR:check_shared>)
