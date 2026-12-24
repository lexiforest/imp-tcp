cmake_minimum_required(VERSION 3.20)
project(imp_tcp LANGUAGES C)
include(GNUInstallDirs)
find_program(CARGO_EXECUTABLE cargo REQUIRED)
find_package(Threads REQUIRED)

# The C consumer has no Tokio dependency. Let Cargo track its source inputs.
set(_target "${CMAKE_CURRENT_BINARY_DIR}/cargo")
set(_archive "${_target}/release/${CMAKE_STATIC_LIBRARY_PREFIX}imptcp${CMAKE_STATIC_LIBRARY_SUFFIX}")
set(_shared "${_target}/release/${CMAKE_SHARED_LIBRARY_PREFIX}imptcp${CMAKE_SHARED_LIBRARY_SUFFIX}")
if(WIN32)
  set(_shared "${_target}/release/imptcp.dll")
  if(MSVC)
    set(_implib "${_shared}.lib")
  else()
    set(_implib "${_target}/release/libimptcp.dll.a")
  endif()
  set(_libs ws2_32 iphlpapi bcrypt ntdll userenv advapi32 kernel32 synchronization)
else()
  set(_libs Threads::Threads ${CMAKE_DL_LIBS} m)
endif()
add_custom_target(imp_tcp_cargo ALL
  COMMAND "${CARGO_EXECUTABLE}" build --locked --release --no-default-features
          --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
          --target-dir "${_target}"
  BYPRODUCTS "${_archive}" "${_shared}" ${_implib}
  VERBATIM)
add_library(ImpTcp::static STATIC IMPORTED GLOBAL)
add_library(ImpTcp::shared SHARED IMPORTED GLOBAL)
set_target_properties(ImpTcp::static PROPERTIES
  IMPORTED_LOCATION "${_archive}"
  INTERFACE_LINK_LIBRARIES "${_libs}")
set_target_properties(ImpTcp::shared PROPERTIES IMPORTED_LOCATION "${_shared}")
foreach(_lib IN ITEMS ImpTcp::static ImpTcp::shared)
  add_dependencies(${_lib} imp_tcp_cargo)
  set_target_properties(${_lib} PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/include")
endforeach()
if(WIN32)
  set_target_properties(ImpTcp::shared PROPERTIES IMPORTED_IMPLIB "${_implib}")
  install(FILES "${_shared}" DESTINATION "${CMAKE_INSTALL_BINDIR}")
  install(FILES "${_archive}" "${_implib}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
else()
  install(FILES "${_archive}" "${_shared}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
endif()
install(FILES include/imp_tcp.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
