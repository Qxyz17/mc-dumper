cmake_minimum_required(VERSION 3.16)
project(mc-dumper CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT MSVC)
  message(FATAL_ERROR "mc-dumper targets MSVC (Windows x64); build with Visual Studio 2022")
endif()

add_executable(mc-dumper
  src/main.cpp
  src/analysis.cpp
  src/semantic.cpp
  src/semantic.h
  src/rtti.cpp
  src/rtti.h
)
target_compile_options(mc-dumper PRIVATE /W4 /permissive- /utf-8)
target_link_libraries(mc-dumper PRIVATE dbghelp shell32 advapi32 version)

# The game is an AppContainer/UWP process, so reading its memory needs admin
# rights. Embed a requireAdministrator manifest (UAC prompt on launch). The
# runtime self-elevation in main.cpp covers builds without the manifest.
option(MCDUMPER_ADMIN_MANIFEST "Embed the requireAdministrator app manifest" ON)
if(MCDUMPER_ADMIN_MANIFEST)
  target_link_options(mc-dumper PRIVATE
    "/MANIFEST:EMBED"
    "/MANIFESTUAC:NO"
    "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/app.manifest"
  )
endif()

include(CTest)
add_executable(rtti_test tests/rtti_test.cpp src/rtti.cpp src/rtti.h)
target_include_directories(rtti_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(rtti_test PRIVATE /W4 /permissive- /utf-8)
add_test(NAME rtti_synthetic COMMAND rtti_test)
