cmake_minimum_required(VERSION 3.19)
project(FitbitAirExplorer LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(GIT_COMMIT_HASH b8a6f25)
set(GG_GIT_COMMIT_HASH b8a6f25)
set(GG_GIT_BRANCH_NAME vendored)
set(GG_GIT_COMMIT_COUNT 0)

add_subdirectory(vendor/golden-gate/xp)

# Wrap Apple semaphore destructor to avoid leaking the opaque C struct
set_source_files_properties(
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/golden-gate/xp/common/ports/apple/gg_apple_semaphore.c"
    DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/vendor/golden-gate/xp/common"
    PROPERTIES COMPILE_DEFINITIONS "GG_Semaphore_Destroy=GG_Explorer_Semaphore_DestroyStorage"
)

find_package(Threads REQUIRED)

add_library(gg_explorer SHARED core/gg_explorer.c)
target_include_directories(gg_explorer PUBLIC core)
target_link_libraries(gg_explorer PRIVATE gg-runtime Threads::Threads)
target_compile_options(gg_explorer PRIVATE -Wall -Wextra)
