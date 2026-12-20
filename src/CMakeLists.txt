# Single shared <glaze/json.hpp> precompiled header reused by all Glaze-bearing
# static libraries via `glove_enable_glaze_pch`. Compiling the PCH once avoids
# repeating full Glaze header parsing across every module library.
if(GLOVE_USE_PCH)
    set(_glove_glaze_pch_anchor "${CMAKE_CURRENT_BINARY_DIR}/glaze_pch_anchor.cpp")
    file(GENERATE
        OUTPUT "${_glove_glaze_pch_anchor}"
        CONTENT "namespace glove::detail {\nvoid glaze_pch_anchor() noexcept;\nvoid glaze_pch_anchor() noexcept {}\n}\n"
    )
    add_library(glove_glaze_pch STATIC "${_glove_glaze_pch_anchor}")
    target_link_libraries(glove_glaze_pch PRIVATE glove_options glaze::glaze)
    target_precompile_headers(glove_glaze_pch PRIVATE <glaze/json.hpp>)
endif()

add_subdirectory(term)
add_subdirectory(mcp)
add_subdirectory(policy)
add_subdirectory(audit)
add_subdirectory(net)
add_subdirectory(host)

# Dependency-free content commitments are shared by supervisor planning and
# container receipts without joining their higher-level dependency graph.
add_library(glove_digest STATIC
    container/digest.cpp
    container/image_identity.cpp
    container/sha256.cpp
)
add_library(glove::digest ALIAS glove_digest)
target_link_libraries(glove_digest PUBLIC glove_options)
target_include_directories(glove_digest
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
    PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/container>
)

add_subdirectory(supervisor)
add_subdirectory(container)
add_subdirectory(control)

add_library(glove_sage_adapter STATIC
    adapters/sage/guest_channel.cpp
)
target_link_libraries(glove_sage_adapter PUBLIC glove_control)
target_include_directories(glove_sage_adapter PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
)

add_subdirectory(kernel)
add_subdirectory(run)

# glove_kernel is the umbrella the executable links against. It re-exports the
# module libraries via PUBLIC so each test can link a single target. Future
# modules (policy, extension) get added here.
add_library(glove_kernel INTERFACE)
target_link_libraries(glove_kernel
    INTERFACE
        glove_options
        glove::term
        glove::mcp
        glove::policy
        glove::audit
        glove::net
        glove::host
        glove::supervisor
        glove::container
        glove::control
        glove::kernel
        glove::run
)

add_executable(glove main.cpp)
target_link_libraries(glove PRIVATE glove_kernel)

add_executable(glove-remote-exec remote_exec_main.cpp)
target_link_libraries(glove-remote-exec PRIVATE glove_control)

# Offline tooling for denial deciders (replay, rows for training, ablation).
# Not installed.
add_executable(glove-denial-replay tools/denial_replay_main.cpp)
target_link_libraries(glove-denial-replay PRIVATE glove_container glaze::glaze)

if(APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(gloved gloved_main.cpp)
    target_link_libraries(gloved PRIVATE glove_control glove_host glove_sage_adapter)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_include_directories(gloved PRIVATE
            $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
            $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
        )
    endif()
endif()
