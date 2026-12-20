add_library(glove_host STATIC
    ../../include/glove/host/onboarding_plan.hpp
    cli.cpp
    config.cpp
    control_client.cpp
    daemon.cpp
    dependency_command.cpp
    doctor.cpp
    host_wire.cpp
    operator_experience.cpp
    onboarding_plan.cpp
    pi_runtime.cpp
    policy_store.cpp
    remote_backend.cpp
    runtime_harness_staging.cpp
    runtime_policy.cpp
    runtime_snapshot.cpp
    snapshot_copy.cpp
    snapshot_cleanup.cpp
    setup.cpp
)
add_library(glove::host ALIAS glove_host)

target_link_libraries(glove_host
    PUBLIC glove_options
    PRIVATE glaze::glaze glove_supervisor glove_digest
)
target_include_directories(glove_host
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
)
glove_enable_glaze_pch(glove_host
    cli.cpp
    config.cpp
    control_client.cpp
    host_wire.cpp
    runtime_policy.cpp
    setup.cpp
)
