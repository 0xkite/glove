add_library(glove_control STATIC
    guest_channel.cpp
    receipt_audit_protocol.cpp
    receipt_audit_unix_server.cpp
    guest_channel_transport.cpp
    observation_intent_unix_server.cpp
    receipt_handlers.cpp
    receipt_path_handlers.cpp
    receipt_session_handlers.cpp
    remote_protocol.cpp
    remote_session_runtime.cpp
    remote_validation.cpp
    remote_validation_executor.cpp
    session_reconciliation.cpp
    session_registry.cpp
    session_registry_recovery.cpp
    session_registry_replay.cpp
    session_registry_wire.cpp
)
add_library(glove::control ALIAS glove_control)

if(APPLE)
    target_sources(glove_control PRIVATE
        apple_container_session_runtime.cpp
    )
    target_include_directories(glove_control PRIVATE
        ${CMAKE_SOURCE_DIR}/src/container
        ${CMAKE_SOURCE_DIR}/src/container/linux
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(glove_control PRIVATE
        local_service_proxy.cpp
        linux_process_identity.cpp
        linux_session_recovery.cpp
        linux_session_executor.cpp
        linux_session_preparation.cpp
    )
    target_include_directories(glove_control PRIVATE
        ${CMAKE_SOURCE_DIR}/src/container/linux
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
endif()

target_link_libraries(glove_control
    PUBLIC
        glove_options
        glove_container
        glove_supervisor
        glove::audit
        glove::net
    PRIVATE
        glaze::glaze
)
target_include_directories(glove_control
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
)

set(_glove_control_glaze_sources
    observation_intent_unix_server.cpp
    receipt_handlers.cpp
    receipt_path_handlers.cpp
    receipt_session_handlers.cpp
    remote_protocol.cpp
    remote_validation.cpp
    session_registry.cpp
    session_registry_recovery.cpp
    session_registry_replay.cpp
    session_registry_wire.cpp
)
if(APPLE)
    list(APPEND _glove_control_glaze_sources apple_container_session_runtime.cpp)
endif()
glove_enable_glaze_pch(glove_control ${_glove_control_glaze_sources})
