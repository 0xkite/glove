# Typed launch uses native macOS constraints; no Linux execution parity is claimed.
if(APPLE)
    add_executable(run_native_launch_test run/native_launch_test.cpp)
    target_link_libraries(run_native_launch_test PRIVATE glove_run glove_host)
    target_include_directories(run_native_launch_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_native_launch COMMAND run_native_launch_test)
    set_tests_properties(run_native_launch PROPERTIES TIMEOUT 30)

    add_executable(run_native_session_supervisor_test run/native_session_supervisor_test.cpp)
    target_link_libraries(run_native_session_supervisor_test PRIVATE glove_run glove_host)
    target_include_directories(run_native_session_supervisor_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_native_session_supervisor COMMAND run_native_session_supervisor_test)
    set_tests_properties(run_native_session_supervisor PROPERTIES TIMEOUT 180)

    add_library(glove_test_anthropic_fixture STATIC support/anthropic_fixture_responder.cpp)
    target_link_libraries(glove_test_anthropic_fixture PUBLIC glove_net glove_options)
    target_include_directories(glove_test_anthropic_fixture PUBLIC ${CMAKE_SOURCE_DIR}/tests/support)

    # Opt-in actual-Claude lane: exits 77 (skipped) unless the exact executable,
    # its digest, version label and a private root are supplied.
    add_executable(run_native_claude_lane_test run/native_claude_lane_test.cpp)
    target_link_libraries(run_native_claude_lane_test PRIVATE glove_run glove_host glove_test_anthropic_fixture)
    target_include_directories(run_native_claude_lane_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run ${CMAKE_SOURCE_DIR}/src/container
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_native_claude_lane COMMAND run_native_claude_lane_test)
    set_tests_properties(run_native_claude_lane PROPERTIES TIMEOUT 600 SKIP_RETURN_CODE 77)

    add_executable(native_session_fixture run/native_session_fixture_main.cpp)
    target_link_libraries(native_session_fixture PRIVATE glove_run glove_host glove_test_anthropic_fixture)
    target_include_directories(native_session_fixture PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run ${CMAKE_SOURCE_DIR}/src/container
        ${CMAKE_SOURCE_DIR}/src/container/macos)

    add_executable(run_pi_launch_test run/pi_launch_test.cpp)
    target_link_libraries(run_pi_launch_test PRIVATE glove_run glove_host)
    target_include_directories(run_pi_launch_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_pi_launch COMMAND run_pi_launch_test)
    set_tests_properties(run_pi_launch PROPERTIES TIMEOUT 30)

    add_executable(run_pi_launch_audit_test run/pi_launch_audit_test.cpp)
    target_link_libraries(run_pi_launch_audit_test PRIVATE glove_run glove_host)
    target_include_directories(run_pi_launch_audit_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_pi_launch_audit COMMAND run_pi_launch_audit_test)
    set_tests_properties(run_pi_launch_audit PROPERTIES TIMEOUT 30)

    add_executable(run_pi_exit_audit_test run/pi_exit_audit_test.cpp)
    target_link_libraries(run_pi_exit_audit_test PRIVATE glove_run glove_host)
    target_include_directories(run_pi_exit_audit_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_pi_exit_audit COMMAND run_pi_exit_audit_test)
    set_tests_properties(run_pi_exit_audit PROPERTIES TIMEOUT 30)

    add_executable(run_pi_source_authority_test run/pi_source_authority_test.cpp)
    target_link_libraries(run_pi_source_authority_test PRIVATE glove_run glove_host)
    target_include_directories(run_pi_source_authority_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/run
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_test(NAME run_pi_source_authority COMMAND run_pi_source_authority_test)
    set_tests_properties(run_pi_source_authority PROPERTIES TIMEOUT 30)

    add_executable(run_pi_launch_admission_test run/pi_launch_admission_test.cpp)
    target_link_libraries(run_pi_launch_admission_test PRIVATE glove_run glove_host)
    target_include_directories(run_pi_launch_admission_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
    add_test(NAME run_pi_launch_admission COMMAND run_pi_launch_admission_test)
    set_tests_properties(run_pi_launch_admission PROPERTIES TIMEOUT 60)
endif()

add_executable(run_native_harness_adapter_test run/native_harness_adapter_test.cpp)
target_link_libraries(run_native_harness_adapter_test PRIVATE glove_run)
target_include_directories(run_native_harness_adapter_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src/run
    ${CMAKE_SOURCE_DIR}/src)
add_test(NAME run_native_harness_adapter COMMAND run_native_harness_adapter_test)
set_tests_properties(run_native_harness_adapter PROPERTIES TIMEOUT 10)

add_executable(run_pi_audit_test run/pi_audit_test.cpp)
target_link_libraries(run_pi_audit_test PRIVATE glove_run)
target_include_directories(run_pi_audit_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_audit COMMAND run_pi_audit_test)
set_tests_properties(run_pi_audit PROPERTIES TIMEOUT 10)

add_executable(run_pi_audit_allocation_test run/pi_audit_allocation_test.cpp)
target_link_libraries(run_pi_audit_allocation_test PRIVATE glove_run)
target_include_directories(run_pi_audit_allocation_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_audit_allocation COMMAND run_pi_audit_allocation_test)
set_tests_properties(run_pi_audit_allocation PROPERTIES TIMEOUT 10)

add_executable(run_pi_cli_test run/pi_cli_test.cpp)
target_link_libraries(run_pi_cli_test PRIVATE glove_run glove_host)
target_include_directories(run_pi_cli_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_cli COMMAND run_pi_cli_test)
set_tests_properties(run_pi_cli PROPERTIES TIMEOUT 30)

add_executable(run_pi_catalog_test run/pi_catalog_test.cpp)
target_link_libraries(run_pi_catalog_test PRIVATE glove_run)
target_include_directories(run_pi_catalog_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_catalog COMMAND run_pi_catalog_test)
set_tests_properties(run_pi_catalog PROPERTIES TIMEOUT 20)

add_executable(run_native_session_model_test run/native_session_model_test.cpp)
target_link_libraries(run_native_session_model_test PRIVATE glove_run)
target_include_directories(run_native_session_model_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_native_session_model COMMAND run_native_session_model_test)
set_tests_properties(run_native_session_model PROPERTIES TIMEOUT 10)

add_executable(run_native_session_store_test run/native_session_store_test.cpp)
target_link_libraries(run_native_session_store_test PRIVATE glove_run)
target_include_directories(run_native_session_store_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_native_session_store COMMAND run_native_session_store_test)
set_tests_properties(run_native_session_store PROPERTIES TIMEOUT 60)

add_executable(run_claude_native_harness_test run/claude_native_harness_test.cpp)
target_link_libraries(run_claude_native_harness_test PRIVATE glove_run)
target_include_directories(run_claude_native_harness_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src/run
    ${CMAKE_SOURCE_DIR}/src)
add_test(NAME run_claude_native_harness COMMAND run_claude_native_harness_test)
set_tests_properties(run_claude_native_harness PROPERTIES TIMEOUT 10)

add_executable(run_claude_history_test run/claude_history_test.cpp)
target_link_libraries(run_claude_history_test PRIVATE glove_run)
target_include_directories(run_claude_history_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_claude_history COMMAND run_claude_history_test)
set_tests_properties(run_claude_history PROPERTIES TIMEOUT 10)

add_executable(run_native_management_transport_test run/native_management_transport_test.cpp)
target_link_libraries(run_native_management_transport_test PRIVATE glove_run)
target_include_directories(run_native_management_transport_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_native_management_transport COMMAND run_native_management_transport_test)
set_tests_properties(run_native_management_transport PROPERTIES TIMEOUT 120)

add_executable(run_native_private_state_test run/native_private_state_test.cpp)
target_link_libraries(run_native_private_state_test PRIVATE glove_run)
target_include_directories(run_native_private_state_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_native_private_state COMMAND run_native_private_state_test)
set_tests_properties(run_native_private_state PROPERTIES TIMEOUT 15)

add_executable(run_pi_private_state_test run/pi_private_state_test.cpp)
target_link_libraries(run_pi_private_state_test PRIVATE glove_run)
target_include_directories(run_pi_private_state_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_private_state COMMAND run_pi_private_state_test)
set_tests_properties(run_pi_private_state PROPERTIES TIMEOUT 15)

add_executable(run_pi_private_cleanup_preflight_test run/pi_private_cleanup_preflight_test.cpp)
target_link_libraries(run_pi_private_cleanup_preflight_test PRIVATE glove_run)
target_include_directories(run_pi_private_cleanup_preflight_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_private_cleanup_preflight COMMAND run_pi_private_cleanup_preflight_test)
set_tests_properties(run_pi_private_cleanup_preflight PROPERTIES TIMEOUT 15)

add_executable(run_pi_guest_config_test run/pi_guest_config_test.cpp)
target_link_libraries(run_pi_guest_config_test PRIVATE glove_run)
target_include_directories(run_pi_guest_config_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_pi_guest_config COMMAND run_pi_guest_config_test)
set_tests_properties(run_pi_guest_config PROPERTIES TIMEOUT 10)

add_executable(run_pi_host_config_test run/pi_host_config_test.cpp)
target_link_libraries(run_pi_host_config_test PRIVATE glove_run glaze::glaze)
add_test(NAME run_pi_host_config COMMAND run_pi_host_config_test)
set_tests_properties(run_pi_host_config PROPERTIES TIMEOUT 10)

add_executable(run_pi_provider_share_test run/pi_provider_share_test.cpp)
target_link_libraries(run_pi_provider_share_test PRIVATE glove_run)
add_test(NAME run_pi_provider_share COMMAND run_pi_provider_share_test)
set_tests_properties(run_pi_provider_share PROPERTIES TIMEOUT 10)

add_executable(run_opencode_provider_share_test run/opencode_provider_share_test.cpp)
target_link_libraries(run_opencode_provider_share_test PRIVATE glove_run)
target_include_directories(run_opencode_provider_share_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_opencode_provider_share COMMAND run_opencode_provider_share_test)
set_tests_properties(run_opencode_provider_share PROPERTIES TIMEOUT 10)

add_executable(run_provider_endpoint_test run/provider_endpoint_test.cpp)
target_link_libraries(run_provider_endpoint_test PRIVATE glove_run)
target_include_directories(run_provider_endpoint_test PRIVATE ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_provider_endpoint COMMAND run_provider_endpoint_test)
set_tests_properties(run_provider_endpoint PROPERTIES TIMEOUT 5)

add_executable(run_pi_selection_test run/pi_selection_test.cpp)
target_link_libraries(run_pi_selection_test PRIVATE glove_run)
add_test(NAME run_pi_selection COMMAND run_pi_selection_test)
set_tests_properties(run_pi_selection PROPERTIES TIMEOUT 5)

add_executable(run_pi_runtime_selection_test run/pi_runtime_selection_test.cpp)
target_link_libraries(run_pi_runtime_selection_test PRIVATE glove_run glove_host)
# Test-only relocation fixture: no build-tree fallback or installed artifact.
add_library(pi_runtime_library SHARED run/pi_runtime_library.cpp)
target_link_libraries(pi_runtime_library PRIVATE glove_options)
set_target_properties(pi_runtime_library PROPERTIES CXX_VISIBILITY_PRESET hidden)
if(APPLE)
    set_target_properties(pi_runtime_library PROPERTIES
        MACOSX_RPATH OFF
        INSTALL_NAME_DIR "/glove-unavailable-pi-library"
        BUILD_WITH_INSTALL_NAME_DIR TRUE
    )
endif()
add_executable(pi_runtime_library_fixture run/pi_runtime_library_fixture.cpp)
target_link_libraries(pi_runtime_library_fixture PRIVATE glove_options pi_runtime_library)
set_target_properties(pi_runtime_library_fixture PROPERTIES SKIP_BUILD_RPATH TRUE)
add_dependencies(run_pi_runtime_selection_test pi_runtime_library_fixture)
add_test(NAME run_pi_runtime_selection COMMAND run_pi_runtime_selection_test
    $<TARGET_FILE:pi_runtime_library_fixture> $<TARGET_FILE:pi_runtime_library>
)
set_tests_properties(run_pi_runtime_selection PROPERTIES TIMEOUT 15)

add_executable(smoke_test smoke_test.cpp)
target_link_libraries(smoke_test PRIVATE glove_kernel)
add_test(NAME smoke COMMAND smoke_test)

add_executable(host_config_test host/config_test.cpp)
target_link_libraries(host_config_test PRIVATE glove_host glove_supervisor)
add_test(NAME host_config COMMAND host_config_test)

add_executable(host_daemon_test host/daemon_test.cpp)
target_link_libraries(host_daemon_test PRIVATE glove_host)
add_test(NAME host_daemon COMMAND host_daemon_test)

add_executable(host_remote_backend_test host/remote_backend_test.cpp)
target_link_libraries(host_remote_backend_test PRIVATE glove_host)
add_test(NAME host_remote_backend COMMAND host_remote_backend_test)

add_executable(host_runtime_policy_test host/runtime_policy_test.cpp)
target_link_libraries(host_runtime_policy_test PRIVATE glove_host glove_supervisor)
add_test(NAME host_runtime_policy COMMAND host_runtime_policy_test)

add_executable(host_pi_runtime_test host/pi_runtime_test.cpp)
target_link_libraries(host_pi_runtime_test PRIVATE glove_host)
if(APPLE)
    target_link_libraries(host_pi_runtime_test PRIVATE glove_container)
endif()
add_test(NAME host_pi_runtime COMMAND host_pi_runtime_test)
set_tests_properties(host_pi_runtime PROPERTIES TIMEOUT 15)

add_executable(host_runtime_snapshot_bounds_test host/runtime_snapshot_bounds_test.cpp)
target_link_libraries(host_runtime_snapshot_bounds_test PRIVATE glove_host)
add_test(NAME host_runtime_snapshot_bounds COMMAND host_runtime_snapshot_bounds_test)
set_tests_properties(host_runtime_snapshot_bounds PROPERTIES TIMEOUT 15)
if(GLOVE_COVERAGE)
    # The test lowers RLIMIT_FSIZE to 1 KiB. An instrumented child then dies
    # writing its profile, which is not what the test is about. /dev/null is
    # not a regular file, so the limit does not apply to it.
    set_tests_properties(
        host_runtime_snapshot_bounds PROPERTIES ENVIRONMENT "LLVM_PROFILE_FILE=/dev/null"
    )
endif()

add_executable(host_snapshot_cleanup_test host/snapshot_cleanup_test.cpp)
target_link_libraries(host_snapshot_cleanup_test PRIVATE glove_host)
add_test(NAME host_snapshot_cleanup COMMAND host_snapshot_cleanup_test)
set_tests_properties(host_snapshot_cleanup PROPERTIES TIMEOUT 15)

add_executable(host_dependency_command_test host/dependency_command_test.cpp)
target_link_libraries(host_dependency_command_test PRIVATE glove_host)
add_test(NAME host_dependency_command COMMAND host_dependency_command_test)
set_tests_properties(host_dependency_command PROPERTIES TIMEOUT 15)

add_executable(host_operator_experience_test host/operator_experience_test.cpp)
target_link_libraries(host_operator_experience_test PRIVATE glove_host)
add_test(NAME host_operator_experience COMMAND host_operator_experience_test)

add_executable(host_onboarding_plan_test host/onboarding_plan_test.cpp)
target_link_libraries(host_onboarding_plan_test PRIVATE glove_host)
add_test(NAME host_onboarding_plan COMMAND host_onboarding_plan_test)

add_executable(host_onboarding_cli_test host/onboarding_cli_test.cpp)
target_link_libraries(host_onboarding_cli_test PRIVATE glove_host)
add_dependencies(host_onboarding_cli_test glove)
add_test(NAME host_onboarding_cli COMMAND host_onboarding_cli_test)
set_tests_properties(
    host_onboarding_cli
    PROPERTIES ENVIRONMENT "GLOVE_BIN=$<TARGET_FILE:glove>"
)

add_executable(thread_smoke_test thread_smoke_test.cpp)
target_link_libraries(thread_smoke_test PRIVATE glove_kernel)
add_test(NAME thread_smoke COMMAND thread_smoke_test)

add_executable(mcp_transport_round_trip_test mcp/transport_round_trip_test.cpp)
target_link_libraries(mcp_transport_round_trip_test PRIVATE glove_kernel)
add_test(NAME mcp_transport_round_trip COMMAND mcp_transport_round_trip_test)

add_executable(mcp_codec_test mcp/codec_test.cpp)
target_link_libraries(mcp_codec_test PRIVATE glove_kernel glaze::glaze)
target_include_directories(mcp_codec_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME mcp_codec COMMAND mcp_codec_test)

add_executable(mcp_jsonrpc_client_test mcp/jsonrpc_client_test.cpp)
target_link_libraries(mcp_jsonrpc_client_test PRIVATE glove_kernel glaze::glaze)
target_include_directories(mcp_jsonrpc_client_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME mcp_jsonrpc_client COMMAND mcp_jsonrpc_client_test)

add_executable(mcp_initialize_test mcp/initialize_test.cpp)
target_link_libraries(mcp_initialize_test PRIVATE glove_kernel)
add_test(NAME mcp_initialize COMMAND mcp_initialize_test)

add_executable(mcp_lazy_init_test mcp/lazy_init_test.cpp)
target_link_libraries(mcp_lazy_init_test PRIVATE glove_kernel glaze::glaze)
target_include_directories(mcp_lazy_init_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME mcp_lazy_init COMMAND mcp_lazy_init_test)

add_executable(mcp_protocol_version_test mcp/protocol_version_test.cpp)
target_link_libraries(mcp_protocol_version_test PRIVATE glove_kernel glaze::glaze)
target_include_directories(mcp_protocol_version_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME mcp_protocol_version COMMAND mcp_protocol_version_test)

add_executable(policy_engine_test policy/engine_test.cpp)
target_link_libraries(policy_engine_test PRIVATE glove_kernel)
add_test(NAME policy_engine COMMAND policy_engine_test)

add_executable(policy_client_test policy/policy_client_test.cpp)
target_link_libraries(policy_client_test PRIVATE glove_kernel)
add_test(NAME policy_client COMMAND policy_client_test)

add_executable(policy_jsonpath_engine_test policy/jsonpath_engine_test.cpp)
target_link_libraries(policy_jsonpath_engine_test PRIVATE glove_kernel)
add_test(NAME policy_jsonpath_engine COMMAND policy_jsonpath_engine_test)

add_executable(net_egress_proxy_test net/egress_proxy_test.cpp)
target_link_libraries(net_egress_proxy_test PRIVATE glove_kernel)
add_test(NAME net_egress_proxy COMMAND net_egress_proxy_test)
set_tests_properties(net_egress_proxy PROPERTIES TIMEOUT 30)

add_executable(net_usage_tokens_test net/usage_tokens_test.cpp)
target_link_libraries(net_usage_tokens_test PRIVATE glove_net)
target_include_directories(net_usage_tokens_test PRIVATE ${CMAKE_SOURCE_DIR}/src/net)
add_test(NAME net_usage_tokens COMMAND net_usage_tokens_test)
set_tests_properties(net_usage_tokens PROPERTIES TIMEOUT 10)

add_executable(net_credentialed_endpoint_test net/credentialed_endpoint_test.cpp)
target_link_libraries(net_credentialed_endpoint_test PRIVATE glove_kernel)
add_test(NAME net_credentialed_endpoint COMMAND net_credentialed_endpoint_test)
set_tests_properties(net_credentialed_endpoint PROPERTIES TIMEOUT 15)

add_executable(net_http1_client_test net/http1_client_test.cpp)
target_link_libraries(net_http1_client_test PRIVATE glove_net)
target_include_directories(net_http1_client_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME net_http1_client COMMAND net_http1_client_test)
set_tests_properties(net_http1_client PROPERTIES TIMEOUT 15)

# Offline by default. GLOVE_LIVE_TLS=1 adds a real handshake with the provider.
add_executable(net_tls_forwarder_test net/tls_forwarder_test.cpp)
target_link_libraries(net_tls_forwarder_test PRIVATE glove_net)
add_test(NAME net_tls_forwarder COMMAND net_tls_forwarder_test)
set_tests_properties(net_tls_forwarder PROPERTIES TIMEOUT 30)

if(NOT APPLE)
    find_package(OpenSSL 3 REQUIRED)
    add_executable(net_tls_peer_identity_test net/tls_peer_identity_test.cpp)
    target_link_libraries(net_tls_peer_identity_test PRIVATE glove_options OpenSSL::SSL OpenSSL::Crypto)
    target_include_directories(net_tls_peer_identity_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
    add_test(NAME net_tls_peer_identity COMMAND net_tls_peer_identity_test)
    set_tests_properties(net_tls_peer_identity PROPERTIES TIMEOUT 15)
endif()

add_executable(audit_client_test audit/audit_client_test.cpp)
target_link_libraries(audit_client_test PRIVATE glove_kernel)
add_test(NAME audit_client COMMAND audit_client_test)

add_executable(audit_jsonl_sink_test audit/jsonl_sink_test.cpp)
target_link_libraries(audit_jsonl_sink_test PRIVATE glove_kernel glaze::glaze)
add_test(NAME audit_jsonl_sink COMMAND audit_jsonl_sink_test)

add_executable(container_profile_test container/profile_test.cpp)
target_link_libraries(container_profile_test PRIVATE glove_kernel)
add_test(NAME container_profile COMMAND container_profile_test)

add_executable(container_resource_monitor_test container/resource_monitor_test.cpp)
target_link_libraries(container_resource_monitor_test PRIVATE glove_container)
target_include_directories(container_resource_monitor_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
)
add_test(NAME container_resource_monitor COMMAND container_resource_monitor_test)
set_tests_properties(container_resource_monitor PROPERTIES TIMEOUT 10)

add_executable(container_output_pump_test container/output_pump_test.cpp)
target_link_libraries(container_output_pump_test PRIVATE glove_container)
target_include_directories(container_output_pump_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
)
add_test(NAME container_output_pump COMMAND container_output_pump_test)
set_tests_properties(container_output_pump PROPERTIES TIMEOUT 10)

add_executable(container_sha256_test container/sha256_test.cpp)
target_link_libraries(container_sha256_test PRIVATE glove_container)
target_include_directories(container_sha256_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
)
add_test(NAME container_sha256 COMMAND container_sha256_test)

add_executable(container_sandbox_denial_log_test container/sandbox_denial_log_test.cpp)
target_link_libraries(container_sandbox_denial_log_test PRIVATE glove_container)
target_include_directories(container_sandbox_denial_log_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
)
add_test(
    NAME container_sandbox_denial_log
    COMMAND container_sandbox_denial_log_test ${CMAKE_SOURCE_DIR}/fuzz/corpus/sandbox_denial_log
)
set_tests_properties(container_sandbox_denial_log PROPERTIES TIMEOUT 10)

add_executable(container_denial_telemetry_test container/denial_telemetry_test.cpp)
target_link_libraries(container_denial_telemetry_test PRIVATE glove_container)
target_include_directories(container_denial_telemetry_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
)
add_test(NAME container_denial_telemetry COMMAND container_denial_telemetry_test)
set_tests_properties(container_denial_telemetry PROPERTIES TIMEOUT 10)

add_executable(container_denial_decision_test container/denial_decision_test.cpp)
target_link_libraries(container_denial_decision_test PRIVATE glove_container)
add_test(NAME container_denial_decision COMMAND container_denial_decision_test)
set_tests_properties(container_denial_decision PROPERTIES TIMEOUT 10)

add_executable(container_decision_model_v1_test container/decision_model_v1_test.cpp)
target_link_libraries(container_decision_model_v1_test PRIVATE glove_container glaze::glaze)
add_test(
    NAME container_decision_model_v1
    COMMAND container_decision_model_v1_test ${CMAKE_SOURCE_DIR}/tests/fixtures/decision_model_v1_vectors.json
)
set_tests_properties(container_decision_model_v1 PROPERTIES TIMEOUT 10)

add_executable(container_denial_trace_test container/denial_trace_test.cpp)
target_link_libraries(container_denial_trace_test PRIVATE glove_container)
add_test(NAME container_denial_trace COMMAND container_denial_trace_test)
set_tests_properties(container_denial_trace PROPERTIES TIMEOUT 10)

add_executable(container_receipt_chain_test container/receipt_chain_test.cpp)
target_link_libraries(container_receipt_chain_test PRIVATE glove_container)
add_test(NAME container_receipt_chain COMMAND container_receipt_chain_test)

add_executable(container_receipt_journal_test container/receipt_journal_test.cpp)
target_link_libraries(container_receipt_journal_test PRIVATE glove_container)
add_test(NAME container_receipt_journal COMMAND container_receipt_journal_test)

add_executable(container_receipt_producer_test container/receipt_producer_test.cpp)
target_link_libraries(container_receipt_producer_test PRIVATE glove_container)
add_test(NAME container_receipt_producer COMMAND container_receipt_producer_test)

add_executable(container_refinement_protocol_test container/refinement_protocol_test.cpp)
target_link_libraries(container_refinement_protocol_test PRIVATE glove_container)
add_test(NAME container_refinement_protocol COMMAND container_refinement_protocol_test)

add_executable(control_receipt_audit_protocol_test control/receipt_audit_protocol_test.cpp)
target_link_libraries(control_receipt_audit_protocol_test PRIVATE glove_control glaze::glaze)
target_include_directories(control_receipt_audit_protocol_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
)
add_test(NAME control_receipt_audit_protocol COMMAND control_receipt_audit_protocol_test)

add_executable(control_remote_protocol_test control/remote_protocol_test.cpp)
target_link_libraries(control_remote_protocol_test PRIVATE glove_control)
add_test(NAME control_remote_protocol COMMAND control_remote_protocol_test)

add_executable(control_remote_validation_test control/remote_validation_test.cpp)
target_link_libraries(control_remote_validation_test PRIVATE glove_control)
add_test(NAME control_remote_validation COMMAND control_remote_validation_test)

add_executable(control_remote_exec_test control/remote_exec_test.cpp)
target_compile_definitions(control_remote_exec_test PRIVATE
    GLOVE_REMOTE_EXEC_BIN="$<TARGET_FILE:glove-remote-exec>"
)
add_dependencies(control_remote_exec_test glove-remote-exec)
add_test(NAME control_remote_exec COMMAND control_remote_exec_test)

add_executable(
    control_remote_validation_executor_test
    control/remote_validation_executor_test.cpp
)
target_link_libraries(control_remote_validation_executor_test PRIVATE glove_control)
target_include_directories(control_remote_validation_executor_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
)
add_test(NAME control_remote_validation_executor COMMAND control_remote_validation_executor_test)
set_tests_properties(control_remote_validation_executor PROPERTIES TIMEOUT 15)

add_executable(control_remote_session_runtime_test control/remote_session_runtime_test.cpp)
target_link_libraries(control_remote_session_runtime_test PRIVATE glove_control)
target_include_directories(control_remote_session_runtime_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
)
add_test(NAME control_remote_session_runtime COMMAND control_remote_session_runtime_test)

add_executable(control_session_registry_test control/session_registry_test.cpp)
target_link_libraries(control_session_registry_test PRIVATE glove_control glaze::glaze)
target_include_directories(control_session_registry_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
)
add_test(NAME control_session_registry COMMAND control_session_registry_test)

add_executable(control_guest_channel_test control/guest_channel_test.cpp)
target_link_libraries(control_guest_channel_test PRIVATE glove_control)
add_test(NAME control_guest_channel COMMAND control_guest_channel_test)

add_executable(
    control_sage_guest_channel_adapter_test
    control/sage_guest_channel_adapter_test.cpp
)
target_link_libraries(control_sage_guest_channel_adapter_test PRIVATE glove_sage_adapter)
add_test(NAME control_sage_guest_channel_adapter COMMAND control_sage_guest_channel_adapter_test)

add_executable(control_guest_channel_transport_test control/guest_channel_transport_test.cpp)
target_link_libraries(control_guest_channel_transport_test PRIVATE glove_control)
add_test(NAME control_guest_channel_transport COMMAND control_guest_channel_transport_test)
set_tests_properties(control_guest_channel_transport PROPERTIES TIMEOUT 10)

add_executable(
    control_observation_intent_unix_server_test
    control/observation_intent_unix_server_test.cpp
)
target_link_libraries(
    control_observation_intent_unix_server_test
    PRIVATE glove_control glaze::glaze
)
target_include_directories(control_observation_intent_unix_server_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
)
add_test(
    NAME control_observation_intent_unix_server
    COMMAND control_observation_intent_unix_server_test
)
set_tests_properties(control_observation_intent_unix_server PROPERTIES TIMEOUT 15)

if(APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(
        control_receipt_audit_server_fixture
        control/receipt_audit_server_fixture.cpp
    )
    target_link_libraries(control_receipt_audit_server_fixture PRIVATE glove_control)

    add_executable(gloved_lifecycle_test control/gloved_lifecycle_test.cpp)
    target_link_libraries(gloved_lifecycle_test PRIVATE glove_control glove_host glaze::glaze)
    target_include_directories(gloved_lifecycle_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
    )
    target_compile_definitions(gloved_lifecycle_test PRIVATE
        GLOVED_BIN="$<TARGET_FILE:gloved>"
    )
    add_dependencies(gloved_lifecycle_test gloved)
    add_test(NAME gloved_lifecycle COMMAND gloved_lifecycle_test)
    set_tests_properties(gloved_lifecycle PROPERTIES TIMEOUT 15)

    if(GLOVE_ENABLE_SAGE_INTEROP_TEST)
        find_program(GLOVE_CARGO_EXECUTABLE NAMES cargo REQUIRED)
        if(NOT DEFINED GLOVE_SAGE_MANIFEST)
            set(GLOVE_SAGE_MANIFEST "${CMAKE_SOURCE_DIR}/../sage/Cargo.toml")
        endif()
        # Validate before FILEPATH cache conversion can normalize relative input.
        if(NOT IS_ABSOLUTE "${GLOVE_SAGE_MANIFEST}"
            OR NOT EXISTS "${GLOVE_SAGE_MANIFEST}"
            OR IS_DIRECTORY "${GLOVE_SAGE_MANIFEST}"
        )
            message(FATAL_ERROR
                "GLOVE_ENABLE_SAGE_INTEROP_TEST requires an existing absolute manifest file "
                "GLOVE_SAGE_MANIFEST (got '${GLOVE_SAGE_MANIFEST}')"
            )
        endif()
        set(GLOVE_SAGE_MANIFEST "${GLOVE_SAGE_MANIFEST}"
            CACHE FILEPATH "Absolute path to the Sage Cargo manifest used by the interop test"
        )
        add_test(
            NAME sage_receipt_audit_interop
            COMMAND
                "${CMAKE_COMMAND}" -E env
                "GLOVE_RECEIPT_SERVER_FIXTURE=$<TARGET_FILE:control_receipt_audit_server_fixture>"
                "${GLOVE_CARGO_EXECUTABLE}" test
                --manifest-path "${GLOVE_SAGE_MANIFEST}"
                -p sage-daemon --lib
                sage_client_interoperates_with_the_glove_receipt_server
                -- --ignored
        )
        set_tests_properties(sage_receipt_audit_interop PROPERTIES TIMEOUT 600)
    endif()
endif()

add_executable(supervisor_path_alias_test supervisor/path_alias_test.cpp)
target_link_libraries(supervisor_path_alias_test PRIVATE glove_kernel)
add_test(NAME supervisor_path_alias COMMAND supervisor_path_alias_test)

add_executable(supervisor_path_exposure_test supervisor/path_exposure_test.cpp)
target_link_libraries(supervisor_path_exposure_test PRIVATE glove_supervisor)
add_test(NAME supervisor_path_exposure COMMAND supervisor_path_exposure_test)

add_executable(supervisor_path_exposure_journal_test supervisor/path_exposure_journal_test.cpp)
target_link_libraries(supervisor_path_exposure_journal_test PRIVATE glove_supervisor)
add_test(NAME supervisor_path_exposure_journal COMMAND supervisor_path_exposure_journal_test)

add_executable(supervisor_session_plan_test supervisor/session_plan_test.cpp)
target_link_libraries(supervisor_session_plan_test PRIVATE glove_supervisor)
add_test(NAME supervisor_session_plan COMMAND supervisor_session_plan_test)

add_executable(
    supervisor_cloudflare_os_policy_test
    supervisor/cloudflare_os_policy_test.cpp
)
target_link_libraries(supervisor_cloudflare_os_policy_test PRIVATE glove_supervisor)
target_compile_definitions(supervisor_cloudflare_os_policy_test PRIVATE
    CLOUDFLARE_OS_POLICY_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/cloudflare-os-session-policy.json"
)
add_test(NAME supervisor_cloudflare_os_policy COMMAND supervisor_cloudflare_os_policy_test)

add_executable(
    supervisor_refinement_session_plan_test
    supervisor/refinement_session_plan_test.cpp
)
target_link_libraries(supervisor_refinement_session_plan_test PRIVATE glove_supervisor)
add_test(
    NAME supervisor_refinement_session_plan
    COMMAND supervisor_refinement_session_plan_test
)

add_executable(supervisor_library_bundle_test supervisor/library_bundle_test.cpp)
target_link_libraries(supervisor_library_bundle_test PRIVATE glove_supervisor)
add_test(NAME supervisor_library_bundle COMMAND supervisor_library_bundle_test)

add_executable(supervisor_harness_adoption_test supervisor/harness_adoption_test.cpp)
target_link_libraries(supervisor_harness_adoption_test PRIVATE glove_host glove_supervisor)
add_test(NAME supervisor_harness_adoption COMMAND supervisor_harness_adoption_test)

add_executable(supervisor_change_manifest_test supervisor/change_manifest_test.cpp)
target_link_libraries(supervisor_change_manifest_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_manifest COMMAND supervisor_change_manifest_test)

add_executable(
    supervisor_change_apply_authorization_test
    supervisor/change_apply_authorization_test.cpp
)
target_link_libraries(supervisor_change_apply_authorization_test PRIVATE glove_supervisor)
add_test(
    NAME supervisor_change_apply_authorization
    COMMAND supervisor_change_apply_authorization_test
)

add_executable(supervisor_change_apply_journal_test supervisor/change_apply_journal_test.cpp)
target_link_libraries(supervisor_change_apply_journal_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_apply_journal COMMAND supervisor_change_apply_journal_test)

add_executable(
    supervisor_change_apply_trust_policy_test
    supervisor/change_apply_trust_policy_test.cpp
)
target_link_libraries(supervisor_change_apply_trust_policy_test PRIVATE glove_supervisor)
add_test(
    NAME supervisor_change_apply_trust_policy
    COMMAND supervisor_change_apply_trust_policy_test
)

add_executable(supervisor_change_apply_recovery_test supervisor/change_apply_recovery_test.cpp)
target_link_libraries(supervisor_change_apply_recovery_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_apply_recovery COMMAND supervisor_change_apply_recovery_test)

add_executable(supervisor_change_apply_gate_test supervisor/change_apply_gate_test.cpp)
target_link_libraries(supervisor_change_apply_gate_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_apply_gate COMMAND supervisor_change_apply_gate_test)

add_executable(supervisor_change_apply_exchange_test supervisor/change_apply_exchange_test.cpp)
target_link_libraries(supervisor_change_apply_exchange_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_apply_exchange COMMAND supervisor_change_apply_exchange_test)

add_executable(supervisor_change_apply_receipt_test supervisor/change_apply_receipt_test.cpp)
target_link_libraries(supervisor_change_apply_receipt_test PRIVATE glove_supervisor)
add_test(NAME supervisor_change_apply_receipt COMMAND supervisor_change_apply_receipt_test)

add_executable(kernel_registry_test kernel/registry_test.cpp)
target_link_libraries(kernel_registry_test PRIVATE glove_kernel)
add_test(NAME kernel_registry COMMAND kernel_registry_test)

add_executable(kernel_server_test kernel/server_test.cpp)
target_link_libraries(kernel_server_test PRIVATE glove_kernel)
target_include_directories(kernel_server_test PRIVATE $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>)
add_test(NAME kernel_server COMMAND kernel_server_test)

add_executable(kernel_mcp_extension_test kernel/mcp_extension_test.cpp)
target_link_libraries(kernel_mcp_extension_test PRIVATE glove_kernel)
add_test(NAME kernel_mcp_extension COMMAND kernel_mcp_extension_test)

if(APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(
        mcp_stdio_transport_process_tree_test
        mcp/stdio_transport_process_tree_test.cpp
    )
    target_link_libraries(mcp_stdio_transport_process_tree_test PRIVATE glove_kernel)
    add_test(NAME mcp_stdio_transport_process_tree COMMAND mcp_stdio_transport_process_tree_test)
    set_tests_properties(mcp_stdio_transport_process_tree PROPERTIES TIMEOUT 10)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(mcp_stdio_transport_sandbox_test mcp/stdio_transport_sandbox_test.cpp)
        target_link_libraries(mcp_stdio_transport_sandbox_test PRIVATE glove_kernel)
        add_test(NAME mcp_stdio_transport_sandbox COMMAND mcp_stdio_transport_sandbox_test)
        set_tests_properties(mcp_stdio_transport_sandbox PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)
    endif()

    add_executable(container_spawner_test container/spawner_test.cpp)
    target_link_libraries(container_spawner_test PRIVATE glove_kernel)
    target_compile_definitions(container_spawner_test PRIVATE
        GLOVE_SYNTHETIC_AGENT_BIN="$<TARGET_FILE:glove_synthetic_agent>")
    add_dependencies(container_spawner_test glove_synthetic_agent)
    add_test(NAME container_spawner COMMAND container_spawner_test)
    set_tests_properties(container_spawner PROPERTIES TIMEOUT 30)

    add_executable(glove_exec_perimeter_test run/glove_exec_perimeter_test.cpp)
    target_link_libraries(glove_exec_perimeter_test PRIVATE glove_kernel)
    target_compile_definitions(glove_exec_perimeter_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_exec_perimeter_test glove)
    add_test(NAME glove_exec_perimeter COMMAND glove_exec_perimeter_test)
    set_tests_properties(glove_exec_perimeter PROPERTIES TIMEOUT 30)

    add_executable(glove_shell_loop_cli_test run/glove_shell_loop_cli_test.cpp)
    target_link_libraries(glove_shell_loop_cli_test PRIVATE glove_kernel)
    target_compile_definitions(glove_shell_loop_cli_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_shell_loop_cli_test glove)
    add_test(NAME glove_shell_loop_cli COMMAND glove_shell_loop_cli_test)
    set_tests_properties(glove_shell_loop_cli PROPERTIES TIMEOUT 30)

    add_executable(glove_shell_pi_config_test run/glove_shell_pi_config_test.cpp)
    target_compile_definitions(glove_shell_pi_config_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_shell_pi_config_test glove)
    add_test(NAME glove_shell_pi_config COMMAND glove_shell_pi_config_test)
    set_tests_properties(glove_shell_pi_config PROPERTIES TIMEOUT 30)

    add_executable(glove_shell_pi_share_credential_test run/glove_shell_pi_share_credential_test.cpp)
    target_compile_definitions(glove_shell_pi_share_credential_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_shell_pi_share_credential_test glove)
    add_test(NAME glove_shell_pi_share_credential COMMAND glove_shell_pi_share_credential_test)
    set_tests_properties(glove_shell_pi_share_credential PROPERTIES TIMEOUT 60)

    add_executable(glove_exec_opencode_share_credential_test
        run/glove_exec_opencode_share_credential_test.cpp)
    target_compile_definitions(glove_exec_opencode_share_credential_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_exec_opencode_share_credential_test glove)
    add_test(NAME glove_exec_opencode_share_credential
        COMMAND glove_exec_opencode_share_credential_test)
    set_tests_properties(glove_exec_opencode_share_credential PROPERTIES TIMEOUT 60)
endif()

if(APPLE)
    add_executable(
        container_linux_pty_session_channel_test
        container/linux_pty_session_channel_test.cpp
    )
    target_link_libraries(container_linux_pty_session_channel_test PRIVATE glove_container)
    target_include_directories(container_linux_pty_session_channel_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(
        NAME container_linux_pty_session_channel
        COMMAND container_linux_pty_session_channel_test
    )
    set_tests_properties(container_linux_pty_session_channel PROPERTIES TIMEOUT 10)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(
        control_linux_process_identity_test
        control/linux_process_identity_test.cpp
    )
    target_link_libraries(control_linux_process_identity_test PRIVATE glove_control)
    target_include_directories(control_linux_process_identity_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
    )
    add_test(NAME control_linux_process_identity COMMAND control_linux_process_identity_test)

    add_executable(
        control_receipt_audit_unix_server_test
        control/receipt_audit_unix_server_test.cpp
    )
    target_link_libraries(
        control_receipt_audit_unix_server_test
        PRIVATE glove_control glaze::glaze
    )
    target_include_directories(control_receipt_audit_unix_server_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
    )
    add_test(
        NAME control_receipt_audit_unix_server
        COMMAND control_receipt_audit_unix_server_test
    )
    set_tests_properties(control_receipt_audit_unix_server PROPERTIES TIMEOUT 10)

    add_executable(
        container_linux_launch_binding_test
        container/linux_launch_binding_test.cpp
    )
    target_link_libraries(container_linux_launch_binding_test PRIVATE glove_container)
    target_include_directories(container_linux_launch_binding_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(NAME container_linux_launch_binding COMMAND container_linux_launch_binding_test)

    add_executable(
        container_linux_pty_session_channel_test
        container/linux_pty_session_channel_test.cpp
    )
    target_link_libraries(container_linux_pty_session_channel_test PRIVATE glove_container)
    target_include_directories(container_linux_pty_session_channel_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(
        NAME container_linux_pty_session_channel
        COMMAND container_linux_pty_session_channel_test
    )
    set_tests_properties(container_linux_pty_session_channel PROPERTIES TIMEOUT 10)

    add_executable(
        supervisor_linux_ephemeral_copy_test
        supervisor/linux_ephemeral_copy_test.cpp
    )
    target_link_libraries(supervisor_linux_ephemeral_copy_test PRIVATE glove_supervisor)
    add_test(NAME supervisor_linux_ephemeral_copy COMMAND supervisor_linux_ephemeral_copy_test)
    set_tests_properties(supervisor_linux_ephemeral_copy PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    add_executable(
        supervisor_linux_session_filesystem_test
        supervisor/linux_session_filesystem_test.cpp
    )
    target_link_libraries(supervisor_linux_session_filesystem_test PRIVATE glove_supervisor)
    add_test(NAME supervisor_linux_session_filesystem COMMAND supervisor_linux_session_filesystem_test)
    set_tests_properties(supervisor_linux_session_filesystem PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    # Deliberately exclude sanitizer runtimes: pids.max counts threads, so the
    # pressure shape must not change between ASan, TSan, and release lanes.
    add_executable(glove_cgroup_probe_agent container/cgroup_probe_agent.cpp)
    target_compile_features(glove_cgroup_probe_agent PRIVATE cxx_std_23)
    glove_set_warnings(glove_cgroup_probe_agent)

    add_executable(container_linux_cgroup_v2_test container/linux_cgroup_v2_test.cpp)
    target_link_libraries(container_linux_cgroup_v2_test PRIVATE glove_container)
    target_include_directories(container_linux_cgroup_v2_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    target_compile_definitions(container_linux_cgroup_v2_test PRIVATE
        GLOVE_CGROUP_PROBE_AGENT_BIN="$<TARGET_FILE:glove_cgroup_probe_agent>"
    )
    add_dependencies(container_linux_cgroup_v2_test glove_cgroup_probe_agent)
    add_test(NAME container_linux_cgroup_v2 COMMAND container_linux_cgroup_v2_test)
    set_tests_properties(container_linux_cgroup_v2 PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    add_executable(
        container_linux_resource_lifecycle_test
        container/linux_resource_lifecycle_test.cpp
    )
    target_link_libraries(container_linux_resource_lifecycle_test PRIVATE glove_container)
    target_include_directories(container_linux_resource_lifecycle_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    target_compile_definitions(container_linux_resource_lifecycle_test PRIVATE
        GLOVE_CGROUP_PROBE_AGENT_BIN="$<TARGET_FILE:glove_cgroup_probe_agent>"
    )
    add_dependencies(container_linux_resource_lifecycle_test glove_cgroup_probe_agent)
    add_test(NAME container_linux_resource_lifecycle COMMAND container_linux_resource_lifecycle_test)
    set_tests_properties(container_linux_resource_lifecycle PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    # This child models the exact socket introspection Node/libuv performs when
    # adopting an already connected descriptor. Keep sanitizer runtime threads
    # out of the contained process so the probe observes only that syscall seam.
    add_executable(
        glove_inherited_socket_probe_agent
        container/inherited_socket_probe_agent.cpp
    )
    target_compile_features(glove_inherited_socket_probe_agent PRIVATE cxx_std_23)
    glove_set_warnings(glove_inherited_socket_probe_agent)

    add_executable(
        container_linux_managed_session_test
        container/linux_managed_session_test.cpp
    )
    target_link_libraries(
        container_linux_managed_session_test
        PRIVATE glove_container glove_host
    )
    target_include_directories(container_linux_managed_session_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    target_compile_definitions(container_linux_managed_session_test PRIVATE
        GLOVE_INHERITED_SOCKET_PROBE_AGENT_BIN="$<TARGET_FILE:glove_inherited_socket_probe_agent>"
    )
    add_dependencies(container_linux_managed_session_test glove_inherited_socket_probe_agent)
    add_test(NAME container_linux_managed_session COMMAND container_linux_managed_session_test)
    set_tests_properties(container_linux_managed_session PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME container_linux_native_harness_matrix
        COMMAND container_linux_managed_session_test --native-harness-matrix
    )
    set_tests_properties(container_linux_native_harness_matrix PROPERTIES
        TIMEOUT 120
        SKIP_RETURN_CODE 77
    )
    add_test(
        NAME container_linux_systemd_delegate_subgroup
        COMMAND
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/systemd_delegate_subgroup_test.sh
            $<TARGET_FILE:container_linux_managed_session_test>
            $<TARGET_FILE:gloved_lifecycle_test>
            $<TARGET_FILE:gloved>
    )
    set_tests_properties(container_linux_systemd_delegate_subgroup PROPERTIES
        TIMEOUT 120
        SKIP_RETURN_CODE 77
    )

    add_executable(
        control_local_service_proxy_test
        control/local_service_proxy_test.cpp
    )
    target_link_libraries(
        control_local_service_proxy_test
        PRIVATE glove_control glove_sage_adapter
    )
    target_include_directories(control_local_service_proxy_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(NAME control_local_service_proxy COMMAND control_local_service_proxy_test)
    set_tests_properties(control_local_service_proxy PROPERTIES TIMEOUT 20 SKIP_RETURN_CODE 77)
    add_test(
        NAME control_local_service_proxy_privileged
        COMMAND control_local_service_proxy_test --privileged
    )
    set_tests_properties(control_local_service_proxy_privileged PROPERTIES
        TIMEOUT 20
        SKIP_RETURN_CODE 77
    )

    add_executable(
        control_linux_session_preparation_test
        control/linux_session_preparation_test.cpp
    )
    target_link_libraries(control_linux_session_preparation_test PRIVATE glove_control)
    target_include_directories(control_linux_session_preparation_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(
        NAME control_linux_session_preparation
        COMMAND control_linux_session_preparation_test
    )
    set_tests_properties(control_linux_session_preparation PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    add_executable(
        control_linux_session_executor_test
        control/linux_session_executor_test.cpp
    )
    target_link_libraries(
        control_linux_session_executor_test
        PRIVATE glove_control glaze::glaze
    )
    target_include_directories(control_linux_session_executor_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container/linux>
    )
    add_test(
        NAME control_linux_session_executor
        COMMAND control_linux_session_executor_test
    )
    set_tests_properties(control_linux_session_executor PROPERTIES
        TIMEOUT 30
        SKIP_RETURN_CODE 77
    )

    # Stage 3 (Linux): `glove exec` clone-child stdio-passthrough contain path.
    # Needs the privileged clone3 + pivot_root environment.
    add_executable(container_linux_exec_test container/linux_exec_test.cpp)
    target_link_libraries(container_linux_exec_test PRIVATE glove_kernel)
    add_test(NAME container_linux_exec COMMAND container_linux_exec_test)
    set_tests_properties(container_linux_exec PROPERTIES TIMEOUT 30)

    # Regression guard: the hardened seccomp deny list must block the
    # escape-relevant syscalls (mount API, io_uring, handle/pidfd) inside a
    # contained process.
    add_executable(container_linux_seccomp_denial_test container/linux_seccomp_denial_test.cpp)
    target_link_libraries(container_linux_seccomp_denial_test PRIVATE glove_kernel)
    add_test(NAME container_linux_seccomp_denial COMMAND container_linux_seccomp_denial_test)
    set_tests_properties(container_linux_seccomp_denial PROPERTIES TIMEOUT 30)

    add_executable(container_linux_escape_monitor_test container/linux_escape_monitor_test.cpp)
    target_link_libraries(container_linux_escape_monitor_test PRIVATE glove_kernel glove_net)
    target_include_directories(container_linux_escape_monitor_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_definitions(container_linux_escape_monitor_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(container_linux_escape_monitor_test glove)
    add_test(NAME container_linux_escape_monitor COMMAND container_linux_escape_monitor_test)
    set_tests_properties(container_linux_escape_monitor PROPERTIES TIMEOUT 30)

    add_executable(container_linux_loopback_listen_test container/linux_loopback_listen_test.cpp)
    target_link_libraries(container_linux_loopback_listen_test PRIVATE glove_kernel)
    add_test(NAME container_linux_loopback_listen COMMAND container_linux_loopback_listen_test)

    add_executable(container_linux_service_ports_test container/linux_service_ports_test.cpp)
    target_link_libraries(container_linux_service_ports_test PRIVATE glove_container)
    add_test(NAME container_linux_service_ports COMMAND container_linux_service_ports_test)
    set_tests_properties(container_linux_service_ports PROPERTIES TIMEOUT 60)
    set_tests_properties(container_linux_loopback_listen PROPERTIES TIMEOUT 30)
endif()

add_executable(reflect_codegen_availability_test reflect/codegen_availability_test.cpp)
target_link_libraries(reflect_codegen_availability_test PRIVATE glove_kernel)
add_test(NAME reflect_codegen_availability COMMAND reflect_codegen_availability_test)

add_executable(container_owned_group_cleanup_test container/owned_group_cleanup_test.cpp)
target_link_libraries(container_owned_group_cleanup_test PRIVATE glove_options)
target_include_directories(container_owned_group_cleanup_test PRIVATE ${CMAKE_SOURCE_DIR}/src/container)
add_test(NAME container_owned_group_cleanup COMMAND container_owned_group_cleanup_test)
set_tests_properties(container_owned_group_cleanup PROPERTIES TIMEOUT 10)

if(APPLE)
    add_executable(
        control_apple_container_session_runtime_test
        control/apple_container_session_runtime_test.cpp
    )
    target_link_libraries(
        control_apple_container_session_runtime_test
        PRIVATE glove_control
    )
    target_include_directories(control_apple_container_session_runtime_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
    )
    add_test(
        NAME control_apple_container_session_runtime
        COMMAND control_apple_container_session_runtime_test
    )
    set_tests_properties(control_apple_container_session_runtime PROPERTIES
        TIMEOUT 60
        SKIP_RETURN_CODE 77
    )

    add_executable(
        control_apple_container_unavailable_test
        control/apple_container_unavailable_test.cpp
    )
    target_link_libraries(control_apple_container_unavailable_test PRIVATE glove_control)
    target_include_directories(control_apple_container_unavailable_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/control>
    )
    add_test(
        NAME control_apple_container_unavailable
        COMMAND control_apple_container_unavailable_test
    )
    set_tests_properties(control_apple_container_unavailable PROPERTIES TIMEOUT 30)

    add_executable(mcp_stdio_transport_test mcp/stdio_transport_test.cpp)
    target_link_libraries(mcp_stdio_transport_test PRIVATE glove_kernel)
    add_test(NAME mcp_stdio_transport COMMAND mcp_stdio_transport_test)

    # Stage 1: the spawner contains an arbitrary binary via SBPL (writes outside
    # the workspace denied, inside allowed). macOS-only (sandbox-exec).
    add_executable(container_macos_sandbox_test container/macos_sandbox_test.cpp)
    target_link_libraries(container_macos_sandbox_test PRIVATE glove_kernel)
    add_test(NAME container_macos_sandbox COMMAND container_macos_sandbox_test)
    set_tests_properties(container_macos_sandbox PROPERTIES TIMEOUT 30)

    # Opt-in host system services: SBPL grants follow the catalog selection and
    # real clients (curl, a system-configuration user) initialize in the sandbox.
    add_executable(container_macos_system_services_test container/macos_system_services_test.cpp)
    target_link_libraries(container_macos_system_services_test PRIVATE glove_kernel)
    target_include_directories(container_macos_system_services_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_system_services COMMAND container_macos_system_services_test)
    set_tests_properties(container_macos_system_services PROPERTIES TIMEOUT 60)

    # Supervised log-stream child for sandbox denial telemetry (not wired into
    # any launch path). Skips (77) when this user cannot run `log stream`.
    add_executable(container_macos_denial_stream_test container/macos_denial_stream_test.cpp)
    target_link_libraries(container_macos_denial_stream_test PRIVATE glove_container)
    target_include_directories(container_macos_denial_stream_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(
        NAME container_macos_denial_stream
        COMMAND container_macos_denial_stream_test ${CMAKE_SOURCE_DIR}/fuzz/corpus/sandbox_denial_log
    )
    set_tests_properties(
        container_macos_denial_stream PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77
    )

    # Per-launch denial tag on every generated deny rule (telemetry is not
    # wired into any launch path).
    add_executable(container_macos_denial_tag_test container/macos_denial_tag_test.cpp)
    target_link_libraries(container_macos_denial_tag_test PRIVATE glove_container)
    target_include_directories(container_macos_denial_tag_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_denial_tag COMMAND container_macos_denial_tag_test)
    set_tests_properties(
        container_macos_denial_tag PROPERTIES TIMEOUT 180 SKIP_RETURN_CODE 77
    )

    # Per-launch denial monitor: delivery at finish, unavailable and degraded
    # streams, and two concurrent sessions.
    add_executable(container_macos_denial_monitor_test container/macos_denial_monitor_test.cpp)
    target_link_libraries(container_macos_denial_monitor_test PRIVATE glove_container)
    target_include_directories(container_macos_denial_monitor_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_denial_monitor COMMAND container_macos_denial_monitor_test)
    set_tests_properties(
        container_macos_denial_monitor PROPERTIES TIMEOUT 240 SKIP_RETURN_CODE 77
    )

    # Stage 3: `glove exec` stdio-passthrough contain path (HOME→workspace,
    # writes outside denied). macOS-only.
    add_executable(container_macos_exec_test container/macos_exec_test.cpp)
    target_link_libraries(container_macos_exec_test PRIVATE glove_kernel)
    add_test(NAME container_macos_exec COMMAND container_macos_exec_test)
    set_tests_properties(container_macos_exec PROPERTIES TIMEOUT 30)

    add_executable(container_signal_mailbox_test container/signal_mailbox_test.cpp)
    target_link_libraries(container_signal_mailbox_test PRIVATE glove_options)
    target_include_directories(container_signal_mailbox_test PRIVATE ${CMAKE_SOURCE_DIR}/src/container)
    add_test(NAME container_signal_mailbox COMMAND container_signal_mailbox_test)
    set_tests_properties(container_signal_mailbox PROPERTIES TIMEOUT 15)

    add_executable(container_macos_owned_tty_test container/macos_owned_tty_test.cpp)
    target_link_libraries(container_macos_owned_tty_test PRIVATE glove_kernel)
    add_dependencies(container_macos_owned_tty_test container_macos_owned_lifecycle_probe)
    add_test(NAME container_macos_owned_tty COMMAND container_macos_owned_tty_test
        $<TARGET_FILE:container_macos_owned_lifecycle_probe>)
    set_tests_properties(container_macos_owned_tty PROPERTIES TIMEOUT 15)

    add_executable(container_macos_owned_lifecycle_probe container/macos_owned_lifecycle_probe.cpp)
    target_link_libraries(container_macos_owned_lifecycle_probe PRIVATE glove_options)
    add_executable(container_macos_owned_lifecycle_test container/macos_owned_lifecycle_test.cpp)
    target_link_libraries(container_macos_owned_lifecycle_test PRIVATE glove_kernel)
    add_dependencies(container_macos_owned_lifecycle_test container_macos_owned_lifecycle_probe)
    add_test(NAME container_macos_owned_lifecycle COMMAND container_macos_owned_lifecycle_test
        $<TARGET_FILE:container_macos_owned_lifecycle_probe>)
    set_tests_properties(container_macos_owned_lifecycle PROPERTIES TIMEOUT 30)

    add_executable(container_macos_owned_closed_stdio_test container/macos_owned_closed_stdio_test.cpp)
    target_link_libraries(container_macos_owned_closed_stdio_test PRIVATE glove_kernel)
    add_dependencies(container_macos_owned_closed_stdio_test container_macos_owned_probe)
    add_test(NAME container_macos_owned_closed_stdio COMMAND container_macos_owned_closed_stdio_test
        $<TARGET_FILE:container_macos_owned_probe>)
    set_tests_properties(container_macos_owned_closed_stdio PROPERTIES TIMEOUT 45)

    add_executable(container_macos_owned_probe container/macos_owned_probe.cpp)
    target_link_libraries(container_macos_owned_probe PRIVATE glove_options)
    add_executable(container_macos_owned_test container/macos_owned_test.cpp)
    target_link_libraries(container_macos_owned_test PRIVATE glove_kernel)
    add_dependencies(container_macos_owned_test container_macos_owned_probe)
    add_test(NAME container_macos_owned COMMAND container_macos_owned_test
        $<TARGET_FILE:container_macos_owned_probe>)
    set_tests_properties(container_macos_owned PROPERTIES TIMEOUT 15)

    add_executable(container_macos_endpoint_probe container/macos_endpoint_probe.cpp)
    target_link_libraries(container_macos_endpoint_probe PRIVATE glove_options)
    add_executable(container_macos_endpoint_test container/macos_endpoint_test.cpp)
    target_link_libraries(container_macos_endpoint_test PRIVATE glove_kernel)
    target_include_directories(container_macos_endpoint_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/container/macos)
    add_dependencies(container_macos_endpoint_test container_macos_endpoint_probe)
    add_test(NAME container_macos_endpoint COMMAND container_macos_endpoint_test
        --endpoint $<TARGET_FILE:container_macos_endpoint_probe>)
    add_test(NAME container_macos_runtime_filesystem COMMAND container_macos_endpoint_test
        --filesystem $<TARGET_FILE:container_macos_endpoint_probe>)
    add_test(NAME container_macos_configuration COMMAND container_macos_endpoint_test
        --configuration $<TARGET_FILE:container_macos_endpoint_probe>)
    set_tests_properties(container_macos_endpoint container_macos_runtime_filesystem
        container_macos_configuration PROPERTIES TIMEOUT 30)

    # Plain host-loopback service ports: SBPL shape and live reachability.
    add_executable(container_macos_service_ports_test container/macos_service_ports_test.cpp)
    target_link_libraries(container_macos_service_ports_test PRIVATE glove_container)
    target_include_directories(container_macos_service_ports_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_service_ports COMMAND container_macos_service_ports_test)
    set_tests_properties(container_macos_service_ports PROPERTIES TIMEOUT 60)

    # Guest-owned loopback listeners: SBPL shape and live bind/accept/connect.
    add_executable(container_macos_listen_ports_test container/macos_listen_ports_test.cpp)
    target_link_libraries(container_macos_listen_ports_test PRIVATE glove_container)
    target_include_directories(container_macos_listen_ports_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_listen_ports COMMAND container_macos_listen_ports_test)
    set_tests_properties(container_macos_listen_ports PROPERTIES TIMEOUT 60)

    # Granted Unix sockets: connect() and stat() of the socket node only.
    add_executable(container_macos_unix_socket_stat_test container/macos_unix_socket_stat_test.cpp)
    target_link_libraries(container_macos_unix_socket_stat_test PRIVATE glove_container)
    target_include_directories(container_macos_unix_socket_stat_test PRIVATE
        $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/container>
    )
    add_test(NAME container_macos_unix_socket_stat COMMAND container_macos_unix_socket_stat_test)
    set_tests_properties(container_macos_unix_socket_stat PROPERTIES TIMEOUT 60)

    # Policy-owned Codex discovery is tested against the locally installed
    # harness when present. This is SBPL-only and intentionally not a claim of
    # production resource enforcement on macOS.
    add_executable(container_macos_codex_discovery_test container/macos_codex_discovery_test.cpp)
    target_link_libraries(container_macos_codex_discovery_test PRIVATE glove_kernel glove_supervisor)
    add_test(NAME container_macos_codex_discovery COMMAND container_macos_codex_discovery_test)
    set_tests_properties(container_macos_codex_discovery PROPERTIES TIMEOUT 30 SKIP_RETURN_CODE 77)

    add_executable(glove_exec_audit_test run/glove_exec_audit_test.cpp)
    target_link_libraries(glove_exec_audit_test PRIVATE glove_kernel)
    target_compile_definitions(glove_exec_audit_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_exec_audit_test glove)
    add_test(NAME glove_exec_audit COMMAND glove_exec_audit_test)
    set_tests_properties(glove_exec_audit PROPERTIES TIMEOUT 30)

    add_executable(glove_exec_denial_audit_test run/glove_exec_denial_audit_test.cpp)
    target_link_libraries(glove_exec_denial_audit_test PRIVATE glove_kernel)
    target_compile_definitions(glove_exec_denial_audit_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_exec_denial_audit_test glove)
    add_test(NAME glove_exec_denial_audit COMMAND glove_exec_denial_audit_test)
    set_tests_properties(
        glove_exec_denial_audit PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77
    )

    add_executable(glove_exec_denial_trace_test run/glove_exec_denial_trace_test.cpp)
    target_link_libraries(glove_exec_denial_trace_test PRIVATE glove_container)
    target_compile_definitions(glove_exec_denial_trace_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>")
    add_dependencies(glove_exec_denial_trace_test glove)
    add_test(NAME glove_exec_denial_trace COMMAND glove_exec_denial_trace_test)
    set_tests_properties(
        glove_exec_denial_trace PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77
    )
endif()

add_executable(glove_exec_signal_test run/glove_exec_signal_test.cpp)
target_link_libraries(glove_exec_signal_test PRIVATE glove_options)
target_compile_definitions(glove_exec_signal_test PRIVATE
    GLOVE_BIN="$<TARGET_FILE:glove>")
add_dependencies(glove_exec_signal_test glove)
add_test(NAME glove_exec_signal COMMAND glove_exec_signal_test)
set_tests_properties(glove_exec_signal PROPERTIES TIMEOUT 60)

add_executable(run_exit_audit_test run/exit_audit_test.cpp)
target_link_libraries(run_exit_audit_test PRIVATE glove_run)
target_include_directories(run_exit_audit_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_exit_audit COMMAND run_exit_audit_test)
set_tests_properties(run_exit_audit PROPERTIES TIMEOUT 10)

add_executable(run_denial_audit_test run/denial_audit_test.cpp)
target_link_libraries(run_denial_audit_test PRIVATE glove_run)
target_include_directories(run_denial_audit_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/run)
add_test(NAME run_denial_audit COMMAND run_denial_audit_test)
set_tests_properties(run_denial_audit PROPERTIES TIMEOUT 10)

add_executable(run_decoys_test run/decoys_test.cpp)
target_link_libraries(run_decoys_test PRIVATE glove_run)
target_include_directories(run_decoys_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/run>
)
add_test(NAME run_decoys COMMAND run_decoys_test)
set_tests_properties(run_decoys PROPERTIES TIMEOUT 30)

add_executable(run_audit_journal_test run/audit_journal_test.cpp)
target_link_libraries(run_audit_journal_test PRIVATE glove_run)
target_include_directories(run_audit_journal_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src/run
)
add_test(NAME run_audit_journal COMMAND run_audit_journal_test)
set_tests_properties(run_audit_journal PROPERTIES TIMEOUT 30)

add_executable(run_denial_shadow_test run/denial_shadow_test.cpp)
target_link_libraries(run_denial_shadow_test PRIVATE glove_run)
target_include_directories(run_denial_shadow_test PRIVATE
    ${CMAKE_SOURCE_DIR}/src/run
)
add_test(NAME run_denial_shadow COMMAND run_denial_shadow_test)
set_tests_properties(run_denial_shadow PROPERTIES TIMEOUT 30)

add_executable(run_secret_resolve_test run/secret_resolve_test.cpp)
target_link_libraries(run_secret_resolve_test PRIVATE glove_run)
target_include_directories(run_secret_resolve_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/run>
)
add_test(NAME run_secret_resolve COMMAND run_secret_resolve_test)
set_tests_properties(run_secret_resolve PROPERTIES TIMEOUT 30)

add_executable(run_launch_profile_test run/launch_profile_test.cpp)
target_link_libraries(run_launch_profile_test PRIVATE glove_run)
target_include_directories(run_launch_profile_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/run>
)
add_test(NAME run_launch_profile COMMAND run_launch_profile_test)
set_tests_properties(run_launch_profile PROPERTIES TIMEOUT 30)

add_executable(run_denial_trace_writer_test run/denial_trace_writer_test.cpp)
target_link_libraries(run_denial_trace_writer_test PRIVATE glove_run)
target_include_directories(run_denial_trace_writer_test PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/run>
)
add_test(NAME run_denial_trace_writer COMMAND run_denial_trace_writer_test)
set_tests_properties(run_denial_trace_writer PROPERTIES TIMEOUT 30)

# F1 regression: upstream pipe fds must be close-on-exec so they cannot leak
# into a later-spawned (contained) process. Cross-platform: needs /bin/sh,
# /bin/cat, and /dev/fd, all present on macOS and Linux.
if(APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(mcp_stdio_transport_cloexec_test mcp/stdio_transport_cloexec_test.cpp)
    target_link_libraries(mcp_stdio_transport_cloexec_test PRIVATE glove_kernel)
    add_test(NAME mcp_stdio_transport_cloexec COMMAND mcp_stdio_transport_cloexec_test)
    set_tests_properties(mcp_stdio_transport_cloexec PROPERTIES TIMEOUT 30)

    # F4 regression: an unbounded newline-less stream must be rejected, not
    # buffered until OOM.
    add_executable(mcp_stdio_transport_frame_cap_test mcp/stdio_transport_frame_cap_test.cpp)
    target_link_libraries(mcp_stdio_transport_frame_cap_test PRIVATE glove_kernel)
    add_test(NAME mcp_stdio_transport_frame_cap COMMAND mcp_stdio_transport_frame_cap_test)
    set_tests_properties(mcp_stdio_transport_frame_cap PROPERTIES TIMEOUT 30)
endif()

# Real-server smoke against yams; opt-in based on yams being on PATH at
# configure time. Sanitizers may slow the spawn, so the test gets a generous
# 30s timeout.
find_program(GLOVE_YAMS_BIN yams)
if(GLOVE_YAMS_BIN)
    add_executable(mcp_yams_smoke_test mcp/yams_smoke_test.cpp)
    target_link_libraries(mcp_yams_smoke_test PRIVATE glove_kernel)
    target_compile_definitions(mcp_yams_smoke_test PRIVATE
        GLOVE_YAMS_BIN="${GLOVE_YAMS_BIN}")
    add_test(NAME mcp_yams_smoke COMMAND mcp_yams_smoke_test)
    set_tests_properties(mcp_yams_smoke PROPERTIES TIMEOUT 30)

    add_executable(mcp_yams_call_test mcp/yams_call_test.cpp)
    target_link_libraries(mcp_yams_call_test PRIVATE glove_kernel)
    target_compile_definitions(mcp_yams_call_test PRIVATE
        GLOVE_YAMS_BIN="${GLOVE_YAMS_BIN}")
    add_test(NAME mcp_yams_call COMMAND mcp_yams_call_test)
    set_tests_properties(mcp_yams_call PROPERTIES TIMEOUT 30)

    add_executable(mcp_yams_annotations_test mcp/yams_annotations_test.cpp)
    target_link_libraries(mcp_yams_annotations_test PRIVATE glove_kernel)
    target_compile_definitions(mcp_yams_annotations_test PRIVATE
        GLOVE_YAMS_BIN="${GLOVE_YAMS_BIN}")
    add_test(NAME mcp_yams_annotations COMMAND mcp_yams_annotations_test)
    set_tests_properties(mcp_yams_annotations PROPERTIES TIMEOUT 30)

    add_executable(glove_run_yams_test run/glove_run_yams_test.cpp)
    target_link_libraries(glove_run_yams_test PRIVATE glove_kernel)
    target_compile_definitions(glove_run_yams_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>"
        GLOVE_SYNTHETIC_AGENT_BIN="$<TARGET_FILE:glove_synthetic_agent>"
        GLOVE_YAMS_BIN="${GLOVE_YAMS_BIN}")
    add_dependencies(glove_run_yams_test glove glove_synthetic_agent)
    add_test(NAME glove_run_yams COMMAND glove_run_yams_test)
    set_tests_properties(glove_run_yams PROPERTIES TIMEOUT 30)

    add_executable(glove_run_arg_rule_test run/glove_run_arg_rule_test.cpp)
    target_link_libraries(glove_run_arg_rule_test PRIVATE glove_kernel)
    target_compile_definitions(glove_run_arg_rule_test PRIVATE
        GLOVE_BIN="$<TARGET_FILE:glove>"
        GLOVE_SYNTHETIC_AGENT_BIN="$<TARGET_FILE:glove_synthetic_agent>"
        GLOVE_YAMS_BIN="${GLOVE_YAMS_BIN}")
    add_dependencies(glove_run_arg_rule_test glove glove_synthetic_agent)
    add_test(NAME glove_run_arg_rule COMMAND glove_run_arg_rule_test)
    set_tests_properties(glove_run_arg_rule PROPERTIES TIMEOUT 60)

    message(STATUS "  yams smoke/call/annotations : enabled (${GLOVE_YAMS_BIN})")
else()
    message(STATUS "  yams smoke test       : disabled (yams not on PATH)")
endif()

# Pinned-supply-chain tool tests (network-free; exercises tools/fetch_workerd.py).
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    # Denial model tooling: replay rows, stdlib trainer, C++ loader agree.
    add_test(NAME denial_model_pipeline
        COMMAND ${Python3_EXECUTABLE} -I
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_denial_model_pipeline.py
            $<TARGET_FILE:glove-denial-replay>
            ${CMAKE_SOURCE_DIR}/tools/denial_model/train.py)
    set_tests_properties(denial_model_pipeline PROPERTIES TIMEOUT 120)
    # Real-session labeling writes a manifest the replay tool accepts.
    add_test(NAME denial_model_label
        COMMAND ${Python3_EXECUTABLE} -I
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_denial_label.py
            $<TARGET_FILE:glove-denial-replay>
            ${CMAKE_SOURCE_DIR}/tools/denial_model/label.py)
    set_tests_properties(denial_model_label PROPERTIES TIMEOUT 60)
    if(APPLE)
        # Scenario collection under glove exec, including the leak check.
        add_test(NAME denial_model_collect
            COMMAND ${Python3_EXECUTABLE} -I
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_denial_collect.py
                $<TARGET_FILE:glove>
                $<TARGET_FILE:glove-denial-replay>
                ${CMAKE_SOURCE_DIR}/tools/denial_model/collect.py)
        set_tests_properties(
            denial_model_collect PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77
        )
    endif()
    # Launch profiles: CLI lifecycle, edit validation, and --profile launches.
    # Concurrent launches with the default journal do not fail each other.
    add_test(NAME concurrent_audit_journal
        COMMAND ${Python3_EXECUTABLE} -I
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_concurrent_audit_journal.py
            $<TARGET_FILE:glove>)
    set_tests_properties(concurrent_audit_journal PROPERTIES TIMEOUT 240 SKIP_RETURN_CODE 77)
    add_test(NAME profile_cli
        COMMAND ${Python3_EXECUTABLE} -I
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_profile_cli.py
            $<TARGET_FILE:glove>)
    set_tests_properties(profile_cli PROPERTIES TIMEOUT 120)
    add_test(NAME workerd_supply_chain
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_fetch_workerd.py)
    set_tests_properties(workerd_supply_chain PROPERTIES TIMEOUT 120)
    message(STATUS "  workerd supply-chain test: enabled")
else()
    message(STATUS "  workerd supply-chain test: disabled (python3 not found)")
endif()

add_executable(reflect_codegen_test reflect/codegen_test.cpp)
target_link_libraries(reflect_codegen_test PRIVATE glove_options)
target_include_directories(reflect_codegen_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
add_test(NAME reflect_codegen COMMAND reflect_codegen_test)
set_tests_properties(reflect_codegen PROPERTIES TIMEOUT 10)

add_executable(reflect_mcp_extension_test reflect/mcp_extension_test.cpp)
target_link_libraries(reflect_mcp_extension_test PRIVATE glove_kernel glove_options)
target_include_directories(reflect_mcp_extension_test PRIVATE ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR})
# This target asserts its expectations with assert(). CMake defines NDEBUG for
# Release, RelWithDebInfo, ASan, and TSan, which would compile every assertion
# out and leave a test that cannot fail. -UNDEBUG is emitted after the preset
# flags, so the assertions stay live in every configuration.
target_compile_options(reflect_mcp_extension_test PRIVATE -UNDEBUG)
add_test(NAME reflect_mcp_extension COMMAND reflect_mcp_extension_test)
set_tests_properties(reflect_mcp_extension PROPERTIES TIMEOUT 10)
if(GLOVE_REFLECTION_ENABLED)
    message(STATUS "  reflect codegen test     : enabled (C++26 P2996)")
else()
    message(STATUS "  reflect codegen test     : fallback-only (reflection unavailable)")
endif()

# Glaze is a private dependency: an installed header must not require it.
add_test(NAME public_headers_do_not_require_glaze
    COMMAND ${CMAKE_COMMAND} -DGLOVE_INCLUDE_DIR=${CMAKE_SOURCE_DIR}/include
        -P ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_public_headers.cmake)
set_tests_properties(public_headers_do_not_require_glaze PROPERTIES TIMEOUT 30)

# Every test gets its own state directory. A glove launch without --audit-log
# appends to <XDG_STATE_HOME>/glove/logs/session.jsonl under an exclusive
# lock, so tests sharing the user's default directory fail each other when
# two run at once (ctest -j, or two build trees at the same time), and they
# would write test records into the user's real journal. A test that sets
# XDG_STATE_HOME itself still overrides this.
get_property(glove_all_tests DIRECTORY PROPERTY TESTS)
foreach(glove_test_name IN LISTS glove_all_tests)
    set_property(TEST ${glove_test_name} APPEND PROPERTY ENVIRONMENT
        "XDG_STATE_HOME=${CMAKE_BINARY_DIR}/test-state/${glove_test_name}")
endforeach()
