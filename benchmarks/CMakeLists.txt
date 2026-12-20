add_executable(glove_mcp_benchmark mcp_benchmark.cpp)
target_link_libraries(glove_mcp_benchmark PRIVATE glove_mcp glaze::glaze)
target_include_directories(glove_mcp_benchmark PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>
)

add_executable(glove_containment_benchmark containment_benchmark.cpp)
target_link_libraries(glove_containment_benchmark PRIVATE glove_container glove_net glove_policy)
target_include_directories(glove_containment_benchmark PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src>
)

add_executable(glove_session_registry_benchmark session_registry_benchmark.cpp)
target_link_libraries(glove_session_registry_benchmark PRIVATE glove_control)
target_include_directories(glove_session_registry_benchmark PRIVATE
    $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}>
)
