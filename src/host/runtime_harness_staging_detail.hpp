#pragma once

#include "glove/host/runtime_policy.hpp"

namespace glove::host::detail {

[[nodiscard]] auto stage_runtime_harness_impl(
    const runtime_harness_stage_options& options, bool allow_dependency_commands
) -> result<staged_runtime_harness>;

} // namespace glove::host::detail
