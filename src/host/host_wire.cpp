#include "doctor_wire.hpp"
#include "policy_wire.hpp"

#include <glaze/json.hpp>

#include <string>
#include <string_view>
#include <utility>

namespace glove::host {

namespace doctor_wire {
namespace {

auto status_name(doctor_status value) -> std::string_view {
    switch (value) {
    case doctor_status::passed:
        return "passed";
    case doctor_status::info:
        return "info";
    case doctor_status::warning:
        return "warning";
    case doctor_status::failed:
        return "failed";
    }
    return "failed";
}

} // namespace

auto encode_report(const doctor_report& report) -> result<std::string> {
    doctor_report_wire encoded{
        .config_path = report.config_path.string(),
        .healthy = report.healthy(),
        .checks = {},
    };
    encoded.checks.reserve(report.checks.size());
    for (const auto& check : report.checks) {
        encoded.checks.push_back({
            .code = check.code,
            .status = std::string{status_name(check.status)},
            .message = check.message,
            .recovery = check.recovery,
        });
    }
    auto output = glz::write_json(encoded);
    if (!output) {
        return std::unexpected(std::string{"encode doctor report"});
    }
    return std::move(*output);
}

} // namespace doctor_wire

namespace policy_wire {
namespace {

template<typename Report> auto encode_json(const Report& report) -> result<std::string> {
    auto encoded = glz::write_json(report);
    if (!encoded) {
        return std::unexpected(std::string{"encode policy report"});
    }
    return std::move(*encoded);
}

} // namespace

auto encode(const detection_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const stage_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const pi_adoption_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const validation_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const prepared_policy_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const onboarding_plan_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const policy_list_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const policy_install_report& report) -> result<std::string> {
    return encode_json(report);
}

auto encode(const policy_remove_report& report) -> result<std::string> {
    return encode_json(report);
}

} // namespace policy_wire

} // namespace glove::host
