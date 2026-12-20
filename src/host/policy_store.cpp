#include "glove/detail/symlink_acl.hpp"
#include "glove/detail/unique_fd.hpp"
#include "glove/host/runtime_policy.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace glove::host {

auto validate_session_policy_file(const std::filesystem::path& path) -> result<void> {
    if (!path.is_absolute()) {
        return std::unexpected(std::string{"session policy path must be absolute"});
    }
    auto validator = supervisor::session_plan_validator::load(path.lexically_normal());
    if (!validator) {
        return std::unexpected(validator.error());
    }
    return {};
}

namespace {

using scoped_fd = glove::detail::unique_fd;

// Opens and verifies the XDG policy store hierarchy (`<xdg_config_home>/glove/policies`)
// descriptor-first from `/` using `O_DIRECTORY | O_NOFOLLOW` and `openat`/`mkdirat`.
// When `create_if_missing` is false and a component is absent (`ENOENT`), any
// existing ancestors are still validated and an empty `scoped_fd{-1}` is returned.
auto open_verified_policy_store(const directories& values, bool create_if_missing)
    -> result<scoped_fd> {
    const auto config_dir = values.config.lexically_normal();
    if (!config_dir.is_absolute() || config_dir != values.config || !config_dir.has_parent_path() ||
        !config_dir.has_filename()) {
        return std::unexpected(
            std::string{"XDG config directory must be a normalized absolute path"}
        );
    }
    const auto policy_dir = default_policy_directory(values).lexically_normal();
    constexpr int dir_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    scoped_fd current{::open("/", dir_flags)};
    if (current.get() < 0) {
        return std::unexpected(
            "open root directory for policy store: " + std::string{std::strerror(errno)}
        );
    }

    std::filesystem::path walked{"/"};
    std::size_t depth = 0;
    for (const auto& part : policy_dir.relative_path()) {
        const std::string component = part.string();
        if (component.empty() || component == ".") {
            continue;
        }
        if (++depth > 128U) {
            return std::unexpected(std::string{"policy directory path exceeds depth bound"});
        }
        walked /= part;
        const bool require_owner_0700 = (walked == config_dir || walked == policy_dir);

        struct ::stat named{};
        bool created = false;
        if (::fstatat(current.get(), component.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) {
                return std::unexpected(
                    "inspect policy path component '" + walked.string() +
                    "': " + std::strerror(errno)
                );
            }
            if (!create_if_missing) {
                return scoped_fd{-1};
            }
            if (::mkdirat(current.get(), component.c_str(), 0700) != 0 && errno != EEXIST) {
                return std::unexpected(
                    "create policy path component '" + walked.string() +
                    "': " + std::strerror(errno)
                );
            }
            created = true;
            if (::fstatat(current.get(), component.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
                return std::unexpected(
                    "pin created policy path component '" + walked.string() +
                    "': " + std::strerror(errno)
                );
            }
        }

        const bool root_sticky = named.st_uid == 0 && (named.st_mode & S_ISVTX) != 0;
        if (!S_ISDIR(named.st_mode) || (named.st_uid != 0 && named.st_uid != ::geteuid()) ||
            ((named.st_mode & (S_IWGRP | S_IWOTH)) != 0 && !root_sticky)) {
            return std::unexpected(
                "policy store ancestor ownership or permissions are unsafe: " + walked.string()
            );
        }
        if ((created || require_owner_0700) &&
            (named.st_uid != ::geteuid() ||
             (static_cast<unsigned int>(named.st_mode) & 077U) != 0U)) {
            return std::unexpected(
                "policy directory must be owned by current user with 0700 permissions: " +
                walked.string()
            );
        }

        scoped_fd next{::openat(current.get(), component.c_str(), dir_flags)};
        struct ::stat opened{};
        if (next.get() < 0 || ::fstat(next.get(), &opened) != 0 || opened.st_dev != named.st_dev ||
            opened.st_ino != named.st_ino || opened.st_uid != named.st_uid ||
            opened.st_gid != named.st_gid || opened.st_mode != named.st_mode) {
            return std::unexpected("policy path component changed during open: " + walked.string());
        }
        current = std::move(next);
    }

    struct ::stat fd_st{};
    struct ::stat path_st{};
    if (::fstat(current.get(), &fd_st) != 0 || ::lstat(policy_dir.c_str(), &path_st) != 0 ||
        fd_st.st_dev != path_st.st_dev || fd_st.st_ino != path_st.st_ino) {
        return std::unexpected(
            std::string{"policy directory identity changed during verification"}
        );
    }
    return current;
}

auto read_bounded_policy_source(const std::filesystem::path& source) -> result<std::string> {
    scoped_fd fd{::open(source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (fd.get() < 0) {
        return std::unexpected(
            "open policy source '" + source.string() + "': " + std::strerror(errno)
        );
    }
    struct ::stat before{};
    if (::fstat(fd.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != ::geteuid() ||
        (static_cast<unsigned int>(before.st_mode) & (S_IWGRP | S_IWOTH)) != 0U ||
        before.st_size <= 0 || static_cast<std::uint64_t>(before.st_size) > 1024U * 1024U) {
        return std::unexpected(
            "policy source ownership, permissions, or size is unsafe: " + source.string()
        );
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t offset = 0;
    while (offset < contents.size()) {
        const ::ssize_t n = ::read(fd.get(), contents.data() + offset, contents.size() - offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return std::unexpected("read policy source failed: " + source.string());
        }
        offset += static_cast<std::size_t>(n);
    }
    char extra = '\0';
    const ::ssize_t trailing = ::read(fd.get(), &extra, 1);
    struct ::stat after{};
    if (trailing != 0 || ::fstat(fd.get(), &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_size != before.st_size ||
        after.st_mtime != before.st_mtime) {
        return std::unexpected("policy source changed while reading: " + source.string());
    }
    return contents;
}

auto normalize_policy_name(std::string_view raw) -> result<std::string> {
    if (raw.size() > 5U && raw.ends_with(".json")) {
        raw.remove_suffix(5U);
    }
    if (!is_valid_policy_name(raw)) {
        return std::unexpected(
            "invalid policy name '" + std::string{raw} +
            "' (use 1-64 chars from [A-Za-z0-9._-], not starting with '.')"
        );
    }
    return std::string{raw};
}

} // namespace

auto is_valid_policy_name(std::string_view name) -> bool {
    if (name.empty() || name.size() > 64U || name.front() == '.') {
        return false;
    }
    return std::ranges::all_of(name, [](unsigned char ch) {
        return std::isalnum(ch) != 0 || ch == '-' || ch == '_' || ch == '.';
    });
}

auto resolve_policy_reference(std::string_view name_or_path, const directories& values)
    -> result<std::filesystem::path> {
    if (name_or_path.empty()) {
        return std::unexpected(std::string{"policy reference cannot be empty"});
    }
    const std::filesystem::path candidate{name_or_path};
    if (candidate.is_absolute()) {
        return candidate;
    }
    if (name_or_path.find('/') != std::string_view::npos ||
        name_or_path.find('\\') != std::string_view::npos) {
        return std::unexpected(
            "relative policy path is not allowed; pass an absolute path or an installed policy name"
        );
    }
    auto normalized = normalize_policy_name(name_or_path);
    if (!normalized) {
        return std::unexpected(normalized.error());
    }
    auto store_fd = open_verified_policy_store(values, false);
    if (!store_fd) {
        return std::unexpected(store_fd.error());
    }
    const std::string filename = *normalized + ".json";
    if (store_fd->get() >= 0) {
        struct ::stat entry_st{};
        if (::fstatat(store_fd->get(), filename.c_str(), &entry_st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(entry_st.st_mode) || entry_st.st_uid != ::geteuid() ||
                (static_cast<unsigned int>(entry_st.st_mode) & 077U) != 0U) {
                return std::unexpected(
                    "installed policy entry '" + filename + "' has unsafe type, owner, or mode"
                );
            }
        } else if (errno != ENOENT) {
            return std::unexpected(
                "stat installed policy '" + filename + "': " + std::strerror(errno)
            );
        }
    }
    return default_policy_directory(values) / filename;
}

auto install_policy_file(
    const std::filesystem::path& source, std::string_view name, const directories& values
) -> result<std::filesystem::path> {
    auto normalized = normalize_policy_name(name);
    if (!normalized) {
        return std::unexpected(normalized.error());
    }
    auto contents = read_bounded_policy_source(source);
    if (!contents) {
        return std::unexpected(contents.error());
    }

    auto store_fd = open_verified_policy_store(values, true);
    if (!store_fd || store_fd->get() < 0) {
        return std::unexpected(
            store_fd ? std::string{"failed to open policy directory"} : store_fd.error()
        );
    }

    const auto policy_dir = default_policy_directory(values);
    const std::string dest_name = *normalized + ".json";
    const std::string tmp_name = "." + dest_name + ".tmp." + std::to_string(::getpid());
    const auto dest = policy_dir / dest_name;

    scoped_fd fd{::openat(
        store_fd->get(),
        tmp_name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0600
    )};
    if (fd.get() < 0) {
        return std::unexpected(
            "create staging policy file failed: " + std::string{std::strerror(errno)}
        );
    }
    std::size_t written = 0;
    while (written < contents->size()) {
        const ::ssize_t n =
            ::write(fd.get(), contents->data() + written, contents->size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int saved = errno;
            (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
            return std::unexpected(
                "write policy file failed: " + std::string{std::strerror(saved)}
            );
        }
        written += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd.get(), 0600) != 0 || ::fsync(fd.get()) != 0) {
        const int saved = errno;
        (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
        return std::unexpected(
            "commit staging policy file failed: " + std::string{std::strerror(saved)}
        );
    }
    struct ::stat staged_st{};
    if (::fstat(fd.get(), &staged_st) != 0) {
        const int saved = errno;
        (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
        return std::unexpected(
            "stat staging policy file failed: " + std::string{std::strerror(saved)}
        );
    }

    if (auto staged_valid = validate_session_policy_file(policy_dir / tmp_name); !staged_valid) {
        (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
        return std::unexpected(staged_valid.error());
    }

    struct ::stat pre_rename_st{};
    if (::fstatat(store_fd->get(), tmp_name.c_str(), &pre_rename_st, AT_SYMLINK_NOFOLLOW) != 0 ||
        pre_rename_st.st_dev != staged_st.st_dev || pre_rename_st.st_ino != staged_st.st_ino ||
        pre_rename_st.st_size != staged_st.st_size ||
        pre_rename_st.st_mtime != staged_st.st_mtime) {
        (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
        return std::unexpected(std::string{"staging policy file changed before activation"});
    }

    if (::renameat(store_fd->get(), tmp_name.c_str(), store_fd->get(), dest_name.c_str()) != 0) {
        const int saved = errno;
        (void)::unlinkat(store_fd->get(), tmp_name.c_str(), 0);
        return std::unexpected("install policy file failed: " + std::string{std::strerror(saved)});
    }
    if (::fsync(store_fd->get()) != 0) {
        return std::unexpected(
            "sync policy directory failed: " + std::string{std::strerror(errno)}
        );
    }
    if (auto revalidated = validate_session_policy_file(dest); !revalidated) {
        return std::unexpected(revalidated.error());
    }
    return dest;
}

auto list_installed_policies(const directories& values)
    -> result<std::vector<installed_policy_entry>> {
    auto store_fd = open_verified_policy_store(values, false);
    if (!store_fd) {
        return std::unexpected(store_fd.error());
    }
    if (store_fd->get() < 0) {
        return std::vector<installed_policy_entry>{};
    }
    const auto policy_dir = default_policy_directory(values);

    const int dup_fd = ::dup(store_fd->get());
    if (dup_fd < 0) {
        return std::unexpected(
            "duplicate policy directory descriptor: " + std::string{std::strerror(errno)}
        );
    }
    ::DIR* dir_stream = ::fdopendir(dup_fd);
    if (dir_stream == nullptr) {
        (void)::close(dup_fd);
        return std::unexpected(
            "open policy directory stream: " + std::string{std::strerror(errno)}
        );
    }

    std::vector<installed_policy_entry> entries;
    for (;;) {
        errno = 0;
        const ::dirent* dent = ::readdir(dir_stream);
        if (dent == nullptr) {
            if (errno != 0) {
                const int saved = errno;
                (void)::closedir(dir_stream);
                return std::unexpected(
                    "read policy directory stream: " + std::string{std::strerror(saved)}
                );
            }
            break;
        }
        const std::string filename{dent->d_name};
        if (filename.empty() || filename.front() == '.') {
            continue;
        }
        const std::filesystem::path entry_name{filename};
        if (entry_name.extension() != ".json") {
            continue;
        }
        const auto path = policy_dir / filename;
        struct ::stat entry_st{};
        struct ::stat path_st{};
        if (::fstatat(store_fd->get(), filename.c_str(), &entry_st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(entry_st.st_mode) || entry_st.st_uid != ::geteuid() ||
            ::lstat(path.c_str(), &path_st) != 0 || path_st.st_dev != entry_st.st_dev ||
            path_st.st_ino != entry_st.st_ino) {
            entries.push_back(
                installed_policy_entry{
                    .name = entry_name.stem().string(),
                    .path = path,
                    .valid = false,
                    .error = "policy entry is not an owner-owned regular file",
                }
            );
            continue;
        }
        auto valid = validate_session_policy_file(path);
        entries.push_back(
            installed_policy_entry{
                .name = entry_name.stem().string(),
                .path = path,
                .valid = valid.has_value(),
                .error = valid ? std::string{} : valid.error(),
            }
        );
    }
    (void)::closedir(dir_stream);
    std::ranges::sort(entries, {}, &installed_policy_entry::name);
    return entries;
}

auto remove_installed_policy(std::string_view name, const directories& values) -> result<void> {
    auto normalized = normalize_policy_name(name);
    if (!normalized) {
        return std::unexpected(normalized.error());
    }
    auto store_fd = open_verified_policy_store(values, false);
    if (!store_fd) {
        return std::unexpected(store_fd.error());
    }
    const std::string filename = *normalized + ".json";
    const auto dest = default_policy_directory(values) / filename;
    if (store_fd->get() < 0) {
        return std::unexpected("policy '" + *normalized + "' not found at " + dest.string());
    }
    struct ::stat st{};
    if (::fstatat(store_fd->get(), filename.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return std::unexpected("policy '" + *normalized + "' not found at " + dest.string());
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
        return std::unexpected("refusing to remove non-regular policy path: " + dest.string());
    }
    if (::unlinkat(store_fd->get(), filename.c_str(), 0) != 0) {
        return std::unexpected("remove policy failed: " + std::string{std::strerror(errno)});
    }
    (void)::fsync(store_fd->get());
    return {};
}

} // namespace glove::host
