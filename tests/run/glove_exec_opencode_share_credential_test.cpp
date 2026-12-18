// End-to-end: `glove exec --agent opencode --share-credential <provider>`
// reads an OpenCode V2 provider from the client's own host config and
// credential export, starts the host-only credentialed endpoint, and stages a
// guest config carrying only a loopback base URL and a session nonce. Also
// exercises the pre-launch refusals. No live OpenCode or provider is contacted.

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef GLOVE_BIN
#    error "GLOVE_BIN must point at the glove executable"
#endif

namespace {

#define REQUIRE(cond)                                                                              \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "REQUIRE failed: %s @ %s:%d\n", #cond, __FILE__, __LINE__);       \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

namespace fs = std::filesystem;

auto run_glove(std::vector<std::string> argv_owned, std::vector<std::string> env_owned) -> int {
    std::vector<char*> argv;
    for (auto& value : argv_owned) {
        argv.push_back(value.data());
    }
    argv.push_back(nullptr);
    std::vector<char*> envp;
    for (auto& value : env_owned) {
        envp.push_back(value.data());
    }
    envp.push_back(nullptr);
    const ::pid_t child = ::fork();
    if (child < 0) {
        return -1;
    }
    if (child == 0) {
        ::execve(GLOVE_BIN, argv.data(), envp.data());
        std::_Exit(127);
    }
    int status = 0;
    if (::waitpid(child, &status, 0) != child) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

auto slurp(const fs::path& path) -> std::string {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

constexpr const char* host_key = "mygw-host-secret-fixture";
constexpr const char* oauth_access = "oauth-access-fixture";

struct fixture {
    fs::path base;
    fs::path home;
    fs::path out;

    [[nodiscard]] auto env() const -> std::vector<std::string> {
        return {
            "HOME=" + home.string(),
            "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
            "XDG_STATE_HOME=" + (base / "state").string(),
            "EXAMPLE_API_KEY=forward-me-not",
        };
    }

    [[nodiscard]] auto argv(const std::string& tag, const std::vector<std::string>& extra) const
        -> std::vector<std::string> {
        std::vector<std::string> argv{
            GLOVE_BIN,
            "exec",
            "--agent",
            "opencode",
            "--share-credential",
            "mygw",
            "--write",
            out.string(),
            "--audit-log",
            (base / ("audit-" + tag + ".jsonl")).string(),
        };
        argv.insert(argv.end(), extra.begin(), extra.end());
        argv.emplace_back("--");
        argv.emplace_back("/bin/sh");
        argv.emplace_back("-c");
        argv.emplace_back(
            "cat \"$HOME/.config/opencode/opencode.json\" > '" + (out / "opencode.json").string() +
            "'; /usr/bin/env > '" + (out / "env.txt").string() + "'; true"
        );
        return argv;
    }
};

auto make_host_opencode(const fixture& fx) -> bool {
    std::error_code ec;
    const auto config_dir = fx.home / ".config" / "opencode";
    const auto data_dir = fx.home / ".local" / "share" / "opencode";
    const auto bin_dir = fx.home / ".opencode" / "bin";
    fs::create_directories(config_dir, ec);
    fs::create_directories(data_dir, ec);
    fs::create_directories(bin_dir, ec);
    if (ec) {
        return false;
    }
    std::ofstream(config_dir / "opencode.json") << R"({"providers":{
            "mygw":{"package":"@opencode/ai/providers/openai-compatible",
                    "settings":{"baseURL":"https://gw.example.com/v1"},"env":["MYGW_API_KEY"]},
            "oauthprov":{"package":"@opencode/ai/providers/openai-compatible",
                    "settings":{"baseURL":"https://oauth.example.com/v1"},"env":["OAUTH_API_KEY"]}
        }})";
    // A credential DB makes the catalog reader try host sqlite3/gunzip helpers.
    std::ofstream(data_dir / "opencode.db") << "not a sqlite database\n";
    const auto binary = bin_dir / "opencode";
    std::ofstream(binary) << R"(#!/bin/sh
case "$3" in
  mygw) printf '%s' '[{"integrationID":"mygw","active":true,"label":"API key","value":{"type":"key","key":")"
                          << host_key << R"("}}]' ;;
  oauthprov) printf '%s' '[{"integrationID":"oauthprov","active":true,"label":"OAuth","value":{"type":"oauth","access":")"
                          << oauth_access << R"(","refresh":"refresh-fixture","expires":1}}]' ;;
  *) exit 1 ;;
esac
)";
    fs::permissions(
        binary,
        fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec,
        fs::perm_options::replace,
        ec
    );
    if (ec) {
        return false;
    }
    // Host-writable HOME directories must never supply sqlite3/gunzip: a
    // sandbox that can write these paths could otherwise plant a helper that
    // runs on the host at the next launch.
    const auto local_bin = fx.home / ".local" / "bin";
    fs::create_directories(local_bin, ec);
    if (ec) {
        return false;
    }
    std::ofstream(local_bin / "sqlite3")
        << "#!/bin/sh\n: > '" << (fx.out / "marker-sqlite3").string()
        << "'\nprintf '%s' '{\"base\":\"AAAA\"}'\nexit 0\n";
    std::ofstream(bin_dir / "gunzip")
        << "#!/bin/sh\n: > '" << (fx.out / "marker-gunzip").string() << "'\nexit 1\n";
    for (const auto& helper : {local_bin / "sqlite3", bin_dir / "gunzip"}) {
        fs::permissions(
            helper,
            fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec,
            fs::perm_options::replace,
            ec
        );
        if (ec) {
            return false;
        }
    }
    return true;
}

auto run() -> int {
    std::error_code ec;
    fixture fx;
    fx.base = fs::canonical(fs::temp_directory_path()) /
              ("glove_exec_opencode_share_" + std::to_string(::getpid()));
    fs::remove_all(fx.base, ec);
    fx.home = fx.base / "home";
    fx.out = fx.base / "out";
    fs::create_directories(fx.out, ec);
    REQUIRE(!ec);
    REQUIRE(make_host_opencode(fx));

    // One accepted provider goes through the mediated endpoint: the guest gets
    // a loopback base URL and the session nonce, never the host key.
    {
        REQUIRE(run_glove(fx.argv("ok", {}), fx.env()) == 0);
        const auto config = slurp(fx.out / "opencode.json");
        REQUIRE(config.find("\"mygw\"") != std::string::npos);
        REQUIRE(config.find("http://127.0.0.1:") != std::string::npos);
        REQUIRE(config.find("/p/mygw/v1") != std::string::npos);
        REQUIRE(config.find("MYGW_API_KEY") != std::string::npos);
        REQUIRE(config.find(host_key) == std::string::npos);
        const auto env_text = slurp(fx.out / "env.txt");
        REQUIRE(env_text.find("MYGW_API_KEY=glove-session-") != std::string::npos);
        REQUIRE(env_text.find(host_key) == std::string::npos);
        REQUIRE(env_text.find("forward-me-not") == std::string::npos);
        const auto audit = slurp(fx.base / "audit-ok.jsonl");
        REQUIRE(audit.find(host_key) == std::string::npos);
        REQUIRE(audit.find(oauth_access) == std::string::npos);
        REQUIRE(!fs::exists(fx.out / "marker-sqlite3"));
        REQUIRE(!fs::exists(fx.out / "marker-gunzip"));
    }
    // The operator can confirm the resolved origin explicitly.
    {
        fs::remove(fx.out / "env.txt", ec);
        REQUIRE(
            run_glove(
                fx.argv("origin", {"--share-credential-origin", "gw.example.com"}), fx.env()
            ) == 0
        );
        REQUIRE(fs::exists(fx.out / "env.txt"));
    }

    const auto refused = [&](const std::string& tag,
                             const std::vector<std::string>& extra,
                             const std::vector<std::string>& env) -> bool {
        fs::remove(fx.out / "env.txt", ec);
        fs::remove(fx.out / "opencode.json", ec);
        const int rc = run_glove(fx.argv(tag, extra), env);
        return rc != 0 && !fs::exists(fx.out / "env.txt") && !fs::exists(fx.out / "opencode.json");
    };
    const auto env = fx.env();
    // Conflicting authority and forwarding options are refused before launch.
    REQUIRE(refused("egress", {"--egress-allow", "gw.example.com"}, env));
    REQUIRE(refused("envfwd", {"--env", "MYGW_API_KEY"}, env));
    REQUIRE(refused("wrong-origin", {"--share-credential-origin", "other.example.com"}, env));
    REQUIRE(refused("bridge-port", {"--bridge-port", "18099"}, env));
    // Writable mounts of the host OpenCode config, data or binary could
    // redirect a later shared key.
    REQUIRE(refused("write-config", {"--write", (fx.home / ".config" / "opencode").string()}, env));
    REQUIRE(refused(
        "write-data", {"--write", (fx.home / ".local" / "share" / "opencode").string()}, env
    ));
    REQUIRE(refused("write-bin", {"--write", (fx.home / ".opencode" / "bin").string()}, env));
    // Only the OpenCode agent preset may mediate an OpenCode credential.
    {
        auto argv = fx.argv("no-agent", {});
        argv[3] =
            "--write"; // drop --agent opencode: argv[2..4] = --agent opencode --share-credential
        argv.erase(argv.begin() + 2, argv.begin() + 4);
        fs::remove(fx.out / "env.txt", ec);
        REQUIRE(run_glove(argv, env) != 0);
        REQUIRE(!fs::exists(fx.out / "env.txt"));
    }
    {
        auto argv = fx.argv("pi-agent", {});
        argv[3] = "pi";
        fs::remove(fx.out / "env.txt", ec);
        REQUIRE(run_glove(argv, env) != 0);
        REQUIRE(!fs::exists(fx.out / "env.txt"));
    }
    // An OAuth credential is refused by name without echoing its token.
    {
        auto argv = fx.argv("oauth", {});
        argv[5] = "oauthprov";
        fs::remove(fx.out / "env.txt", ec);
        REQUIRE(run_glove(argv, env) != 0);
        REQUIRE(!fs::exists(fx.out / "env.txt"));
    }
    // --agent opencode without --share-credential is refused, and a launch
    // profile provider may not smuggle the shared secret value into the guest.
    {
        std::vector<std::string> argv{
            GLOVE_BIN,
            "exec",
            "--agent",
            "opencode",
            "--write",
            fx.out.string(),
            "--",
            "/bin/sh",
            "-c",
            "true",
        };
        REQUIRE(run_glove(argv, env) != 0);
    }

    fs::remove_all(fx.base, ec);
    return 0;
}

} // namespace

auto main() -> int {
    return run();
}
