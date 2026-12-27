// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari

// ffig --update and --uninstall.
//
// A release has one archive per distribution and latest.txt, which names the
// version and the SHA-256 of every archive. latest.txt is signed, and the public
// half of the key is below.
// Nothing from an archive runs before the signature and the hash have matched.
//
// Downloading and unpacking is left to curl and tar.

#include "update.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <spawn.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char **environ;
namespace fs = std::filesystem;

namespace {

constexpr const char *kReleases =
    "https://github.com/phdgamer0/FFIG/releases/latest/download";
constexpr const char *kPublicKey =
    "90708d3dafb565665c60b1858a0a499dcf1a387201e9115a12ffe286bb1d3379";
constexpr const char *kAppId = "com.phdgamer0.ffig"; // see tauri.conf.json

// The overrides are for the tests. Whoever can set this process's environment
// can already make it run anything.
std::string setting(const char *name, const char *fallback) {
  const char *value = std::getenv(name);
  return value && *value ? value : fallback;
}

struct Install {
  fs::path prefix;                // the program is in prefix/bin
  std::string target;             // the distribution it was built for
  std::vector<std::string> files; // relative to prefix
  fs::path manifest() const { return prefix / "share/ffig/manifest"; }
};

std::string read_file(const fs::path &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in)
    throw std::runtime_error("Cannot read " + path.string());
  return {std::istreambuf_iterator<char>(in), {}};
}

std::optional<Install> find_install() {
  std::error_code ec;
  const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
  if (ec)
    return std::nullopt;
  Install inst;
  inst.prefix = exe.parent_path().parent_path();
  if (!fs::exists(inst.manifest(), ec))
    return std::nullopt;
  std::istringstream list(read_file(inst.manifest()));
  for (std::string line; std::getline(list, line);) {
    const fs::path file(line);
    // The list decides what gets deleted, so it must not leave the prefix.
    if (line.empty() || file.is_absolute() ||
        std::find(file.begin(), file.end(), "..") != file.end())
      throw std::runtime_error("Damaged file list: " +
                               inst.manifest().string());
    inst.files.push_back(line);
  }
  std::istringstream(read_file(inst.prefix / "share/ffig/target")) >>
      inst.target;
  return inst;
}

int not_installed() {
  std::cerr << "[-] This copy of ffig was not installed with install.sh. Use "
               "whatever put it here, such as the package manager.\n";
  return 3;
}

void check_writable(const Install &inst) {
  for (const char *dir : {"bin", "share/ffig"})
    if (access((inst.prefix / dir).c_str(), W_OK) != 0)
      throw std::runtime_error("No permission to change " +
                               inst.prefix.string() + ", run this with sudo");
}

void run(const std::vector<std::string> &args) {
  std::vector<char *> argv;
  for (const auto &a : args)
    argv.push_back(const_cast<char *>(a.c_str()));
  argv.push_back(nullptr);
  pid_t pid;
  const int error =
      posix_spawnp(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
  if (error != 0)
    throw std::runtime_error("Cannot run " + args[0] + ": " + strerror(error));
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
    throw std::runtime_error(args[0] + " failed");
}

void download(const std::string &name, const fs::path &to) {
  run({"curl", "-fsSL", "--proto", "=https,file", "--proto-redir", "=https",
       "--connect-timeout", "20", "--max-time", "900", "-o", to.string(),
       setting("FFIG_UPDATE_URL", kReleases) + "/" + name});
}

std::vector<unsigned char> from_hex(const std::string &hex) {
  std::vector<unsigned char> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2)
    out.push_back(static_cast<unsigned char>(
        std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
  return out;
}

bool signature_ok(const std::string &text, const std::string &signature) {
  const auto raw = from_hex(setting("FFIG_UPDATE_KEY", kPublicKey));
  const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, raw.data(),
                                  raw.size()),
      &EVP_PKEY_free);
  const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
      EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  auto bytes = [](const std::string &s) {
    return reinterpret_cast<const unsigned char *>(s.data());
  };
  return key && ctx &&
         EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr,
                              key.get()) == 1 &&
         EVP_DigestVerify(ctx.get(), bytes(signature), signature.size(),
                          bytes(text), text.size()) == 1;
}

std::string sha256(const std::string &data) {
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr) !=
      1)
    throw std::runtime_error("SHA-256 is not available");
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (unsigned int i = 0; i < len; ++i) {
    out += hex[md[i] >> 4];
    out += hex[md[i] & 15];
  }
  return out;
}

std::array<int, 3> version_number(const std::string &text) {
  std::array<int, 3> v{};
  char extra;
  if (sscanf(text.c_str(), "%d.%d.%d%c", &v[0], &v[1], &v[2], &extra) != 3)
    throw std::runtime_error("Not a version number: " + text);
  return v;
}

struct TempDir {
  fs::path path;
  TempDir() {
    std::string name = (fs::temp_directory_path() / "ffig-XXXXXX").string();
    if (!mkdtemp(name.data()))
      throw std::runtime_error(std::string("No temporary directory: ") +
                               strerror(errno));
    path = name;
  }
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path, ec);
  }
};

// Holds the file list, so that the app and a terminal cannot both be at it.
struct Lock {
  int fd;
  explicit Lock(const Install &inst)
      : fd(open(inst.manifest().c_str(), O_RDONLY | O_CLOEXEC)) {
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) {
      if (fd >= 0)
        close(fd);
      throw std::runtime_error("Another update is running");
    }
  }
  ~Lock() { close(fd); }
};

} // namespace

int self_update() try {
  const auto inst = find_install();
  if (!inst)
    return not_installed();
  const TempDir tmp;
  download("latest.txt", tmp.path / "latest.txt");
  download("latest.txt.sig", tmp.path / "latest.txt.sig");
  const std::string latest = read_file(tmp.path / "latest.txt");
  if (!signature_ok(latest, read_file(tmp.path / "latest.txt.sig")))
    throw std::runtime_error("The release is not signed by the ffig project, "
                             "nothing was changed");

  // "ffig 1.2.3", then "<sha256>  <archive>" lines.
  std::istringstream lines(latest);
  std::string word, version, hash, name;
  if (!(lines >> word >> version) || word != "ffig")
    throw std::runtime_error("Cannot read the release information");
  if (version_number(version) <= version_number(FFIG_VERSION)) {
    std::cout << "ffig " FFIG_VERSION " is up to date\n";
    return 0;
  }
  check_writable(*inst);
  const Lock lock(*inst);
  const std::string archive = "ffig-" + inst->target + "-x86_64.tar.gz";
  while (lines >> hash >> name && name != archive) {
  }
  if (name != archive)
    throw std::runtime_error("ffig " + version + " is out, but not for " +
                             inst->target);
  const fs::path file = tmp.path / "archive.tar.gz";
  download(archive, file);
  if (sha256(read_file(file)) != hash)
    throw std::runtime_error("The download is damaged, nothing was changed");
  run({"tar", "-xzf", file.string(), "-C", tmp.path.string(),
       "--no-same-owner"});
  setenv("PREFIX", inst->prefix.c_str(), 1);
  setenv("FFIG_QUIET", "1", 1);
  run({"sh", (tmp.path / "ffig/install.sh").string()});
  std::cout << "Updated ffig from " FFIG_VERSION " to " << version << "\n";
  return 0;
} catch (const std::exception &e) {
  std::cerr << "[-] Update failed: " << e.what() << "\n";
  return 1;
}

int self_uninstall(bool settings_too) try {
  const auto inst = find_install();
  if (!inst)
    return not_installed();
  check_writable(*inst);
  std::string left;
  for (const std::string &file : inst->files) {
    std::error_code ec;
    fs::remove(inst->prefix / file, ec);
    if (ec)
      left += "\n    " + (inst->prefix / file).string();
  }
  // The directories that were made for ffig alone.
  for (const char *dir : {"share/ffig", "share/doc/ffig"}) {
    std::error_code ec;
    fs::remove(inst->prefix / dir, ec); // only if empty
  }
  if (!left.empty())
    throw std::runtime_error("these files could not be deleted:" + left);

  const char *home = std::getenv("HOME");
  for (const auto &[var, fallback] :
       {std::pair{"XDG_DATA_HOME", ".local/share"},
        std::pair{"XDG_CONFIG_HOME", ".config"},
        std::pair{"XDG_CACHE_HOME", ".cache"}}) {
    const char *base = std::getenv(var);
    if (!(base && *base == '/') && !(home && *home == '/'))
      continue;
    const fs::path dir =
        (base && *base == '/' ? fs::path(base) : fs::path(home) / fallback) /
        kAppId;
    std::error_code ec;
    if (!fs::exists(dir, ec))
      continue;
    if (settings_too)
      fs::remove_all(dir, ec);
    else
      std::cout << "Settings kept in " << dir.string() << "\n";
  }
  std::cout << "ffig has been removed from " << inst->prefix.string() << "\n";
  return 0;
} catch (const std::exception &e) {
  std::cerr << "[-] Uninstall failed: " << e.what() << "\n";
  return 1;
}
