// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// Watching the target: health checks, resets between crashes (--reset), several
// copies of one target (--copy) and crash triage (--triage).
//
// When requests fail and the target turns out to be down, the jobs in flight
// go into quarantine instead of being blamed or sent again. After the wave
// they are replayed one at a time. The innocent ones get their answer that
// way, and the one that takes the target down again is the culprit.

#include "probe.hpp"
#include <cerrno>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

namespace {

using Clock = std::chrono::steady_clock;

constexpr int kReviveTimeouts = 3; // times --timeout to come back up
constexpr auto kResetTime = std::chrono::minutes(5);
constexpr auto kPoll = std::chrono::milliseconds(50);
constexpr size_t kMaxUnanswered = 64;   // replaying each can take --timeout
constexpr size_t kMaxServerErrors = 10; // investigated per scan
constexpr int kMaxPerStatus = 3;
constexpr size_t kMaxInvestigations = 20;
constexpr size_t kHistory = 256; // jobs before a crash that may have caused it
constexpr int kMaxTests = 400;   // per investigation
constexpr auto kMaxShrinkTime = std::chrono::seconds(120);

// Delta debugging (ddmin): removes ever smaller pieces for as long as
// fails(rest) stays true. Works on anything with iterators.
template <typename List, typename Fn> List shrink(List items, Fn fails) {
  size_t pieces = 2;
  while (!items.empty()) {
    pieces = std::min(pieces, items.size());
    bool smaller = false;
    for (size_t i = 0; i < pieces && !smaller; ++i) {
      const auto from = items.begin() + items.size() * i / pieces;
      const auto to = items.begin() + items.size() * (i + 1) / pieces;
      List rest(items.begin(), from);
      rest.insert(rest.end(), to, items.end());
      if (fails(rest)) {
        items = std::move(rest);
        pieces = std::max<size_t>(pieces - 1, 2);
        smaller = true;
      }
    }
    if (smaller)
      continue;
    if (pieces >= items.size())
      break;
    pieces *= 2;
  }
  return items;
}

std::string python_bytes(std::string_view s) {
  static const char hex[] = "0123456789abcdef";
  std::string out = "b\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += static_cast<char>(c);
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c < 0x20 || c >= 0x7f) {
      out += "\\x";
      out += hex[c >> 4];
      out += hex[c & 15];
    } else {
      out += static_cast<char>(c);
    }
  }
  return out + '"';
}

const char *const kReproducer = R"PY(
import socket
import ssl
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else HOST
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else PORT


def send(data):
    """Sends one request on a new connection, returns the start of the answer."""
    try:
        with socket.create_connection((HOST, PORT), TIMEOUT) as s:
            if TLS:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                s = context.wrap_socket(s, server_hostname=SNI)
            s.sendall(data)
            return s.recv(65536)
    except OSError as e:
        print("   ", e)
        return b""


for number, request in enumerate(REQUESTS, 1):
    print(f"request {number} of {len(REQUESTS)}:", request.split(b"\r\n")[0].decode("latin-1")[:200])
    answer = send(request)
    print("   ", answer.split(b"\r\n")[0].decode("latin-1") if answer else "no answer")

print("checking whether the target still answers")
print("    yes" if send(HEALTH_CHECK) else "    NO, it is down")
)PY";

} // namespace

struct Fuzzer::RawRequest {
  size_t job = 0;
  std::string path;
  // Positions in the current login's header list, so that cookies stay
  // current when a reset makes a new login necessary.
  std::vector<size_t> headers;
  std::optional<std::string> body; // unset: the body as the scan sends it
};

Fuzzer::RawRequest Fuzzer::raw_request(size_t job) const {
  RawRequest r;
  r.job = job;
  std::vector<std::string_view> words(wordlists_.size());
  render_path(job, words.data(), r.path);
  for (size_t i = 0; i < targets_[0]->auth.load()->headers.size(); ++i)
    r.headers.push_back(i);
  return r;
}

std::string Fuzzer::render(const Target &t, const RawRequest &r) const {
  const Auth &auth = *t.auth.load();
  std::vector<std::string_view> words(wordlists_.size());
  std::string_view prefix;
  resolve_job(r.job, words.data(), prefix);

  std::string out = head_prefix_ + r.path + " HTTP/1.1\r\n" + host_line_ +
                    "Connection: keep-alive\r\n";
  for (size_t i : r.headers) {
    if (i >= auth.headers.size())
      continue;
    expand(auth.headers[i], out, words.data());
    out += "\r\n";
  }
  std::string body;
  if (r.body)
    body = *r.body;
  else
    expand(auth.body, body, words.data());
  if (!body.empty())
    out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  return out + "\r\n" + body;
}

void Fuzzer::fail_scan(const std::string &why) {
  {
    std::lock_guard<std::mutex> lock(crash_mutex_);
    if (failure_.empty())
      failure_ = why;
  }
  notice(why);
  request_stop();
}

Fuzzer::Target *Fuzzer::live_target() {
  for (auto &t : targets_)
    if (!t->dead)
      return t.get();
  return nullptr;
}

bool Fuzzer::answers(Target &t) {
  const std::string path = root_dir_.empty() ? "/" : root_dir_;
  // One lost connection does not make a target dead.
  return get_page(t, path) || get_page(t, path);
}

void Fuzzer::run_reset(const Target &t) {
  std::vector<std::string> vars = {"FFIG_HOST=" + t.host, "FFIG_PORT=" + t.port};
  std::vector<char *> env;
  for (char **e = environ; *e; ++e)
    env.push_back(*e);
  for (std::string &v : vars)
    env.push_back(v.data());
  env.push_back(nullptr);
  const char *const argv[] = {"sh", "-c", config_.reset_command.c_str(),
                              nullptr};

  const pid_t pid = fork();
  if (pid == 0) {
    // Only async-signal-safe calls from here on. A server started by the
    // command must not inherit the scan's sockets or its output.
    const int null = open("/dev/null", O_RDWR);
    for (int fd = 0; fd < 3; ++fd)
      dup2(null, fd);
#ifdef __linux__
    close_range(3, ~0U, 0);
#else
    for (int fd = 3; fd < 1024; ++fd)
      close(fd);
#endif
    execve("/bin/sh", const_cast<char *const *>(argv), env.data());
    _exit(127);
  }
  if (pid < 0) {
    notice(std::string("Could not run the reset command: ") + strerror(errno));
    return;
  }
  const auto deadline = Clock::now() + kResetTime;
  int status = 0;
  for (;;) {
    const pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid || (done < 0 && errno != EINTR))
      break;
    if (Clock::now() > deadline || stopping_) {
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      if (!stopping_)
        notice("The reset command took too long and was killed. It has to "
               "return once the target is on its way up.");
      return;
    }
    std::this_thread::sleep_for(kPoll);
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
    notice("The reset command ended with status " +
           std::to_string(WIFEXITED(status) ? WEXITSTATUS(status)
                                            : 128 + WTERMSIG(status)));
}

bool Fuzzer::revive(Target &t) {
  if (!config_.reset_command.empty())
    run_reset(t);
  const auto deadline =
      Clock::now() + kReviveTimeouts * std::chrono::seconds(config_.timeout);
  while (!stopping_) {
    const auto started = Clock::now();
    if (answers(t)) {
      if (logs_in_) {
        try {
          log_in(t); // a restarted server has usually forgotten its sessions
        } catch (const std::exception &e) {
          fail_scan(e.what());
          return false;
        }
      }
      t.answered_at = started;
      t.revived_at = Clock::now();
      std::lock_guard<std::mutex> lock(crash_mutex_);
      ++resets_;
      return true;
    }
    if (Clock::now() > deadline)
      break;
    std::this_thread::sleep_for(kPoll);
  }
  if (stopping_)
    return false;
  t.dead = true;
  if (live_target())
    notice(t.name() + " did not come back, going on without it");
  else
    fail_scan("The target went down and did not come back");
  return false;
}

Fuzzer::Health Fuzzer::check_target(Target &t, const std::vector<size_t> &jobs) {
  const auto failed_at = Clock::now();
  std::lock_guard<std::mutex> lock(t.mutex);
  Health health = Health::Dead;
  if (!t.dead) {
    if (t.revived_at >= failed_at) {
      health = Health::Revived; // failed in the crash that was just handled
    } else if (t.answered_at >= failed_at) {
      return Health::Alive;
    } else {
      const auto started = Clock::now();
      if (answers(t)) {
        t.answered_at = started;
        return Health::Alive;
      }
      ++t.crashes;
      notice(t.name() + " stopped answering");
      health = revive(t) ? Health::Revived : Health::Dead;
    }
  }
  quarantine(jobs);
  return health;
}

void Fuzzer::quarantine(const std::vector<size_t> &jobs) {
  std::lock_guard<std::mutex> lock(crash_mutex_);
  quarantine_.insert(quarantine_.end(), jobs.begin(), jobs.end());
}

void Fuzzer::note_dropped(size_t job) {
  if (watching_) {
    std::lock_guard<std::mutex> lock(crash_mutex_);
    if (unanswered_.size() < kMaxUnanswered) {
      unanswered_.push_back(job); // gets one more chance on its own
      return;
    }
  }
  dropped_.fetch_add(1, std::memory_order_relaxed);
}

void Fuzzer::note_server_error(size_t job, int status) {
  std::lock_guard<std::mutex> lock(crash_mutex_);
  const auto same =
      std::count_if(server_errors_.begin(), server_errors_.end(),
                    [status](const auto &e) { return e.second == status; });
  if (server_errors_.size() < kMaxServerErrors && same < kMaxPerStatus)
    server_errors_.emplace_back(job, status);
}

bool Fuzzer::replay(Target &t, size_t job) {
  RawRequest r = raw_request(job);
  int redirects = 0;
  for (int new_sessions = 0;;) {
    const unsigned login = t.auth.load()->login;
    ProbeConnection conn(*this, t, false);
    std::optional<ProbeResult> res;
    if (conn.open())
      res = conn.request(render(t, r));
    if (!res)
      return false;
    if (login > 0 && new_sessions < 3 &&
        looks_logged_out(res->status, res->location) &&
        session_lost(t, login)) {
      ++new_sessions;
      r = raw_request(job);
      continue;
    }
    const int s = res->status;
    if (config_.follow_redirects && !res->location.empty() &&
        (s == 301 || s == 302 || s == 307 || s == 308) && redirects < 5) {
      ++redirects;
      r.path = resolve_location(r.path, res->location);
      continue;
    }
    register_hit(r.path, s, res->size, job);
    return true;
  }
}

void Fuzzer::settle_wave() {
  std::vector<size_t> jobs, unanswered;
  std::vector<std::pair<size_t, int>> errors;
  {
    std::lock_guard<std::mutex> lock(crash_mutex_);
    jobs.swap(quarantine_);
    unanswered.swap(unanswered_);
  }
  const bool crashed = !jobs.empty();
  const bool triage = !config_.triage_dir.empty();
  std::sort(jobs.begin(), jobs.end());
  const size_t first = crashed ? jobs.front() : 0;
  const size_t last = crashed ? jobs.back() : 0;
  jobs.insert(jobs.end(), unanswered.begin(), unanswered.end());

  if (!jobs.empty() && !stopping_)
    notice("Sending " + std::to_string(jobs.size()) +
           " requests again, one at a time");
  bool found = false;
  std::vector<size_t> since_reset;
  for (size_t i = 0; i < jobs.size(); ++i) {
    Target *t = live_target();
    if (stopping_ || !t) {
      dropped_ += jobs.size() - i;
      return;
    }
    since_reset.push_back(jobs[i]);
    if (replay(*t, jobs[i]))
      continue;
    ++dropped_;
    if (stopping_)
      continue;
    const bool down = !answers(*t);
    if (down) {
      found = true;
      ++t->crashes;
      if (!revive(*t))
        continue;
    }
    // Everything since the last reset may have had a part in a crash.
    std::vector<RawRequest> requests;
    for (size_t job : down ? since_reset : std::vector<size_t>{jobs[i]})
      requests.push_back(raw_request(job));
    investigate(*t, down ? CrashKind::Down : CrashKind::NoAnswer, 0,
                std::move(requests));
    if (down)
      since_reset.clear();
  }

  Target *t = live_target();
  if (!triage || stopping_ || !t)
    return;
  if (crashed && !found) {
    // No request does it alone, so look at what was sent before the crash.
    std::vector<RawRequest> requests;
    for (size_t job = first - std::min(first, kHistory); job <= last; ++job)
      requests.push_back(raw_request(job));
    investigate(*t, CrashKind::Down, 0, std::move(requests));
  }
  {
    std::lock_guard<std::mutex> lock(crash_mutex_);
    errors.swap(server_errors_);
  }
  for (const auto &[job, status] : errors) {
    t = live_target();
    if (stopping_ || !t)
      return;
    investigate(*t, CrashKind::ServerError, status, {raw_request(job)});
  }
}

void Fuzzer::investigate(Target &t, CrashKind kind, int status,
                         std::vector<RawRequest> requests) {
  const double when = seconds();
  // The label of the last request: the one that was running, or the only one.
  std::string path = requests.back().path;
  if (!label_keywords_.empty())
    path = label_hit(path, requests.back().job);
  std::string what = kind == CrashKind::Down       ? "The target went down"
                     : kind == CrashKind::NoAnswer ? "No answer"
                                                   : "Server error " +
                                                         std::to_string(status);
  if (config_.triage_dir.empty() || findings_.size() >= kMaxInvestigations) {
    add_finding({what, path, "", when});
    return;
  }

  int tests = 0;
  bool dirty = false; // the target may remember earlier requests
  auto deadline = Clock::now() + kMaxShrinkTime;
  // Sends the requests in order and tells whether the same thing happens.
  auto fails = [&](const std::vector<RawRequest> &list) {
    if (list.empty() || stopping_ || t.dead || ++tests > kMaxTests ||
        Clock::now() > deadline)
      return false;
    if (list.size() > 1 && dirty && !config_.reset_command.empty() &&
        !revive(t))
      return false;
    dirty = true;
    std::optional<ProbeResult> res;
    for (const RawRequest &r : list) {
      ProbeConnection conn(*this, t, false);
      res.reset();
      if (conn.open())
        res = conn.request(render(t, r));
    }
    const bool down = (kind == CrashKind::Down || !res) && !answers(t);
    if (down) {
      revive(t);
      dirty = false;
    }
    switch (kind) {
    case CrashKind::Down:
      return down;
    case CrashKind::NoAnswer:
      return !res && !down;
    case CrashKind::ServerError:
      return res && res->status == status;
    }
    return false;
  };

  bool reproduced = false;
  if (requests.size() > 1 && fails({requests.back()})) {
    requests.erase(requests.begin(), requests.end() - 1);
    reproduced = true;
  } else {
    reproduced = fails(requests);
    if (reproduced && requests.size() > 1)
      requests = shrink(std::move(requests), fails);
  }

  if (reproduced) {
    const std::vector<RawRequest> original = requests;
    for (size_t i = 0; i < requests.size(); ++i) {
      // Tries one part of request i with another value.
      auto part = [&](auto member, auto value) {
        auto fails_with = [&](const decltype(value) &v) {
          auto list = requests;
          list[i].*member = v;
          return fails(list);
        };
        requests[i].*member = shrink(std::move(value), fails_with);
      };
      part(&RawRequest::headers, requests[i].headers);

      std::string body;
      std::vector<std::string_view> words(wordlists_.size());
      std::string_view prefix;
      resolve_job(requests[i].job, words.data(), prefix);
      expand(t.auth.load()->body, body, words.data());
      if (!body.empty()) {
        body = shrink(std::move(body), [&](const std::string &b) {
          auto list = requests;
          list[i].body = b;
          return fails(list);
        });
        requests[i].body = body;
      }
      const std::string rest = requests[i].path.substr(1);
      requests[i].path =
          "/" + shrink(rest, [&](const std::string &p) {
            auto list = requests;
            list[i].path = "/" + p;
            return fails(list);
          });
    }
    // A target that keeps state although it was reset can fool the shrinking.
    if (!config_.reset_command.empty() && !t.dead)
      revive(t);
    dirty = false;
    tests = 0;
    deadline = Clock::time_point::max();
    if (!fails(requests))
      requests = original;
    if (requests.size() > 1)
      what += " after " + std::to_string(requests.size()) + " requests";
    path = requests.back().path == path || !label_keywords_.empty()
               ? path
               : path + ", shortest form " + requests.back().path;

    // Several words often run into the same bug.
    const std::string key = what + render(t, requests.back());
    auto known = reproducers_.find(key);
    if (known != reproducers_.end()) {
      if (kind != CrashKind::ServerError)
        add_finding({what, path, known->second, when});
      return;
    }
    const std::string file = write_reproducer(t, what, requests, true);
    reproducers_.emplace(key, file);
    add_finding({what, path, file, when});
    return;
  }
  what += ", could not be repeated";
  add_finding({what, path, write_reproducer(t, what, requests, false), when});
}

void Fuzzer::add_finding(Finding f) {
  const std::string msg = f.what + ": " + f.path +
                          (f.file.empty() ? "" : " (" + f.file + ")");
  if (config_.live_mode) {
    std::lock_guard<std::mutex> lock(print_mutex);
    live_buf_ += "{\"t\":\"crash\",\"msg\":\"";
    Trie::json_escape(msg, live_buf_);
    live_buf_ += "\"}\n";
  } else {
    std::cout << "[!] " << msg << "\n";
  }
  findings_.push_back(std::move(f));
}

std::string Fuzzer::write_reproducer(const Target &t, const std::string &what,
                                     const std::vector<RawRequest> &requests,
                                     bool reproduced) {
  // Numbers go on from earlier scans, nothing is overwritten.
  int fd = -1;
  std::string file;
  for (int n = 1; fd < 0 && n < 100000; ++n) {
    char name[32];
    snprintf(name, sizeof(name), "crash-%03d.py", n);
    file = (std::filesystem::path(config_.triage_dir) / name).string();
    // Private, because the requests can hold cookies.
    fd = open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    if (fd < 0 && errno != EEXIST)
      break;
  }
  if (fd < 0) {
    notice("Could not write to " + config_.triage_dir + ": " + strerror(errno));
    return "";
  }

  char date[32];
  const std::time_t now = std::time(nullptr);
  std::strftime(date, sizeof(date), "%Y-%m-%d %H:%M", std::localtime(&now));
  std::string out = "#!/usr/bin/env python3\n# " + what + ". Found by ffig on " +
                    date + ".\n";
  if (!reproduced)
    out += "# Sending these requests one after another did not cause it again. "
           "They are\n# what ffig sent around that time.\n";
  if (t.auth.load()->login > 0)
    out += "# The requests carry the scan's session. Put in a new one if it has "
           "expired.\n";
  out += "#\n# Usage: python3 " +
         std::filesystem::path(file).filename().string() +
         " [host] [port]\n# Only run this against systems you may test.\n\n";
  out += "HOST = " + python_bytes(t.host) + ".decode()\nPORT = " +
         std::to_string(t.endpoints.begin()->endpoint().port()) +
         "\nTLS = " + (config_.is_https ? "True" : "False") + "\nSNI = " +
         (sni_host_.empty() ? "None" : python_bytes(sni_host_) + ".decode()") +
         "\nTIMEOUT = " + std::to_string(config_.timeout) + "\nREQUESTS = [\n";
  for (const RawRequest &r : requests)
    out += "    " + python_bytes(render(t, r)) + ",\n";
  out += "]\nHEALTH_CHECK = " +
         python_bytes("GET " + (root_dir_.empty() ? "/" : root_dir_) +
                      " HTTP/1.1\r\nHost: " + t.name() +
                      "\r\nConnection: close\r\n\r\n") +
         "\n" + kReproducer;

  size_t done = 0;
  while (done < out.size()) {
    const ssize_t n = write(fd, out.data() + done, out.size() - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      notice("Could not write " + file + ": " + strerror(errno));
      break;
    }
    done += static_cast<size_t>(n);
  }
  close(fd);
  return file;
}
