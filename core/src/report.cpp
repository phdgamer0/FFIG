// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// The audit report (--report): one HTML file without scripts or outside
// resources that says what was tested, for how long, and what came of it.

#include "fuzzer.hpp"
#include <ctime>

namespace {

std::string html(std::string_view s) {
  std::string out;
  for (char c : s) {
    switch (c) {
    case '&': out += "&amp;"; break;
    case '<': out += "&lt;"; break;
    case '>': out += "&gt;"; break;
    case '"': out += "&quot;"; break;
    default: out += c;
    }
  }
  return out;
}

std::string wall_time(std::chrono::system_clock::time_point t) {
  const std::time_t s = std::chrono::system_clock::to_time_t(t);
  char buf[64];
  std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S %z", std::localtime(&s));
  return buf;
}

std::string duration(double s) {
  char buf[64];
  if (s < 60)
    snprintf(buf, sizeof(buf), "%.1f s", s);
  else
    snprintf(buf, sizeof(buf), "%d h %d min %d s", static_cast<int>(s) / 3600,
             static_cast<int>(s) / 60 % 60, static_cast<int>(s) % 60);
  return buf;
}

const char *const kStyle = R"(<style>
:root{color-scheme:light dark}
body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}
table{border-collapse:collapse;width:100%}
td,th{padding:.25rem .75rem .25rem 0;text-align:left;vertical-align:top;border-bottom:1px solid #8884}
td{overflow-wrap:anywhere}.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
code{font-family:ui-monospace,monospace;font-size:.9em}.bad{color:#c33}
</style>
)";

} // namespace

void Fuzzer::write_report() {
  if (config_.report_file.empty())
    return;
  std::ofstream out(config_.report_file, std::ios::binary);
  const double took = seconds();
  size_t answered = 0;
  for (const auto &n : status_counts_)
    answered += n;

  auto row = [&](std::string_view name, const std::string &value) {
    out << "<tr><th>" << html(name) << "</th><td>" << html(value)
        << "</td></tr>\n";
  };
  // Fixed headers and bodies can be credentials; what is fuzzed can't.
  auto shown = [&](const std::string &text, const std::string &rest) {
    return compile_template(text).segs.size() > 1 ? text : rest;
  };

  out << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<title>ffig report: "
      << html(config_.url) << "</title>\n"
      << kStyle << "</head><body>\n<h1>Scan of <code>" << html(config_.url)
      << "</code></h1>\n<p>";
  if (!failure_.empty())
    out << "<strong class=\"bad\">Incomplete.</strong> " << html(failure_);
  else if (stopping_)
    out << "<strong class=\"bad\">Incomplete.</strong> The scan was stopped "
           "before the end.";
  else if (dropped_ > 0)
    out << "<strong class=\"bad\">Not every request was answered.</strong> "
        << dropped_ << " were given up on, so results may be missing.";
  else
    out << "The scan ran to the end and every request was answered.";
  out << "</p>\n<h2>Summary</h2>\n<table>\n";
  row("Started", wall_time(started_at_));
  row("Duration", duration(took));
  row("Requests answered", std::to_string(answered));
  row("Requests given up on", std::to_string(dropped_));
  row("Average rate",
      std::to_string(static_cast<size_t>(took > 0 ? answered / took : 0)) +
          " per second");
  row("Results", std::to_string(hit_count_));
  if (watching_) {
    row("Crashes and errors", std::to_string(findings_.size()));
    row("Target restarts", std::to_string(resets_));
  }

  out << "</table>\n<h2>What was tested</h2>\n<table>\n";
  row("Request", config_.method + " " + config_.url);
  for (const auto &t : targets_)
    row(t == targets_.front() ? "Target" : "Copy",
        t->name() + (t->crashes ? ", went down " + std::to_string(t->crashes) +
                                      " times"
                                : "") +
            (t->dead ? ", did not come back" : ""));
  for (const auto &hdr : config_.headers)
    row("Header", shown(hdr, hdr.substr(0, hdr.find(':')) + ": (not shown)"));
  if (!config_.post_data.empty())
    row("Body", shown(config_.post_data,
                      std::to_string(config_.post_data.size()) +
                          " bytes (not shown)"));
  for (size_t i = 0; i < wordlists_.size(); ++i)
    row("Wordlist " + wordlists_[i].keyword,
        config_.wordlists[i].path + ", " + std::to_string(wordlists_[i].size()) +
            " words");
  if (wordlists_.size() > 1)
    row("Combination", config_.mode);
  if (!config_.mutator.empty())
    row("Words transformed with", config_.mutator);
  if (!config_.login_url.empty())
    row("Login", config_.login_url + " as " + config_.user);
  if (!config_.steps_file.empty())
    row("Steps before the scan", config_.steps_file);
  row("Protocol", config_.http2 ? "HTTP/2" : "HTTP/1.1");
  row("Connections", std::to_string(config_.threads));
  if (config_.pipeline > 1)
    row("Requests at once per connection", std::to_string(config_.pipeline));
  row("Timeout", std::to_string(config_.timeout) + " s");
  if (!config_.proxy_url.empty())
    row("Proxy", proxy_host_ + ":" + proxy_port_);
  row("Status codes reported", config_.match_codes);
  if (!config_.filter_codes.empty())
    row("Status codes hidden", config_.filter_codes);
  if (!config_.match_sizes.empty())
    row("Sizes reported", config_.match_sizes);
  if (!config_.filter_sizes.empty())
    row("Sizes hidden", config_.filter_sizes);
  row("Not-found pages hidden automatically", config_.auto_filter ? "yes" : "no");
  row("Redirects followed", config_.follow_redirects ? "yes" : "no");
  if (config_.recursion)
    row("Recursion depth", std::to_string(config_.recursion_depth));

  if (path_has_keyword_) {
    out << "</table>\n<h2>Directories scanned</h2>\n<ul>\n";
    for (const auto &dir : scanned_dirs_)
      out << "<li><code>" << html(dir) << "</code></li>\n";
    out << "</ul>\n<table>\n";
  }

  out << "</table>\n<h2>All answers by status</h2>\n<table>\n<tr><th>Status</th>"
         "<th class=\"n\">Answers</th></tr>\n";
  for (size_t s = 0; s < status_counts_.size(); ++s)
    if (status_counts_[s] > 0)
      out << "<tr><td>" << s << "</td><td class=\"n\">" << status_counts_[s]
          << "</td></tr>\n";

  if (!findings_.empty()) {
    out << "</table>\n<h2>Crashes and errors</h2>\n<table>\n<tr><th>What</th>"
           "<th>Request</th><th>Reproducer</th><th class=\"n\">After</th></tr>\n";
    for (const Finding &f : findings_)
      out << "<tr><td>" << html(f.what) << "</td><td><code>" << html(f.path)
          << "</code></td><td><code>" << html(f.file)
          << "</code></td><td class=\"n\">" << duration(f.seconds)
          << "</td></tr>\n";
  }

  out << "</table>\n<h2>Results</h2>\n<table>\n<tr><th>Status</th><th>Path</th>"
         "<th class=\"n\">Size</th></tr>\n";
  results_trie.each_hit([&](const std::string &path, int status, size_t size) {
    out << "<tr><td>" << status << "</td><td><code>" << html(path)
        << "</code></td><td class=\"n\">" << size << "</td></tr>\n";
  });
  out << "</table>\n";

  if (!notes_.empty()) {
    out << "<h2>Messages</h2>\n<ul>\n";
    for (const auto &note : notes_)
      out << "<li>" << html(note) << "</li>\n";
    out << "</ul>\n";
  }
  out << "</body></html>\n";
  out.close();
  if (!out)
    std::cerr << "[!] Could not write " << config_.report_file << "\n";
}
