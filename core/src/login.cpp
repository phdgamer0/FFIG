// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
// Logging in before a scan, and again when the session ends during it.
//
// --login URL reads a login form off the page, fills it in and submits it.
// --steps FILE sends requests from a file. Cookies are kept like a browser
// keeps them. Values found in responses (form fields, <meta> tags, JSON
// strings) can be used as {{name}} in later steps and in the scan's own
// headers and body.

#include "probe.hpp"
#include <algorithm>
#include <fstream>
#include <iterator>

namespace {

bool same_name(std::string_view a, std::string_view b) {
  return a.size() == b.size() && strncasecmp(a.data(), b.data(), a.size()) == 0;
}

std::string_view trim(std::string_view s) {
  const size_t start = s.find_first_not_of(" \t\r\n");
  if (start == std::string_view::npos)
    return {};
  return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}

std::string unescape_html(std::string_view s) {
  static const std::pair<std::string_view, char> names[] = {
      {"&amp;", '&'},  {"&quot;", '"'}, {"&lt;", '<'},   {"&gt;", '>'},
      {"&#39;", '\''}, {"&#x27;", '\''}, {"&apos;", '\''}, {"&#x2F;", '/'},
      {"&#47;", '/'},  {"&#43;", '+'},  {"&#x2B;", '+'}, {"&#61;", '='}};
  std::string out;
  while (!s.empty()) {
    size_t skip = 1;
    char c = s[0];
    for (const auto &[name, value] : names) {
      if (c == '&' && same_name(s.substr(0, name.size()), name)) {
        c = value;
        skip = name.size();
        break;
      }
    }
    out += c;
    s.remove_prefix(skip);
  }
  return out;
}

struct Tag {
  std::string name; // lower case, "/form" for a closing tag
  std::map<std::string, std::string> attrs;
  std::string attr(const std::string &key) const {
    auto it = attrs.find(key);
    return it == attrs.end() ? "" : it->second;
  }
};

std::string lower(std::string_view s) {
  std::string out(s);
  for (char &c : out)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

// Calls fn(tag) for every tag. Forgiving: a page that is not valid HTML gives
// odd tags, never an error.
template <typename Fn> void each_tag(std::string_view html, Fn fn) {
  static constexpr std::string_view space = " \t\r\n/";
  size_t pos = 0;
  while ((pos = html.find('<', pos)) != std::string_view::npos) {
    ++pos;
    if (html.substr(pos, 3) == "!--") {
      pos = html.find("-->", pos);
      if (pos == std::string_view::npos)
        return;
      continue;
    }
    size_t end = html.find_first_of(" \t\r\n>", pos);
    if (end == std::string_view::npos)
      return;
    Tag tag;
    tag.name = lower(html.substr(pos, end - pos));
    pos = end;
    for (;;) {
      pos = html.find_first_not_of(space, pos);
      if (pos == std::string_view::npos)
        return;
      if (html[pos] == '>')
        break;
      end = html.find_first_of(" \t\r\n=>", pos + 1);
      if (end == std::string_view::npos)
        return;
      const std::string key = lower(html.substr(pos, end - pos));
      pos = html.find_first_not_of(" \t\r\n", end);
      if (pos == std::string_view::npos)
        return;
      std::string value;
      if (html[pos] == '=') {
        pos = html.find_first_not_of(" \t\r\n", pos + 1);
        if (pos == std::string_view::npos)
          return;
        const char quote = html[pos];
        if (quote == '"' || quote == '\'') {
          end = html.find(quote, ++pos);
        } else {
          end = html.find_first_of(" \t\r\n>", pos);
        }
        if (end == std::string_view::npos)
          return;
        value = unescape_html(html.substr(pos, end - pos));
        pos = end + (quote == '"' || quote == '\'');
      }
      tag.attrs.emplace(key, value);
    }
    fn(tag);
  }
}

bool has_password_field(const std::string &html) {
  bool found = false;
  each_tag(html, [&](const Tag &t) {
    found |= t.name == "input" && lower(t.attr("type")) == "password";
  });
  return found;
}

struct Form {
  std::string action;
  std::string method;
  std::vector<std::pair<std::string, std::string>> fields;
  bool password = false;
};

// The first form with a password field, filled in.
std::optional<Form> find_login_form(const std::string &html,
                                    const std::string &user,
                                    const std::string &password) {
  std::optional<Form> found;
  Form form;
  size_t user_field = SIZE_MAX;
  bool button = false;
  each_tag(html, [&](const Tag &t) {
    if (found)
      return;
    if (t.name == "form") {
      form = {t.attr("action"), lower(t.attr("method")), {}, false};
      user_field = SIZE_MAX;
      button = false;
    } else if (t.name == "/form") {
      if (form.password)
        found = form;
    } else if (t.name == "input" || t.name == "button") {
      const std::string name = t.attr("name");
      std::string type = lower(t.attr("type"));
      if (type.empty())
        type = t.name == "input" ? "text" : "submit";
      if (type == "password" && !form.password) {
        form.password = true;
        if (user_field != SIZE_MAX)
          form.fields[user_field].second = user;
        if (!name.empty())
          form.fields.emplace_back(name, password);
        return;
      }
      if (name.empty() || type == "image" || type == "reset" ||
          (t.name == "button" && type != "submit"))
        return;
      if ((type == "checkbox" || type == "radio") && !t.attrs.count("checked"))
        return;
      if (type == "submit" && std::exchange(button, true))
        return; // a browser sends the button that was pressed only
      if (!form.password &&
          (type == "text" || type == "email" || type == "tel"))
        user_field = form.fields.size();
      form.fields.emplace_back(name, t.attr("value"));
    }
  });
  return found;
}

std::string form_encode(std::string_view s) {
  static const char hex[] = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '*') {
      out += static_cast<char>(c);
    } else if (c == ' ') {
      out += '+';
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}

void append_utf8(std::string &out, unsigned c) {
  if (c < 0x80) {
    out += static_cast<char>(c);
    return;
  }
  if (c < 0x800) {
    out += static_cast<char>(0xc0 | c >> 6);
  } else {
    if (c < 0x10000) {
      out += static_cast<char>(0xe0 | c >> 12);
    } else {
      out += static_cast<char>(0xf0 | c >> 18);
      out += static_cast<char>(0x80 | (c >> 12 & 63));
    }
    out += static_cast<char>(0x80 | (c >> 6 & 63));
  }
  out += static_cast<char>(0x80 | (c & 63));
}

// Reads "key": "string" and "key": 123 pairs at any depth of a JSON text.
template <typename Values> void learn_json(std::string_view s, Values &values) {
  size_t pos = 0;
  // The four digits of a \uXXXX whose backslash is at `at`.
  auto unicode_at = [&](size_t at) -> std::optional<unsigned> {
    unsigned c = 0;
    if (at + 6 > s.size() || s[at] != '\\' || s[at + 1] != 'u' ||
        std::from_chars(s.data() + at + 2, s.data() + at + 6, c, 16).ptr !=
            s.data() + at + 6)
      return std::nullopt;
    return c;
  };
  auto string_at = [&](std::string &out) {
    for (++pos; pos < s.size() && s[pos] != '"'; ++pos) {
      if (s[pos] != '\\' || pos + 1 >= s.size()) {
        out += s[pos];
      } else if (auto c = unicode_at(pos)) {
        pos += 5;
        const auto low = unicode_at(pos + 1);
        if (*c >= 0xd800 && *c < 0xdc00 && low && *low >= 0xdc00 &&
            *low < 0xe000) {
          c = 0x10000 + ((*c - 0xd800) << 10) + (*low - 0xdc00);
          pos += 6;
        }
        append_utf8(out, *c);
      } else {
        static constexpr std::string_view escapes = "bfnrt";
        const size_t i = escapes.find(s[++pos]);
        out += i == std::string_view::npos ? s[pos] : "\b\f\n\r\t"[i];
      }
    }
    ++pos;
  };
  while ((pos = s.find('"', pos)) != std::string_view::npos) {
    std::string key, value;
    string_at(key);
    const size_t colon = s.find_first_not_of(" \t\r\n", pos);
    if (colon == std::string_view::npos || s[colon] != ':')
      continue;
    pos = s.find_first_not_of(" \t\r\n", colon + 1);
    if (pos == std::string_view::npos)
      return;
    if (s[pos] == '"') {
      string_at(value);
    } else {
      const size_t end = std::min(s.find_first_not_of("-0123456789.", pos), s.size());
      value = s.substr(pos, end - pos);
      pos = end;
    }
    if (!value.empty())
      values.insert_or_assign(key, value);
  }
}

std::string json_encode(std::string_view s) {
  std::string out;
  Trie::json_escape(s, out);
  return out;
}

using Encode = std::string (*)(std::string_view);

// How a value has to be written in a body that is sent with these headers.
Encode body_encoding(const std::vector<std::string> &headers) {
  for (const std::string &hdr : headers) {
    if (!has_prefix(hdr, "Content-Type:"))
      continue;
    const std::string type = lower(hdr);
    if (type.find("json") != std::string::npos)
      return json_encode;
    if (type.find("x-www-form-urlencoded") != std::string::npos)
      return form_encode;
  }
  return nullptr;
}

// Replaces {{name}}. Throws if a name is unknown. The values come from the
// target, so without an encoding they must not be able to end a line.
template <typename Values>
std::string fill_in(std::string_view text, const Values &values,
                    Encode encode = nullptr) {
  std::string out;
  for (;;) {
    const size_t open = text.find("{{");
    const size_t close = open == std::string_view::npos
                             ? std::string_view::npos
                             : text.find("}}", open);
    if (close == std::string_view::npos)
      return out.append(text);
    const std::string_view name = trim(text.substr(open + 2, close - open - 2));
    const auto it = values.find(name);
    if (it == values.end())
      throw std::runtime_error("No response contained a value for {{" +
                               std::string(name) + "}}");
    out.append(text, 0, open);
    if (encode)
      out += encode(it->second);
    else
      std::copy_if(it->second.begin(), it->second.end(),
                   std::back_inserter(out),
                   [](char c) { return c != '\r' && c != '\n' && c != '\0'; });
    text.remove_prefix(close + 2);
  }
}

struct Step {
  std::string method;
  std::string path;
  std::vector<std::string> headers;
  std::string body;
};

// Requests written the way they look on the wire, separated by lines that
// start with ###.
std::vector<Step> read_steps(const std::string &file) {
  std::ifstream in(file, std::ios::binary);
  if (!in)
    throw std::runtime_error("Failed to open steps: " + file);
  std::vector<Step> steps;
  enum { Start, Headers, Body } part = Start;
  std::string line;
  while (std::getline(in, line)) {
    if (line.starts_with("###")) {
      part = Start;
      continue;
    }
    if (part == Body) {
      steps.back().body += line + "\n";
      continue;
    }
    const std::string text(trim(line));
    if (part == Start) {
      if (text.empty())
        continue;
      const size_t a = text.find(' ');
      const size_t b = std::min(text.find(" HTTP/", a), text.size());
      if (a == std::string::npos || text.substr(a + 1, 1) != "/")
        throw std::runtime_error(file + ": expected \"METHOD /path\", got \"" +
                                 text + "\"");
      steps.push_back({text.substr(0, a), text.substr(a + 1, b - a - 1), {}, ""});
      part = Headers;
    } else if (text.empty()) {
      part = Body;
    } else {
      steps.back().headers.push_back(text);
    }
  }
  if (steps.empty())
    throw std::runtime_error("No requests in " + file);
  for (Step &s : steps) // the end of the file or a ### ends the last line
    while (s.body.ends_with('\n') || s.body.ends_with('\r'))
      s.body.pop_back();
  return steps;
}

std::string cookie_line(const std::string &own, const auto &cookies) {
  std::string out = own;
  for (const auto &[name, value] : cookies)
    out += (out.empty() ? "" : "; ") + name + "=" + value;
  return out;
}

std::string without_query(std::string_view path) {
  return std::string(path.substr(0, path.find('?')));
}

} // namespace

std::unique_ptr<Fuzzer::Auth>
Fuzzer::make_auth(const Values &cookies, const Values &values) const {
  // Values go in after the keywords are found, so a token that happens to
  // contain FUZZ stays as it is.
  auto compile = [&](const std::string &text, Encode encode = nullptr) {
    Template t = compile_template(text);
    if (logs_in_ && !values.empty())
      for (auto &seg : t.segs)
        seg.lit = fill_in(seg.lit, values, encode);
    return t;
  };
  auto auth = std::make_unique<Auth>();
  bool own_cookie = false;
  for (const auto &hdr : config_.headers) {
    Template t = compile(hdr);
    if (!cookies.empty() && has_prefix(hdr, "Cookie:")) {
      t.segs.back().lit += cookie_line("; ", cookies).erase(0, 2);
      own_cookie = true;
    }
    auth->headers.push_back(std::move(t));
  }
  if (!cookies.empty() && !own_cookie)
    auth->headers.push_back(
        Template{{{"Cookie: " + cookie_line("", cookies), -1}}});
  auth->body = compile(config_.post_data, body_encoding(config_.headers));

  auth->tail = compile_template(" HTTP/1.1\r\n" + host_line_ +
                                "Connection: keep-alive\r\n");
  auto &tail = auth->tail.segs;
  for (const Template &hdr : auth->headers) {
    tail.back().lit += hdr.segs[0].lit; // a template always ends in text
    tail.back().kw = hdr.segs[0].kw;
    tail.insert(tail.end(), hdr.segs.begin() + 1, hdr.segs.end());
    tail.back().lit += "\r\n";
  }
  return auth;
}

void Fuzzer::log_in(Target &t) {
  Values cookies;
  Values values{{"user", config_.user}, {"password", config_.password}};
  size_t learned = 0;

  // Sends a request with the cookies so far and learns from the answer.
  auto send = [&](const Step &step) {
    std::string req = step.method + " " + head_target_ + step.path +
                      " HTTP/1.1\r\nConnection: close\r\n";
    std::string own_cookies;
    std::string host_line =
        host_line_.empty() ? "Host: " + targets_[0]->name() + "\r\n" : host_line_;
    auto add = [&](const std::string &hdr) {
      if (has_prefix(hdr, "Cookie:"))
        own_cookies = trim(std::string_view(hdr).substr(7));
      else if (has_prefix(hdr, "Host:"))
        host_line = hdr + "\r\n";
      else if (!has_prefix(hdr, "Content-Length:"))
        req += hdr + "\r\n";
    };
    // The scan's own headers belong to every request, unless they are what is
    // being fuzzed or the step brings its own.
    for (const auto &hdr : config_.headers) {
      const std::string_view name = std::string_view(hdr).substr(0, hdr.find(':'));
      const bool replaced =
          std::any_of(step.headers.begin(), step.headers.end(), [&](auto &h) {
            return same_name(std::string_view(h).substr(0, h.find(':')), name);
          });
      if (!replaced && compile_template(hdr).segs.size() == 1 &&
          hdr.find("{{") == std::string::npos)
        add(hdr);
    }
    for (const auto &hdr : step.headers)
      add(hdr);
    const std::string cookie = cookie_line(own_cookies, cookies);
    if (!cookie.empty())
      req += "Cookie: " + cookie + "\r\n";
    if (!step.body.empty() || step.method == "POST")
      req += "Content-Length: " + std::to_string(step.body.size()) + "\r\n";
    req += host_line + "\r\n" + step.body;

    ProbeConnection conn(*this, t, false);
    std::optional<ProbeResult> res;
    if (conn.open())
      res = conn.request(req);
    if (!res)
      throw std::runtime_error("Login: no answer to " + step.method + " " +
                               step.path);

    // shortcut: a cookie's Path and Domain are ignored, add them if a site
    // uses one cookie name in two places.
    for (const std::string &line : res->cookies) {
      const std::string_view pair =
          std::string_view(line).substr(0, line.find(';'));
      const size_t eq = pair.find('=');
      if (eq == std::string_view::npos)
        continue;
      const std::string name(trim(pair.substr(0, eq)));
      const std::string value(trim(pair.substr(eq + 1)));
      if (value.empty() || lower(line).find("max-age=0") != std::string::npos)
        cookies.erase(name);
      else
        values[name] = cookies[name] = value;
    }
    const size_t before = values.size();
    const std::string_view text = trim(res->body);
    if (text.starts_with('{') || text.starts_with('['))
      learn_json(text, values);
    else
      each_tag(text, [&](const Tag &tag) {
        const bool meta = tag.name == "meta";
        const std::string name = tag.attr("name");
        if ((meta || tag.name == "input") && !name.empty() &&
            tag.attrs.count(meta ? "content" : "value"))
          values[name] = tag.attr(meta ? "content" : "value");
      });
    learned += values.size() - before;
    return std::move(*res);
  };

  auto redirects = [](const ProbeResult &r) {
    return r.status >= 300 && r.status < 400 && !r.location.empty();
  };
  auto get = [&](std::string &path) {
    ProbeResult res = send({"GET", path, {}, ""});
    for (int hops = 0; hops < 5 && redirects(res); ++hops) {
      path = resolve_location(path, res.location);
      res = send({"GET", path, {}, ""});
    }
    return res;
  };

  std::optional<SessionCheck> check;
  std::vector<std::string> paths;

  if (!config_.login_url.empty()) {
    std::string path = resolve_location("/", config_.login_url);
    const ProbeResult page = get(path);
    paths = {without_query(resolve_location("/", config_.login_url)),
             without_query(path)};
    auto form = find_login_form(page.body, config_.user, config_.password);
    if (!form)
      throw std::runtime_error("Login: " + path + " answered " +
                               std::to_string(page.status) +
                               " without a login form");
    std::string data;
    for (const auto &[name, value] : form->fields)
      data += (data.empty() ? "" : "&") + form_encode(name) + "=" +
              form_encode(value);
    std::string to = form->action.empty()
                         ? path
                         : resolve_location(path, form->action);
    const std::string origin =
        (config_.is_https ? "https://" : "http://") + targets_[0]->name();
    Step submit{"POST", to,
                {"Content-Type: application/x-www-form-urlencoded",
                 "Origin: " + origin, "Referer: " + origin + path},
                data};
    if (form->method != "post")
      submit = {"GET", without_query(to) + "?" + data, {}, ""};
    ProbeResult res = send(submit);
    if (redirects(res)) {
      to = resolve_location(to, res.location);
      res = get(to);
    }
    if (res.status >= 400 || has_password_field(res.body))
      throw std::runtime_error("Login failed: " + without_query(to) +
                               " answered " + std::to_string(res.status) +
                               (res.status < 400 ? " with a login form again"
                                                 : ""));
    // Most sites send a user who is logged in away from the login page.
    std::string again = path;
    const ProbeResult now = send({"GET", again, {}, ""});
    if (now.status != page.status || !has_password_field(now.body))
      check = {again, now.status, has_password_field(now.body)};
  }

  if (!config_.steps_file.empty()) {
    const std::vector<Step> steps = read_steps(config_.steps_file);
    for (size_t i = 0; i < steps.size(); ++i) {
      Step step = steps[i];
      step.path = fill_in(step.path, values);
      step.body = fill_in(step.body, values, body_encoding(step.headers));
      for (auto &hdr : step.headers)
        hdr = fill_in(hdr, values);
      const ProbeResult res = send(step);
      if (res.status >= 400)
        throw std::runtime_error("Step " + std::to_string(i + 1) + " (" +
                                 steps[i].method + " " + steps[i].path +
                                 ") answered " + std::to_string(res.status));
      if (step.method == "GET" && i + 1 == steps.size())
        check = {step.path, res.status, has_password_field(res.body)};
      if (step.method != "GET")
        paths.push_back(without_query(step.path));
    }
  }

  auto auth = make_auth(cookies, values);
  auth->login = static_cast<unsigned>(t.logins.size());
  t.auth.store(auth.get(), std::memory_order_release);
  t.logins.push_back(std::move(auth));

  std::lock_guard<std::mutex> lock(crash_mutex_);
  if (t.logins.size() == 2 && &t == targets_[0].get()) { // no scan runs yet
    login_paths_ = paths;
    session_check_ = check;
    std::string names;
    for (const auto &[name, value] : cookies)
      names += (names.empty() ? "" : ", ") + name;
    notice("Logged in: " + std::to_string(cookies.size()) + " cookies" +
           (names.empty() ? "" : " (" + names + ")") + ", " +
           std::to_string(learned) + " other values" +
           (check ? "; watching the session with " + check->path
                  : "; cannot tell when the session ends, let the last step "
                    "be a GET for a page that needs it"));
  }
}

std::optional<Fuzzer::ProbeResult> Fuzzer::get_page(const Target &t,
                                                    const std::string &path) {
  std::string req = "GET " + head_target_ + path;
  const std::vector<std::string_view> junk(wordlists_.size(), "x");
  expand(t.auth.load()->tail, req, junk.data());
  ProbeConnection conn(*this, t, false);
  if (!conn.open())
    return std::nullopt;
  return conn.request(req + "\r\n");
}

bool Fuzzer::session_alive(Target &t) {
  const auto res = get_page(t, session_check_->path);
  // No answer says nothing about the session.
  return !res || (res->status == session_check_->status &&
                  has_password_field(res->body) == session_check_->password_field);
}

bool Fuzzer::looks_logged_out(int status, std::string_view location) const {
  if (!session_check_)
    return false;
  if (status < 300 || status >= 400 || location.empty())
    return status == 401 || status == 403;
  const std::string to = without_query(resolve_location("/", location));
  return std::find(login_paths_.begin(), login_paths_.end(), to) !=
         login_paths_.end();
}

bool Fuzzer::session_lost(Target &t, unsigned login) {
  std::lock_guard<std::mutex> lock(t.mutex);
  if (t.auth.load()->login != login)
    return true; // somebody else has logged in again
  if (stopping_ || session_alive(t))
    return false;
  try {
    log_in(t);
    notice("The session had ended, logged in again");
    return true;
  } catch (const std::exception &e) {
    fail_scan(std::string("The session ended and logging in again failed. ") +
              e.what());
    return false;
  }
}

void Fuzzer::hold(Target &t, Doubt doubt,
                  const std::function<void()> &before_check) {
  {
    std::lock_guard<std::mutex> lock(t.doubt_mutex);
    t.doubts.push_back(std::move(doubt));
    if (stopping_ || t.checking || Target::Clock::now() < t.next_check)
      return;
    t.checking = true;
  }
  before_check();
  settle_doubts(t);
}

void Fuzzer::settle_doubts(Target &t) {
  using namespace std::chrono_literals;
  std::vector<Doubt> doubts;
  {
    std::lock_guard<std::mutex> lock(t.doubt_mutex);
    doubts.swap(t.doubts);
  }
  const auto started = Target::Clock::now();
  const unsigned login = t.auth.load()->login;
  const bool ask = std::any_of(doubts.begin(), doubts.end(),
                               [&](const Doubt &d) { return d.login == login; });
  const bool lost = ask && session_lost(t, login);
  bool failed;
  {
    std::lock_guard<std::mutex> lock(crash_mutex_);
    failed = !failure_.empty();
  }
  for (Doubt &d : doubts) {
    if (failed) {
      ++dropped_; // the session is gone and there is no new one
    } else if (!lost && d.login == login) {
      register_hit(d.path, d.status, d.size, d.job);
    } else {
      std::lock_guard<std::mutex> lock(crash_mutex_);
      again_.push_back(std::move(d));
    }
  }
  const auto now = Target::Clock::now();
  std::lock_guard<std::mutex> lock(t.doubt_mutex);
  t.checking = false;
  // A tenth of one thread's time at most.
  t.next_check =
      ask && !lost
          ? now + std::clamp<Target::Clock::duration>(10 * (now - started),
                                                      100ms, 2s)
          : now;
}

void Fuzzer::repeat_lost() {
  auto settle = [&] {
    for (auto &t : targets_)
      if (!t->doubts.empty())
        settle_doubts(*t);
    return std::exchange(again_, {});
  };
  std::vector<Doubt> again = settle();
  for (size_t before = SIZE_MAX; !again.empty() && again.size() < before;) {
    if (stopping_)
      break;
    before = again.size();
    repeat_.clear();
    for (const Doubt &d : again)
      repeat_.push_back(d.job);
    repeat_index_ = 0;
    run_wave();
    again = settle();
  }
  // A request that ends the session itself, such as a logout, never gets
  // further than that, and takes others with it. So send them one by one.
  for (Doubt &d : again) {
    for (int tries = 0; tries < 3 && !stopping_; ++tries) {
      repeat_ = {d.job};
      repeat_index_ = 0;
      run_wave();
      std::vector<Doubt> left = settle();
      if (left.empty()) {
        d.job = kNoJob;
        break;
      }
      d = std::move(left.front());
    }
    if (d.job == kNoJob)
      continue;
    if (stopping_)
      ++dropped_;
    else
      register_hit(d.path, d.status, d.size, d.job);
  }
  repeat_.clear();
}
