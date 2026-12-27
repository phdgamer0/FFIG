// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#include "fuzzer.hpp"
#include "h2_session.hpp"
#include "probe.hpp"
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <type_traits>

// Bytes that would break the request line or never reach the server. All else,
// '%' included, goes out as written: odd URLs are what a fuzzer is for.
static bool needs_encoding(unsigned char c) {
  return c <= 0x20 || c >= 0x7f || c == '#';
}

static void encode_path(std::string &path) {
  if (std::none_of(path.begin(), path.end(), needs_encoding))
    return;
  static const char hex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(path.size() + 16);
  for (unsigned char c : path) {
    if (needs_encoding(c)) {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    } else {
      out += static_cast<char>(c);
    }
  }
  path.swap(out);
}

void split_host_port(std::string_view s, std::string &host, std::string &port) {
  size_t colon;
  if (s.starts_with('[')) {
    size_t close = s.find(']');
    if (close == std::string_view::npos)
      throw std::runtime_error("Missing ] in address: " + std::string(s));
    host = s.substr(1, close - 1);
    colon = close + 1 < s.size() && s[close + 1] == ':'
                ? close + 1
                : std::string_view::npos;
  } else {
    colon = s.find(':');
    host = s.substr(0, colon);
  }
  if (colon != std::string_view::npos)
    port = s.substr(colon + 1);
}

std::string resolve_location(std::string_view base, std::string_view loc) {
  loc = loc.substr(0, loc.find('#'));
  size_t authority = has_prefix(loc, "http://")    ? 7
                     : has_prefix(loc, "https://") ? 8
                     : loc.starts_with("//")       ? 2
                                                   : 0;
  std::string path;
  if (authority > 0) {
    size_t start = loc.find_first_of("/?", authority);
    if (start != std::string_view::npos)
      path = loc.substr(start);
    if (!path.starts_with('/'))
      path.insert(0, "/");
  } else if (loc.starts_with('/')) {
    path = loc;
  } else {
    std::string_view dir = base.substr(0, base.find('?'));
    if (!loc.empty() && loc[0] != '?')
      dir = dir.substr(0, dir.rfind('/') + 1);
    path.append(dir).append(loc);
  }

  // Resolve "." and ".." the way a browser does.
  const size_t query = std::min(path.find('?'), path.size());
  std::string out;
  for (size_t i = 0; i < query;) {
    size_t next = std::min(path.find('/', i + 1), query);
    std::string_view segment(path.data() + i, next - i);
    const bool up = segment == "/..";
    if (up)
      out.resize(out.empty() ? 0 : out.rfind('/'));
    if (!up && segment != "/.")
      out.append(segment);
    else if (next == query)
      out += '/';
    i = next;
  }
  out.append(path, query);
  encode_path(out);
  return out;
}

// One keep-alive connection. Sessions are owned by run_wave() and
// outlive their io_context's run(), so handlers capture a raw `this` (no
// shared_ptr refcount traffic per async operation).
//
// Requests go out in batches of up to `depth_` (--pipeline N; 1 = classic
// request/response). The responses of a batch are read back in order, then
// the next batch is sent. Jobs the server did not answer (it closed the
// connection, or does not support pipelining) are re-sent on a new connection.
template <typename Stream>
class Fuzzer::FuzzSessionImpl final : public Fuzzer::Pausable {
  static constexpr bool kIsTls = !std::is_same_v<Stream, tcp::socket>;

  // How the end of the current response body is determined.
  enum class BodyMode { Length, Chunked, UntilClose };
  enum class Step { Done, NeedMore, Error };

  // A job owned by this session until its response has been handled.
  struct Slot {
    size_t job = 0;
    std::string path; // rendered path; replaced when following a redirect
    int redirects = 0;
    int retries = 0;
    unsigned login = 0;   // login it was sent with
  };

public:
  FuzzSessionImpl(boost::asio::io_context &ioc, Fuzzer *parent, Target &target,
                  Siblings &siblings)
      : ioc_(ioc), timer_(ioc), parent_(parent), target_(target),
        siblings_(siblings),
        words_(parent->wordlists_.size()),
        depth_(static_cast<size_t>(std::max(1, parent->config_.pipeline))) {
    request_buf_.reserve(2048 * depth_);
    slots_.resize(depth_);
    siblings_.push_back(this);
    make_stream();
  }

  FuzzSessionImpl(const FuzzSessionImpl &) = delete;
  FuzzSessionImpl &operator=(const FuzzSessionImpl &) = delete;

  void start() {
    phase_start_ = std::chrono::steady_clock::now();
    body_timed_out_ = false;
    start_timeout_heartbeat();
    boost::asio::async_connect(
        lowest_layer(), target_.endpoints,
        [this](const boost::system::error_code &ec, const tcp::endpoint &) {
          on_connect(ec);
        });
  }

private:
  boost::asio::io_context &ioc_;
  std::optional<Stream> stream_;
  boost::asio::steady_timer timer_;
  Fuzzer *parent_;
  Target &target_;
  Siblings &siblings_;
  std::vector<std::string_view> words_; // scratch: one job's word per list
  std::string_view prefix_;
  static constexpr size_t kMaxHead = 256 * 1024;
  std::vector<char> buffer_ = std::vector<char>(16384); // grows for long heads
  size_t buffer_len_ = 0;

  // slots_[head_, sent_)  : sent, response not yet received (in order)
  // slots_[sent_, count_) : waiting to be sent (retries, followed redirects)
  // Entries past count_ are spare Slots kept for their string capacity.
  std::vector<Slot> slots_;
  size_t head_ = 0;
  size_t sent_ = 0;
  size_t count_ = 0;
  size_t depth_;                 // current pipeline depth, may drop to 1
  size_t responses_on_conn_ = 0; // responses received on this connection

  // State of the response currently being received.
  BodyMode body_mode_ = BodyMode::Length;
  bool draining_ = false;   // headers done, discarding body bytes
  bool resp_close_ = false; // server will close after this response
  int resp_status_ = 0;
  size_t resp_size_ = 0; // header + raw body bytes seen so far
  size_t remaining_ = 0; // BodyMode::Length: body bytes still expected
  bool body_timed_out_ = false; // gave up on the body, headers are usable
  bool done_ = false;           // no jobs left for this connection
  bool paused_ = false;         // closed by pause()
  phr_chunked_decoder decoder_{};
  std::string location_;

  std::string request_buf_;
  std::string body_buf_;
  // Start of the current phase: connecting, waiting for a response head, or
  // reading a body. Each phase gets config_.timeout seconds in total, so a
  // server that trickles bytes can't hold a connection forever.
  std::chrono::steady_clock::time_point phase_start_;

  void make_stream() {
    if constexpr (kIsTls) {
      // A TLS stream can't be reused after its connection dies, so every
      // (re)connect gets a fresh one.
      stream_.emplace(ioc_, *parent_->ssl_ctx_);
      if (!parent_->sni_host_.empty()) {
        SSL_set_tlsext_host_name(stream_->native_handle(),
                                 parent_->sni_host_.c_str());
      }
    } else {
      stream_.emplace(ioc_);
    }
  }

  tcp::socket &lowest_layer() {
    if constexpr (kIsTls) {
      return stream_->next_layer();
    } else {
      return *stream_;
    }
  }

  // Drops the connection. Everything still unanswered goes back to "waiting".
  void reset_connection() {
    boost::system::error_code ignored;
    lowest_layer().close(ignored);
    if constexpr (kIsTls) {
      make_stream();
    }
    compact();
    draining_ = false;
    buffer_len_ = 0;
    responses_on_conn_ = 0;
  }

  // Moves the live slots [head_, count_) to the front.
  void compact() {
    if (head_ > 0) {
      std::rotate(slots_.begin(), slots_.begin() + head_,
                  slots_.begin() + count_);
      count_ -= head_;
      head_ = 0;
    }
    sent_ = 0;
  }

  // Tops the slots up to depth_ with fresh jobs.
  void fill() {
    while (count_ < depth_) {
      size_t idx;
      if (!parent_->get_next_job(idx))
        break;
      if (count_ == slots_.size())
        slots_.emplace_back();
      Slot &slot = slots_[count_++];
      slot.job = idx;
      slot.redirects = 0;
      slot.retries = 0;
      parent_->render_path(idx, words_.data(), slot.path);
    }
  }

  void start_timeout_heartbeat() {
    timer_.expires_after(std::chrono::seconds(1));
    timer_.async_wait([this](const boost::system::error_code &ec) {
      if (ec || done_)
        return;
      auto now = std::chrono::steady_clock::now();
      if (now - phase_start_ >=
          std::chrono::seconds(parent_->config_.timeout)) {
        // Only close: the pending operation then fails and on_read() or
        // handle_error() rebuilds the connection.
        body_timed_out_ = draining_;
        boost::system::error_code ignored;
        lowest_layer().close(ignored);
      } else {
        start_timeout_heartbeat();
      }
    });
  }

  // Closes the connection if no request is under way on it. The operation that
  // is pending then fails, and handle_error() connects again.
  void pause() override {
    if (done_ || paused_ || head_ < sent_ || !lowest_layer().is_open())
      return;
    paused_ = true;
    boost::system::error_code ignored;
    lowest_layer().close(ignored);
  }

  void pause_siblings() {
    for (Pausable *s : siblings_)
      if (s != this)
        s->pause();
  }

  // Asks whether the target itself is down. True if this connection is done
  // with the failure: its jobs are then in quarantine and nobody is blamed.
  bool target_was_down(bool &dead) {
    std::vector<size_t> jobs;
    for (size_t i = head_; i < sent_; ++i)
      jobs.push_back(slots_[i].job);
    boost::system::error_code ignored;
    lowest_layer().close(ignored);
    pause_siblings();
    const Health health = parent_->check_target(target_, jobs);
    if (health == Health::Alive)
      return false;
    head_ = sent_;
    dead = health == Health::Dead;
    if (dead) {
      jobs = parent_->unclaim_jobs();
      for (; head_ < count_; ++head_)
        jobs.push_back(slots_[head_].job);
      parent_->quarantine(jobs);
    }
    return true;
  }

  // Cancelling is not enough: a heartbeat that has already fired would start
  // the next one and keep the scan waiting until the timeout.
  void stop_heartbeat() {
    done_ = true;
    timer_.cancel();
  }

  void handle_error() {
    bool dead = false;
    if (std::exchange(paused_, false)) {
      // Nobody's fault.
    } else if (parent_->watching_ && count_ > head_ && target_was_down(dead)) {
      if (dead) {
        reset_connection();
        stop_heartbeat();
        return;
      }
    } else if (count_ > head_) {
      if (sent_ - head_ > 1 && responses_on_conn_ <= 1) {
        // The connection died right after we pipelined on it: assume the
        // server can't take pipelined requests and stop doing it. Nobody is
        // charged a retry for that.
        depth_ = 1;
      } else {
        // Blame the job whose response (or connection) we were waiting for.
        Slot &front = slots_[head_];
        if (++front.retries > 3) {
          parent_->note_dropped(front.job);
          head_++; // give up on it
        }
      }
    }
    reset_connection();
    timer_.cancel();

    fill();
    if (count_ == 0) {
      stop_heartbeat(); // nothing left to do
      return;
    }
    start();
  }

  void on_connect(const boost::system::error_code &ec) {
    if (ec) {
      handle_error();
      return;
    }
    boost::system::error_code opt_ec;
    lowest_layer().set_option(tcp::no_delay(true), opt_ec);
    lowest_layer().non_blocking(true, opt_ec);
    buffer_len_ = 0;

    if constexpr (kIsTls) {
      if (parent_->connect_request_.empty())
        handshake();
      else
        open_tunnel();
    } else {
      send_batch();
    }
  }

  // Asks the proxy for a raw connection to the target. TLS then runs through
  // it, so the proxy sees neither paths nor headers.
  void open_tunnel() {
    boost::asio::async_write(
        lowest_layer(), boost::asio::buffer(parent_->connect_request_),
        [this](const boost::system::error_code &ec, std::size_t) {
          if (ec) {
            handle_error();
            return;
          }
          request_buf_.clear();
          boost::asio::async_read_until(
              lowest_layer(),
              boost::asio::dynamic_buffer(request_buf_, kMaxTunnelReply),
              "\r\n\r\n",
              [this](const boost::system::error_code &e, std::size_t) {
                if (!e && tunnel_opened(request_buf_)) {
                  handshake();
                  return;
                }
                if (!e)
                  parent_->note_tunnel_refused(request_buf_);
                handle_error();
              });
        });
  }

  void handshake() {
    if constexpr (kIsTls) {
      stream_->async_handshake(boost::asio::ssl::stream_base::client,
                               [this](const boost::system::error_code &e) {
                                 if (e)
                                   handle_error();
                                 else
                                   send_batch();
                               });
    }
  }

  // Sends the next batch. Only called when nothing is in flight.
  void send_batch() {
    compact();
    fill();
    if (count_ == 0) {
      boost::system::error_code ignored_ec;
      (void)lowest_layer().shutdown(tcp::socket::shutdown_both, ignored_ec);
      stop_heartbeat();
      return;
    }

    sent_ = std::min(count_, depth_);
    buffer_len_ = 0; // nothing was in flight, so buffered bytes are stray
    request_buf_.clear();
    const Auth &auth = *target_.auth.load(std::memory_order_acquire);
    for (size_t i = 0; i < sent_; ++i) {
      Slot &slot = slots_[i];
      slot.login = auth.login;
      if (parent_->words_outside_path_)
        parent_->resolve_job(slot.job, words_.data(), prefix_);
      request_buf_.append(parent_->head_prefix_).append(slot.path);
      parent_->expand(auth.tail, request_buf_, words_.data());

      body_buf_.clear();
      parent_->expand(auth.body, body_buf_, words_.data());
      if (!body_buf_.empty()) {
        char clen[32];
        int clen_len = snprintf(clen, sizeof(clen),
                                "Content-Length: %zu\r\n\r\n", body_buf_.size());
        request_buf_.append(clen, clen_len);
        request_buf_.append(body_buf_);
      } else {
        request_buf_.append("\r\n");
      }
    }

    phase_start_ = std::chrono::steady_clock::now();

    size_t written = 0;
    if constexpr (!kIsTls) {
      // Fast path: the socket buffer almost always takes the whole batch,
      // which saves a trip through the reactor.
      boost::system::error_code write_ec;
      written =
          stream_->write_some(boost::asio::buffer(request_buf_), write_ec);
      if (write_ec && write_ec != boost::asio::error::would_block &&
          write_ec != boost::asio::error::try_again) {
        handle_error();
        return;
      }
      if (written == request_buf_.size()) {
        pump();
        return;
      }
    }
    boost::asio::async_write(
        *stream_,
        boost::asio::buffer(request_buf_.data() + written,
                            request_buf_.size() - written),
        [this](const boost::system::error_code &ec, std::size_t) {
          if (ec)
            handle_error();
          else
            pump();
        });
  }

  void do_read() {
    stream_->async_read_some(
        boost::asio::buffer(buffer_.data() + buffer_len_,
                            buffer_.size() - buffer_len_),
        [this](const boost::system::error_code &ec, std::size_t n) {
          on_read(ec, n);
        });
  }

  void on_read(const boost::system::error_code &ec, std::size_t n) {
    if (ec) {
      if (draining_ && body_timed_out_) {
        // Status and headers arrived but the body is endless or very slow.
        // Report it with the size the server announced, or what came so far.
        if (body_mode_ == BodyMode::Length)
          resp_size_ += remaining_;
        draining_ = false;
        resp_close_ = true;
        finish_response(); // reconnects
        return;
      }
      // A body with neither Content-Length nor chunking ends at EOF.
      if (draining_ && body_mode_ == BodyMode::UntilClose &&
          (ec == boost::asio::error::eof ||
           ec == boost::asio::ssl::error::stream_truncated)) {
        draining_ = false;
        finish_response(); // resp_close_ is set, so this reconnects
        return;
      }
      handle_error();
      return;
    }

    if (draining_) {
      switch (consume_body(buffer_.data(), n)) {
      case Step::NeedMore:
        do_read();
        return;
      case Step::Error:
        handle_error();
        return;
      case Step::Done:
        if (!finish_response())
          return;
        break;
      }
    } else {
      buffer_len_ += n;
    }
    pump();
  }

  // Handles every response already in the buffer, then either waits for
  // more data or, once the batch is fully answered, sends the next one.
  void pump() {
    for (;;) {
      if (head_ == sent_) {
        send_batch();
        return;
      }
      if (buffer_len_ == 0) {
        do_read();
        return;
      }
      switch (parse_response()) {
      case Step::NeedMore:
        do_read();
        return;
      case Step::Error:
        handle_error();
        return;
      case Step::Done:
        if (!finish_response())
          return;
        break;
      }
    }
  }

  // Parses the response head at the start of buffer_ and as much of its body
  // as is already there.
  Step parse_response() {
    int minor_version, status;
    const char *msg;
    size_t msg_len;
    struct phr_header headers[256];
    size_t num_headers;
    int header_len;

    for (;;) {
      num_headers = sizeof(headers) / sizeof(headers[0]);
      header_len =
          phr_parse_response(buffer_.data(), buffer_len_, &minor_version, &status,
                             &msg, &msg_len, headers, &num_headers, 0);
      if (header_len == -1)
        return Step::Error;
      if (header_len == -2) {
        if (buffer_len_ == buffer_.size()) {
          if (buffer_.size() >= kMaxHead)
            return Step::Error;
          buffer_.resize(buffer_.size() * 2);
        }
        return Step::NeedMore;
      }
      if (status >= 100 && status < 200 && status != 101) {
        // Interim response (e.g. 100 Continue): skip it, the real one follows.
        buffer_len_ -= header_len;
        std::memmove(buffer_.data(), buffer_.data() + header_len, buffer_len_);
        if (buffer_len_ == 0)
          return Step::NeedMore;
        continue;
      }
      break;
    }

    size_t content_length = 0;
    bool has_length = false;
    bool bad_length = false;
    bool is_chunked = false;
    resp_close_ = (minor_version == 0);
    location_.clear();

    for (size_t i = 0; i < num_headers; ++i) {
      const phr_header &h = headers[i];
      if (h.name_len == 14 && strncasecmp(h.name, "Content-Length", 14) == 0) {
        const char *end = h.value + h.value_len;
        const auto number = std::from_chars(h.value, end, content_length);
        has_length = true;
        // Where the next response starts is anybody's guess then.
        bad_length = number.ec != std::errc() || number.ptr != end;
      } else if (h.name_len == 17 &&
                 strncasecmp(h.name, "Transfer-Encoding", 17) == 0) {
        if (h.value_len >= 7 && strncasecmp(h.value, "chunked", 7) == 0)
          is_chunked = true;
      } else if (h.name_len == 10 &&
                 strncasecmp(h.name, "Connection", 10) == 0) {
        if (h.value_len >= 5 && strncasecmp(h.value, "close", 5) == 0)
          resp_close_ = true;
        else if (h.value_len >= 10 &&
                 strncasecmp(h.value, "keep-alive", 10) == 0)
          resp_close_ = false;
      } else if (h.name_len == 8 && strncasecmp(h.name, "Location", 8) == 0) {
        if (parent_->keep_location_)
          location_.assign(h.value, h.value_len);
      }
    }

    if (bad_length)
      resp_close_ = true;

    resp_status_ = status;
    resp_size_ = header_len;

    if (parent_->is_head_ || status == 204 || status == 304) {
      body_mode_ = BodyMode::Length; // these never carry a body
      remaining_ = 0;
    } else if (is_chunked) {
      body_mode_ = BodyMode::Chunked;
      decoder_ = {};
      decoder_.consume_trailer = 1;
    } else if (has_length) {
      body_mode_ = BodyMode::Length;
      remaining_ = content_length;
    } else {
      body_mode_ = BodyMode::UntilClose;
      resp_close_ = true;
    }
    return consume_body(buffer_.data() + header_len, buffer_len_ - header_len);
  }

  // Accounts for `n` body bytes at `p` (inside buffer_). The body is only
  // counted, never stored, so responses of any size work with a fixed buffer.
  // On Done, whatever follows this response is moved to the buffer start.
  Step consume_body(char *p, size_t n) {
    bool done = false;
    size_t leftover = 0; // bytes after the end of this response

    switch (body_mode_) {
    case BodyMode::Length:
      if (n >= remaining_) {
        resp_size_ += remaining_;
        p += remaining_;
        leftover = n - remaining_;
        remaining_ = 0;
        done = true;
      } else {
        resp_size_ += n;
        remaining_ -= n;
      }
      break;
    case BodyMode::Chunked: {
      size_t decoded = n;
      ssize_t r = n ? phr_decode_chunked(&decoder_, p, &decoded) : -2;
      if (r == -1)
        return Step::Error;
      if (r == -2) {
        resp_size_ += n;
      } else {
        leftover = static_cast<size_t>(r);
        resp_size_ += n - leftover;
        p += decoded; // the decoder moved the undecoded tail here
        done = true;
      }
      break;
    }
    case BodyMode::UntilClose:
      resp_size_ += n;
      break;
    }

    if (!done) {
      if (!draining_)
        phase_start_ = std::chrono::steady_clock::now();
      draining_ = true;
      buffer_len_ = 0;
      return Step::NeedMore;
    }
    if (leftover > 0)
      std::memmove(buffer_.data(), p, leftover);
    buffer_len_ = leftover;
    draining_ = false;
    return Step::Done;
  }

  // Records the response for the oldest in-flight job. Returns false if it
  // started a reconnect (the caller must stop touching the connection).
  bool finish_response() {
    const int status = resp_status_;
    const bool is_redirect =
        status == 301 || status == 302 || status == 307 || status == 308;
    Slot &slot = slots_[head_];

    // Same job, maybe with a new path: queue it behind everything else.
    auto send_again = [&] {
      if (count_ == slots_.size())
        slots_.emplace_back();
      std::swap(slots_[head_], slots_[count_]);
      count_++;
    };
    if (slot.login > 0 && parent_->looks_logged_out(status, location_)) {
      parent_->hold(target_, {slot.path, status, resp_size_, slot.job, slot.login},
                    [this] { pause_siblings(); });
    } else if (parent_->config_.follow_redirects && is_redirect &&
               slot.redirects < 5 && !location_.empty()) {
      slot.redirects++;
      slot.path = resolve_location(slot.path, location_);
      send_again();
    } else {
      parent_->register_hit(slot.path, status, resp_size_, slot.job);
    }
    head_++;
    responses_on_conn_++;
    phase_start_ = std::chrono::steady_clock::now();

    if (resp_close_) {
      if (head_ < sent_ && responses_on_conn_ <= 1 && !body_timed_out_) {
        // Closed after a single response with more requests queued behind
        // it: this server doesn't do keep-alive, so pipelining only wastes
        // re-sends.
        depth_ = 1;
      }
      reset_connection();
      fill();
      if (count_ == 0) {
        stop_heartbeat();
        return false;
      }
      start();
      return false;
    }
    return true;
  }
};

Fuzzer::Fuzzer(const Config &conf, const std::string &host,
               const std::string &port, const std::string &path_tmpl)
    : config_(conf), host_(host), port_(port), path_template_(path_tmpl),
      job_index(0) {
  if (config_.is_https) {
    ssl_ctx_ = std::make_shared<boost::asio::ssl::context>(
        boost::asio::ssl::context::sslv23_client);
    ssl_ctx_->set_verify_mode(boost::asio::ssl::verify_none);
  }

  if (!config_.proxy_url.empty()) {
    std::string_view u = config_.proxy_url;
    proxy_port_ = "8080";
    if (has_prefix(u, "http://"))
      u.remove_prefix(7);
    else if (u.find("://") != std::string_view::npos)
      throw std::runtime_error("Only http:// proxies are supported: " +
                               config_.proxy_url);
    split_host_port(u.substr(0, u.find('/')), proxy_host_, proxy_port_);
  }

  // SNI must be a hostname; IP literals are not allowed in it.
  boost::system::error_code ip_ec;
  boost::asio::ip::make_address(host_, ip_ec);
  if (ip_ec)
    sni_host_ = host_;
  url_host_ = host_.find(':') == std::string::npos ? host_ : "[" + host_ + "]";
  is_head_ = (config_.method == "HEAD");

  logs_in_ = !config_.login_url.empty() || !config_.steps_file.empty();
  keep_location_ = config_.follow_redirects || logs_in_;
  watching_ = !config_.copies.empty() || !config_.reset_command.empty() ||
              !config_.triage_dir.empty();
  if (watching_ && config_.http2)
    throw std::runtime_error(
        "--copy, --reset and --triage work with HTTP/1.1 only");
  if (watching_ && !proxy_host_.empty())
    throw std::runtime_error(
        "--copy, --reset and --triage cannot be used with a proxy");
  auto add_target = [this](std::string h, std::string p) {
    if (h.empty() || p.empty())
      throw std::runtime_error("--copy needs host:port");
    auto t = std::make_unique<Target>();
    t->host = std::move(h);
    t->port = std::move(p);
    targets_.push_back(std::move(t));
  };
  add_target(host_, port_);
  for (const std::string &copy : config_.copies) {
    std::string h, p = port_;
    split_host_port(copy, h, p);
    add_target(h, p);
  }
  if (!config_.triage_dir.empty())
    std::filesystem::create_directories(config_.triage_dir);
  if (!config_.report_file.empty()) {
    // Better to fail now than after an hour of scanning.
    // Appending leaves the last report alone until there is a new one.
    if (!std::ofstream(config_.report_file, std::ios::app))
      throw std::runtime_error("Cannot write " + config_.report_file);
    status_counts_ = std::vector<std::atomic<size_t>>(1000);
  }

  m_codes = parse_ranges(config_.match_codes);
  f_codes = parse_ranges(config_.filter_codes);
  m_sizes = parse_ranges(config_.match_sizes);
  f_sizes = parse_ranges(config_.filter_sizes);
}

std::string Fuzzer::hash_payload(const std::string &input,
                                 const std::string &algo) {
  if (algo == "base64") {
    std::string out(4 * ((input.size() + 2) / 3) + 1, '\0'); // +1 for the NUL
    int n = EVP_EncodeBlock(
        reinterpret_cast<unsigned char *>(out.data()),
        reinterpret_cast<const unsigned char *>(input.data()),
        static_cast<int>(input.size()));
    out.resize(n);
    return out;
  }
  const EVP_MD *md = EVP_get_digestbyname(algo.c_str());
  if (!md)
    throw std::runtime_error("Unknown mutator: " + algo);

  EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
  unsigned char md_value[EVP_MAX_MD_SIZE];
  unsigned int md_len;

  EVP_DigestInit_ex(mdctx, md, nullptr);
  EVP_DigestUpdate(mdctx, input.c_str(), input.size());
  EVP_DigestFinal_ex(mdctx, md_value, &md_len);
  EVP_MD_CTX_free(mdctx);

  std::string out;
  out.reserve(md_len * 2);
  char buf[3];
  for (unsigned int i = 0; i < md_len; ++i) {
    snprintf(buf, sizeof(buf), "%02x", md_value[i]);
    out.append(buf);
  }
  return out;
}

void Fuzzer::load_and_prepare() {
  const bool mutate = !config_.mutator.empty();
  if (mutate)
    hash_payload("", config_.mutator); // throws if the name is unknown

  for (const auto &info : config_.wordlists) {
    std::ifstream file(info.path, std::ios::binary);
    if (!file.is_open())
      throw std::runtime_error("Failed to open wordlist: " + info.path);

    Wordlist wl;
    wl.keyword = info.keyword;
    std::error_code size_ec; // set for pipes, which are read all the same
    const auto file_size = std::filesystem::file_size(info.path, size_ec);
    if (!size_ec)
      wl.blob.reserve(file_size + 1);
    char chunk[65536];
    while (file.read(chunk, sizeof(chunk)) || file.gcount() > 0)
      wl.blob.insert(wl.blob.end(), chunk, chunk + file.gcount());
    wl.blob.push_back('\n');

    // Calls fn(word) for every line that is not empty.
    auto each_line = [&wl](auto fn) {
      const char *p = wl.blob.data();
      const char *const end = p + wl.blob.size();
      while (p < end) {
        const char *nl =
            static_cast<const char *>(std::memchr(p, '\n', end - p));
        size_t len = nl - p;
        if (len > 0 && p[len - 1] == '\r')
          --len;
        if (len > 0)
          fn(std::string_view(p, len));
        p = nl + 1;
      }
    };

    if (mutate) {
      std::vector<char> mutated;
      each_line([&](std::string_view w) {
        const std::string m = hash_payload(std::string(w), config_.mutator);
        mutated.insert(mutated.end(), m.begin(), m.end());
        mutated.push_back('\n');
        ++wl.count;
      });
      wl.blob = std::move(mutated);
    } else {
      // Drop empty lines and carriage returns by moving the words together.
      char *out = wl.blob.data();
      each_line([&](std::string_view w) {
        std::memmove(out, w.data(), w.size());
        out += w.size();
        *out++ = '\n';
        ++wl.count;
      });
      wl.blob.resize(out - wl.blob.data());
    }
    if (wl.count == 0)
      throw std::runtime_error("Wordlist is empty: " + info.path);

    wl.marks.reserve(wl.count / Wordlist::kStride + 1);
    size_t index = 0;
    each_line([&](std::string_view w) {
      if (index++ % Wordlist::kStride == 0)
        wl.marks.push_back(w.data() - wl.blob.data());
    });
    wordlists_.push_back(std::move(wl));
  }

  // Jobs are addressed by index and decoded in resolve_job(); only the count
  // is computed here.
  if (!wordlists_.empty()) {
    if (config_.mode == "clusterbomb") {
      mode_ = Mode::Clusterbomb;
      template_count_ = 1;
      for (const auto &wl : wordlists_)
        template_count_ *= wl.size();
    } else if (config_.mode == "pitchfork") {
      mode_ = Mode::Pitchfork;
      template_count_ = SIZE_MAX;
      for (const auto &wl : wordlists_)
        template_count_ = std::min(template_count_, wl.size());
    } else if (config_.mode == "sniper") {
      mode_ = Mode::Sniper;
      for (const auto &wl : wordlists_)
        template_count_ += wl.size();
    } else {
      throw std::runtime_error("Unknown mode: " + config_.mode +
                               " (use clusterbomb, pitchfork or sniper)");
    }
  }
  total_jobs_ = template_count_;

  head_prefix_ = config_.method + " ";
  if (!proxy_host_.empty()) {
    const std::string target = url_host_ + ":" + port_;
    if (config_.is_https)
      connect_request_ = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target +
                         "\r\n\r\n";
    else
      head_target_ = "http://" + target;
    head_prefix_ += head_target_;
  }
  if (logs_in_ && path_template_.find("{{") != std::string::npos)
    throw std::runtime_error(
        "{{name}} works in headers and in the body, not in the URL");
  const bool default_port = port_ == (config_.is_https ? "443" : "80");
  std::string authority = default_port ? url_host_ : url_host_ + ":" + port_;
  host_line_ = "Host: " + authority + "\r\n";
  for (const auto &hdr : config_.headers) {
    if (hdr.size() >= 5 && strncasecmp(hdr.c_str(), "Host:", 5) == 0) {
      host_line_.clear(); // the user's own Host header replaces ours
      size_t start = hdr.find_first_not_of(" \t", 5);
      authority = start == std::string::npos ? "" : hdr.substr(start);
    }
  }

  path_tmpl_c_ = compile_template(path_template_);
  if (path_tmpl_c_.segs.front().kw >= 0) {
    // Split "/api/FUZZ" into the directory being scanned and the rest, so
    // recursion can put another directory in its place.
    std::string &lit = path_tmpl_c_.segs.front().lit;
    size_t slash = lit.rfind('/', lit.find('?'));
    if (slash != std::string::npos) {
      root_dir_ = lit.substr(0, slash + 1);
      lit.erase(0, slash + 1);
    }
  }
  encode_path(root_dir_);
  wave_prefixes_.assign(1, root_dir_);
  seen_dirs_.insert(root_dir_);
  for (auto &t : targets_) {
    t->logins.push_back(make_auth({}, {}));
    t->auth = t->logins.back().get();
  }
  const Auth &plain = *targets_[0]->auth;
  h2_authority_ = compile_template(authority);
  if (config_.pipeline > 0)
    h2_streams_ = config_.pipeline;

  for (const auto &seg : path_tmpl_c_.segs)
    encode_paths_ |=
        std::any_of(seg.lit.begin(), seg.lit.end(), needs_encoding);
  for (size_t k = 0; k < wordlists_.size(); ++k) {
    const int kw = static_cast<int>(k);
    const bool outside = plain.tail.uses(kw) || plain.body.uses(kw);
    words_outside_path_ |= outside;
    if (path_tmpl_c_.uses(kw)) {
      path_has_keyword_ = true;
      const auto &blob = wordlists_[k].blob;
      encode_paths_ |= std::any_of(blob.begin(), blob.end(), [](char c) {
        return c != '\n' && needs_encoding(c);
      });
    } else if (outside) {
      label_keywords_.push_back(k);
    } else {
      throw std::runtime_error("Keyword " + wordlists_[k].keyword +
                               " does not appear in the URL, headers or data");
    }
  }
}

Fuzzer::Template Fuzzer::compile_template(const std::string &text) const {
  Template t;
  size_t pos = 0;
  for (;;) {
    size_t best = std::string::npos;
    int best_kw = -1;
    for (size_t k = 0; k < wordlists_.size(); ++k) {
      const std::string &kw = wordlists_[k].keyword;
      if (kw.empty())
        continue;
      size_t at = text.find(kw, pos);
      if (at == std::string::npos)
        continue;
      if (at < best ||
          (at == best && kw.size() > wordlists_[best_kw].keyword.size())) {
        best = at;
        best_kw = static_cast<int>(k);
      }
    }
    if (best_kw < 0) {
      t.segs.push_back({text.substr(pos), -1});
      return t;
    }
    t.segs.push_back({text.substr(pos, best - pos), best_kw});
    pos = best + wordlists_[best_kw].keyword.size();
  }
}

void Fuzzer::expand(const Template &t, std::string &out,
                    const std::string_view *words) const {
  for (const auto &seg : t.segs) {
    out.append(seg.lit);
    if (seg.kw < 0)
      continue;
    std::string_view w = words[seg.kw];
    if (w.data() != nullptr)
      out.append(w);
    else
      out.append(wordlists_[seg.kw].keyword); // not this job's keyword
  }
}

void Fuzzer::resolve_job(size_t idx, std::string_view *words,
                         std::string_view &prefix) const {
  prefix = wave_prefixes_[idx / template_count_];
  size_t t = idx % template_count_;
  const size_t n = wordlists_.size();

  switch (mode_) {
  case Mode::Clusterbomb:
    // Mixed radix: the last wordlist varies fastest.
    for (size_t k = n; k-- > 0;) {
      const Wordlist &wl = wordlists_[k];
      words[k] = wl.word(t % wl.size());
      t /= wl.size();
    }
    break;
  case Mode::Pitchfork:
    for (size_t k = 0; k < n; ++k)
      words[k] = wordlists_[k].word(t);
    break;
  case Mode::Sniper: {
    bool placed = false;
    for (size_t k = 0; k < n; ++k) {
      const Wordlist &wl = wordlists_[k];
      if (!placed && t < wl.size()) {
        words[k] = wl.word(t);
        placed = true;
      } else {
        words[k] = std::string_view();
        if (!placed)
          t -= wl.size();
      }
    }
    break;
  }
  case Mode::None:
    break;
  }
}

void Fuzzer::render_path(size_t idx, std::string_view *words,
                         std::string &out) const {
  std::string_view prefix;
  resolve_job(idx, words, prefix);
  out.assign(prefix);
  expand(path_tmpl_c_, out, words);
  if (encode_paths_)
    encode_path(out);
}

void Fuzzer::request_stop() {
  std::lock_guard<std::mutex> lock(ioc_mutex);
  stopping_ = true;
  for (auto &ioc : io_contexts_)
    ioc->stop();
}

void Fuzzer::note_tunnel_refused(std::string_view reply) {
  std::call_once(tunnel_refused_, [&] {
    std::string msg = "[!] The proxy refused to open a tunnel: ";
    msg += reply.substr(0, reply.find('\r'));
    if (config_.live_mode)
      live_log(msg);
    else
      std::cerr << msg << "\n";
  });
}

void Fuzzer::execute_fuzzing() {
  started_at_ = std::chrono::system_clock::now();
  clock_start_ = std::chrono::steady_clock::now();
  boost::asio::io_context temp_ioc;
  tcp::resolver temp_resolver(temp_ioc);
  for (auto &t : targets_)
    t->endpoints =
        temp_resolver.resolve(proxy_host_.empty() ? t->host : proxy_host_,
                              proxy_host_.empty() ? t->port : proxy_port_);

  if (config_.http2 && !proxy_host_.empty()) {
    std::cerr << "[!] HTTP/2 through a proxy is not supported, using "
                 "HTTP/1.1\n";
    config_.http2 = false;
  }
  if (config_.http2 && config_.is_https && !probe_h2()) {
    std::cerr << "[!] Server did not negotiate HTTP/2, using HTTP/1.1\n";
    config_.http2 = false;
  }

  // The first signal ends the scan and keeps the results. It also puts the
  // default handling back, so a second one kills the process.
  struct SignalGuard {
    boost::asio::io_context ioc;
    boost::asio::signal_set signals{ioc, SIGINT, SIGTERM};
    std::thread thread;
    explicit SignalGuard(Fuzzer *f) {
      signals.async_wait([this, f](const boost::system::error_code &ec, int) {
        if (ec)
          return;
        signals.clear();
        f->request_stop();
      });
      thread = std::thread([this] { ioc.run(); });
    }
    ~SignalGuard() {
      ioc.stop();
      thread.join();
    }
  } signal_guard{this};

  // Live mode: a reporter thread writes queued hit lines and a progress line
  // ten times a second. Hits are never flushed one by one, so a scan where
  // everything matches costs ten writes a second instead of one per hit.
  std::atomic<bool> live_stop{false};
  std::thread reporter;
  wave_total_ = total_jobs_;
  if (config_.live_mode) {
    reporter = std::thread([this, &live_stop] {
      while (!live_stop.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        live_flush(false);
      }
    });
  }
  struct LiveGuard {
    Fuzzer *f;
    std::atomic<bool> &stop;
    std::thread &th;
    ~LiveGuard() {
      stop = true;
      if (th.joinable()) {
        th.join();
        f->live_flush(true);
      }
    }
  } live_guard{this, live_stop, reporter};

  if (watching_) {
    for (auto &t : targets_)
      if (!answers(*t))
        throw std::runtime_error(t->name() + " does not answer");
  }
  if (logs_in_) {
    for (auto &t : targets_)
      log_in(*t);
  }

  bool skip_root = false;
  run_auto_filter_sync(root_dir_, skip_root);
  if (skip_root) // its links were taken; recursion goes on from those
    wave_total_ = total_jobs_ = 0;

  int wave = 1;
  while (true) {
    if (total_jobs_ > 0) {
      if (!config_.live_mode && wave > 1) {
        std::cout << "\n[*] Starting Wave " << wave << " with " << total_jobs_
                  << " jobs...\n";
      }
      if (!config_.report_file.empty())
        scanned_dirs_.insert(scanned_dirs_.end(), wave_prefixes_.begin(),
                             wave_prefixes_.end());
      run_wave();
      repeat_lost();
      settle_wave();
      wave++;
    }

    if (stopping_ || !config_.recursion || discovered_dirs.empty())
      break;

    wave_prefixes_.clear();

    std::vector<std::string> next_dirs;
    {
      std::lock_guard<std::mutex> lock(queue_mutex);
      next_dirs.swap(discovered_dirs);
    }

    for (std::string &base_dir : next_dirs) {
      if (stopping_)
        break;
      if (base_dir.empty() || base_dir.back() != '/')
        base_dir += "/";
      // Followed redirects can lead many words, in every wave, to one place.
      if (!seen_dirs_.insert(base_dir).second)
        continue;

      bool skip_directory = false;

      run_auto_filter_sync(base_dir, skip_directory);

      if (skip_directory)
        continue;

      wave_prefixes_.push_back(base_dir);
    }
    done_before_ += total_jobs_;
    total_jobs_ = template_count_ * wave_prefixes_.size();
    job_index = 0;
    wave_total_ = total_jobs_;
  }
}

void Fuzzer::run_wave() {
  unsigned int core_count = std::thread::hardware_concurrency();
  if (core_count == 0)
    core_count = 4;
  // More connections than jobs would only connect and hang up again.
  const int connections = static_cast<int>(
      std::min(static_cast<size_t>(config_.threads), jobs_in_wave()));
  // Every thread serves one copy of the target only, so waiting for one to
  // come back holds up nobody else.
  std::vector<Target *> targets;
  for (auto &t : targets_)
    if (!t->dead)
      targets.push_back(t.get());
  const int copies = static_cast<int>(targets.size());
  if (copies == 0)
    return;
  const int per_copy = (static_cast<int>(core_count) + copies - 1) / copies;
  const int os_threads = std::min(
      copies == 1 ? static_cast<int>(core_count) : per_copy * copies,
      connections);

  {
    std::lock_guard<std::mutex> lock(ioc_mutex);
    if (stopping_)
      return;
    for (int i = 0; i < os_threads; ++i)
      io_contexts_.push_back(std::make_unique<boost::asio::io_context>(1));
  }

  // Destroyed before the contexts they run on, see the end of this function.
  std::vector<std::shared_ptr<void>> sessions;
  sessions.reserve(connections);
  std::vector<Siblings> siblings(os_threads);
  auto spawn = [&](auto tag, int i) {
    using Session = typename decltype(tag)::type;
    const int thread = i % os_threads;
    auto session = std::make_shared<Session>(*io_contexts_[thread], this,
                                             *targets[thread % copies],
                                             siblings[thread]);
    session->start();
    sessions.push_back(std::move(session));
  };
  for (int i = 0; i < connections; ++i) {
    if (config_.http2 && config_.is_https) {
      spawn(std::type_identity<
                H2SessionImpl<boost::asio::ssl::stream<tcp::socket>>>{},
            i);
    } else if (config_.http2) {
      spawn(std::type_identity<H2SessionImpl<tcp::socket>>{}, i);
    } else if (config_.is_https) {
      spawn(std::type_identity<
                FuzzSessionImpl<boost::asio::ssl::stream<tcp::socket>>>{},
            i);
    } else {
      spawn(std::type_identity<FuzzSessionImpl<tcp::socket>>{}, i);
    }
  }

  worker_threads.clear();
  for (int i = 0; i < os_threads; ++i)
    worker_threads.emplace_back([ioc = io_contexts_[i].get()] { ioc->run(); });
  for (auto &th : worker_threads)
    th.join();

  sessions.clear();
  std::lock_guard<std::mutex> lock(ioc_mutex);
  io_contexts_.clear();
}

// The batch of jobs this thread is working through.
static thread_local size_t local_idx = 0;
static thread_local size_t local_end = 0;

std::vector<size_t> Fuzzer::unclaim_jobs() {
  std::vector<size_t> jobs;
  for (; local_idx < std::min(local_end, jobs_in_wave()); ++local_idx)
    jobs.push_back(repeat_.empty() ? local_idx : repeat_[local_idx]);
  return jobs;
}

bool Fuzzer::get_next_job(size_t &idx) {
  if (local_idx >= local_end) {
    local_idx = (repeat_.empty() ? job_index : repeat_index_)
                    .fetch_add(64, std::memory_order_relaxed);
    local_end = local_idx + 64;
  }

  if (local_idx >= jobs_in_wave()) {
    local_end = 0;
    return false;
  }
  idx = repeat_.empty() ? local_idx : repeat_[local_idx];
  ++local_idx;
  return true;
}

bool Fuzzer::is_match(int status, size_t size, const std::string &path,
                      size_t job) {
  auto in = [](const Ranges &ranges, size_t v) {
    return std::any_of(ranges.begin(), ranges.end(), [v](const auto &r) {
      return v >= r.first && v <= r.second;
    });
  };
  if (!m_codes.empty() && !in(m_codes, status))
    return false;
  if (in(f_codes, status))
    return false;
  if (!m_sizes.empty() && !in(m_sizes, size))
    return false;
  if (in(f_sizes, size))
    return false;

  if (config_.auto_filter) {
    if (dynamic_filters_.find(filter_key(status, size)) !=
        dynamic_filters_.end())
      return false;
    if (!reflect_rules_.empty()) {
      size_t length = path.size();
      if (job != kNoJob && !label_keywords_.empty()) {
        std::vector<std::string_view> words(wordlists_.size());
        std::string_view prefix;
        resolve_job(job, words.data(), prefix);
        for (size_t k : label_keywords_)
          length += words[k].size();
      }
      for (const ReflectRule &r : reflect_rules_) {
        // One byte of slack: a longer page can need one more digit in its
        // Content-Length.
        const int64_t expected = r.base + r.per_byte * static_cast<int64_t>(length);
        if (r.status == status &&
            std::abs(static_cast<int64_t>(size) - expected) <= 1)
          return false;
      }
    }
  }

  return true;
}

std::string Fuzzer::label_hit(const std::string &path, size_t job) const {
  std::vector<std::string_view> words(wordlists_.size());
  std::string_view prefix;
  resolve_job(job, words.data(), prefix);
  std::string out = path + " [";
  bool first = true;
  for (size_t k : label_keywords_) {
    if (words[k].data() == nullptr)
      continue; // sniper: this keyword was not the one being fuzzed
    if (!first)
      out += ", ";
    first = false;
    for (char c : words[k]) {
      if (c == '/')
        out += "%2F"; // results are split into a tree at slashes
      else
        out += c;
    }
  }
  return first ? path : out + "]";
}

void Fuzzer::register_hit(const std::string &raw_path, int status, size_t size,
                          size_t job) {
  if (!status_counts_.empty() && job != kNoJob && status >= 0 && status < 1000)
    status_counts_[status].fetch_add(1, std::memory_order_relaxed);
  if (!is_match(status, size, raw_path, job))
    return;
  if (status >= 500 && job != kNoJob && !config_.triage_dir.empty())
    note_server_error(job, status);

  // Words that went into a header or the body are not visible in the path.
  const bool labelled = job != kNoJob && !label_keywords_.empty();
  const std::string label = labelled ? label_hit(raw_path, job) : std::string();
  const std::string &path = labelled ? label : raw_path;

  // Live mode has already told the reader.
  if (!config_.live_mode || !config_.report_file.empty())
    results_trie.insert(path, status, size);
  hit_count_.fetch_add(1, std::memory_order_relaxed);

  if (config_.recursion && path_has_keyword_ &&
      raw_path.find('?') == std::string::npos &&
      (status == 301 || status == 302 || status == 403)) {
    // Counted from the directory the scan started in.
    auto depth = std::count(raw_path.begin(), raw_path.end(), '/') -
                 std::count(root_dir_.begin(), root_dir_.end(), '/') + 1;
    if (depth <= config_.recursion_depth) {
      std::lock_guard<std::mutex> lock(queue_mutex);
      discovered_dirs.push_back(raw_path);
    }
  }

  if (config_.live_mode) {
    std::lock_guard<std::mutex> lock(print_mutex);
    live_buf_ += "{\"t\":\"hit\",\"path\":\"";
    Trie::json_escape(path, live_buf_);
    live_buf_ += "\",\"status\":";
    live_buf_ += std::to_string(status);
    live_buf_ += ",\"size\":";
    live_buf_ += std::to_string(size);
    live_buf_ += "}\n";
  }
}

void Fuzzer::live_log(std::string_view msg) {
  std::lock_guard<std::mutex> lock(print_mutex);
  live_buf_ += "{\"t\":\"log\",\"msg\":\"";
  Trie::json_escape(msg, live_buf_);
  live_buf_ += "\"}\n";
}

void Fuzzer::live_flush(bool final_line) {
  std::string out;
  {
    std::lock_guard<std::mutex> lock(print_mutex);
    out.swap(live_buf_);
  }
  // job_index runs past the end while workers drain, so clamp it. It counts
  // requests handed out, which leads requests answered by at most one batch
  // per connection.
  size_t wave_total = wave_total_.load(std::memory_order_relaxed);
  size_t base = done_before_.load(std::memory_order_relaxed);
  size_t done = final_line && !stopping_
                    ? base + wave_total
                    : base + std::min(job_index.load(std::memory_order_relaxed),
                                      wave_total);
  out += final_line ? "{\"t\":\"done\"" : "{\"t\":\"prog\"";
  out += ",\"done\":" + std::to_string(done);
  out += ",\"total\":" + std::to_string(base + wave_total);
  out += ",\"hits\":" + std::to_string(hit_count_.load());
  out += ",\"dropped\":" + std::to_string(dropped_.load());
  out += "}\n";
  std::fwrite(out.data(), 1, out.size(), stdout);
  std::fflush(stdout);
}

std::string Fuzzer::get_final_json() { return results_trie.to_json(); }

Fuzzer::Ranges Fuzzer::parse_ranges(const std::string &input) {
  Ranges res;
  auto number = [&](std::string_view t) {
    size_t v = 0;
    auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), v);
    if (ec != std::errc() || end != t.data() + t.size())
      throw std::runtime_error("Invalid number or range: " + input);
    return v;
  };
  std::stringstream ss(input);
  std::string token;
  while (std::getline(ss, token, ',')) {
    token.erase(0, token.find_first_not_of(" \t"));
    token.erase(token.find_last_not_of(" \t") + 1);
    size_t dash = token.find('-');
    const size_t start = number(std::string_view(token).substr(0, dash));
    const size_t end = dash == std::string::npos
                           ? start
                           : number(std::string_view(token).substr(dash + 1));
    if (start > end)
      throw std::runtime_error("Invalid number or range: " + input);
    res.emplace_back(start, end);
  }
  return res;
}

bool Fuzzer::probe_h2() {
  ProbeConnection conn(*this, *targets_[0], true);
  return conn.open() && conn.negotiated_h2();
}

std::optional<Fuzzer::ProbeResult>
Fuzzer::probe(const Target &t, const std::string &path,
              const std::vector<std::string_view> &words, bool with_body) {
  // Same protocol, headers and body as the scan itself. Anything that differs
  // (a missing cookie, another Connection header) can change the response and
  // with it the size the filter learns.
  const Auth &auth = *t.auth.load();
  std::string body;
  if (with_body)
    expand(auth.body, body, words.data());

  ProbeConnection conn(*this, t, config_.http2);
  if (!conn.open())
    return std::nullopt;
  if (config_.http2)
    return conn.request_h2(path, words.data(), body);

  std::string req = head_prefix_ + path;
  expand(auth.tail, req, words.data());
  if (!body.empty())
    req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  req += "\r\n" + body;
  return conn.request(req);
}

void Fuzzer::notice(const std::string &msg) {
  if (!config_.report_file.empty()) {
    std::lock_guard<std::mutex> lock(print_mutex);
    notes_.push_back(msg);
  }
  if (config_.live_mode)
    live_log(msg);
  else
    std::cout << msg << "\n";
}

void Fuzzer::run_auto_filter_sync(const std::string &base_dir,
                                  bool &skip_directory) {
  Target *const target = live_target();
  if (!config_.auto_filter || !target)
    return;

  const std::vector<std::string_view> junk(wordlists_.size(),
                                           "RANDOM_JUNK_1337_XYZ_ASDF");
  auto junk_path = [&](const std::vector<std::string_view> &words) {
    std::string path = base_dir;
    expand(path_tmpl_c_, path, words.data());
    encode_path(path);
    return path;
  };

  // A directory index already lists what brute force would look for. That only
  // helps when it is paths that are being fuzzed.
  if (path_has_keyword_) {
    auto res = probe(*target, base_dir, junk, false);
    if (res && (res->body.find("Index of /") != std::string::npos ||
                res->body.find("<title>Index of") != std::string::npos)) {
      notice("Directory listing at " + base_dir +
             ": took its links, skipped fuzzing it");
      skip_directory = true;
      take_listing_links(base_dir, res->body);
      return;
    }
  }

  const std::string path = junk_path(junk);
  auto res = probe(*target, path, junk, true);
  if (!res) {
    notice("Auto-filter: no usable answer for " + path + " within " +
           std::to_string(config_.timeout) + " s, continuing without a filter");
    return;
  }
  const bool learned =
      dynamic_filters_.insert(filter_key(res->status, res->size)).second;

  // A second, longer request shows whether the page grows with the request.
  const std::vector<std::string_view> longer(
      wordlists_.size(), "RANDOM_JUNK_1337_XYZ_ASDF_AND_A_FEW_MORE_LETTERS");
  const std::string long_path = junk_path(longer);
  auto res2 = probe(*target, long_path, longer, true);
  if (res2 && res2->status == res->status && res2->size > res->size) {
    const int64_t extra =
        long_path.size() - path.size() +
        label_keywords_.size() * (longer[0].size() - junk[0].size());
    const int64_t grown = res2->size - res->size;
    const int64_t per_byte = (grown + extra / 2) / extra;
    if (per_byte > 0 && std::abs(grown - per_byte * extra) <= 1) {
      const int64_t length =
          path.size() + label_keywords_.size() * junk[0].size();
      const ReflectRule rule{res->status,
                             static_cast<int64_t>(res->size) - per_byte * length,
                             per_byte};
      if (std::find(reflect_rules_.begin(), reflect_rules_.end(), rule) ==
          reflect_rules_.end()) {
        reflect_rules_.push_back(rule);
        notice("Auto-filter: " + path + " answered " +
               std::to_string(res->status) +
               " with a page that repeats the request; hiding responses that "
               "grow the same way. Turn off with --dont-filter");
      }
      return;
    }
  }
  if (learned) {
    notice("Auto-filter: " + path + " answered " +
           std::to_string(res->status) + " (" + std::to_string(res->size) +
           " bytes); hiding responses like that. Turn off with --dont-filter");
  }
}

void Fuzzer::take_listing_links(const std::string &base_dir,
                                const std::string &html) {
  // A server that answers everything with a listing would never let a
  // recursive scan end.
  constexpr size_t kMaxListed = 100'000;
  size_t pos = 0;
  while ((pos = html.find("<a href=\"", pos)) != std::string::npos) {
    pos += 9;
    size_t end_pos = html.find('"', pos);
    if (end_pos == std::string::npos)
      return;
    std::string link = html.substr(pos, end_pos - pos);
    if (link.empty() || link.find('?') != std::string::npos ||
        link.find('/') == 0 || link.find("http") == 0 || link == "../" ||
        link == "./")
      continue;

    if (listed_ == kMaxListed) {
      notice("Took " + std::to_string(kMaxListed) +
             " links from directory listings, ignoring the rest");
      ++listed_;
    }
    if (listed_ > kMaxListed)
      return;
    ++listed_;

    encode_path(link);
    std::string full_path = base_dir + link;
    bool is_dir = full_path.back() == '/';
    if (is_dir)
      full_path.pop_back();
    register_hit(full_path, is_dir ? 301 : 200, 0, kNoJob);
  }
}
