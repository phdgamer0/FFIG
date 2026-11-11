#include "fuzzer.hpp"
#include "h2_session.hpp"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <type_traits>

// One keep-alive connection. Sessions are owned by execute_fuzzing() and
// outlive their io_context's run(), so handlers capture a raw `this` (no
// shared_ptr refcount traffic per async operation).
//
// Requests go out in batches of up to `depth_` (--pipeline N; 1 = classic
// request/response). The responses of a batch are read back in order, then
// the next batch is sent. Jobs the server did not answer (it closed the
// connection, or does not support pipelining) are re-sent on a new connection.
template <typename Stream> class Fuzzer::FuzzSessionImpl {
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
  };

public:
  FuzzSessionImpl(boost::asio::io_context &ioc, Fuzzer *parent)
      : ioc_(ioc), timer_(ioc), parent_(parent),
        words_(parent->wordlists_.size()),
        depth_(static_cast<size_t>(std::max(1, parent->config_.pipeline))) {
    request_buf_.reserve(2048 * depth_);
    slots_.resize(depth_);
    make_stream();
  }

  FuzzSessionImpl(const FuzzSessionImpl &) = delete;
  FuzzSessionImpl &operator=(const FuzzSessionImpl &) = delete;

  void start() {
    last_activity_ = std::chrono::steady_clock::now();
    start_timeout_heartbeat();
    boost::asio::async_connect(
        lowest_layer(), parent_->resolved_endpoints_,
        [this](const boost::system::error_code &ec, const tcp::endpoint &) {
          on_connect(ec);
        });
  }

private:
  boost::asio::io_context &ioc_;
  std::optional<Stream> stream_;
  boost::asio::steady_timer timer_;
  Fuzzer *parent_;
  std::vector<std::string_view> words_; // scratch: one job's word per list
  std::string_view prefix_;
  char buffer_[16384];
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
  phr_chunked_decoder decoder_{};
  std::string location_;

  std::string request_buf_;
  std::string body_buf_;
  std::chrono::steady_clock::time_point last_activity_;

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
      parent_->resolve_job(idx, words_.data(), prefix_);
      slot.path.clear();
      parent_->expand(parent_->path_tmpl_c_, slot.path, words_.data(),
                      prefix_);
    }
  }

  void start_timeout_heartbeat() {
    timer_.expires_after(std::chrono::seconds(parent_->config_.timeout));
    timer_.async_wait([this](const boost::system::error_code &ec) {
      if (ec)
        return;
      auto now = std::chrono::steady_clock::now();
      if (now - last_activity_ >=
          std::chrono::seconds(parent_->config_.timeout)) {
        // Only close: the pending operation then fails and handle_error()
        // rebuilds the connection.
        boost::system::error_code ignored;
        lowest_layer().close(ignored);
      } else {
        start_timeout_heartbeat();
      }
    });
  }

  void handle_error() {
    if (count_ > head_) {
      if (sent_ - head_ > 1 && responses_on_conn_ <= 1) {
        // The connection died right after we pipelined on it: assume the
        // server can't take pipelined requests and stop doing it. Nobody is
        // charged a retry for that.
        depth_ = 1;
      } else {
        // Blame the job whose response (or connection) we were waiting for.
        Slot &front = slots_[head_];
        if (++front.retries > 3) {
          head_++; // give up on it
          parent_->note_dropped();
        }
      }
    }
    reset_connection();
    timer_.cancel();

    fill();
    if (count_ == 0)
      return; // nothing left to do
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
      stream_->async_handshake(boost::asio::ssl::stream_base::client,
                               [this](const boost::system::error_code &e) {
                                 if (e)
                                   handle_error();
                                 else
                                   send_batch();
                               });
    } else {
      send_batch();
    }
  }

  // Sends the next batch. Only called when nothing is in flight.
  void send_batch() {
    compact();
    fill();
    if (count_ == 0) {
      boost::system::error_code ignored_ec;
      (void)lowest_layer().shutdown(tcp::socket::shutdown_both, ignored_ec);
      (void)timer_.cancel();
      return;
    }

    sent_ = std::min(count_, depth_);
    buffer_len_ = 0; // nothing was in flight, so buffered bytes are stray
    request_buf_.clear();
    for (size_t i = 0; i < sent_; ++i) {
      const Slot &slot = slots_[i];
      parent_->resolve_job(slot.job, words_.data(), prefix_);
      request_buf_.append(parent_->head_prefix_).append(slot.path);
      parent_->expand(parent_->tail_tmpl_, request_buf_, words_.data(),
                      prefix_);

      body_buf_.clear();
      parent_->expand(parent_->body_tmpl_, body_buf_, words_.data(), prefix_);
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

    last_activity_ = std::chrono::steady_clock::now();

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
        boost::asio::buffer(buffer_ + buffer_len_,
                            sizeof(buffer_) - buffer_len_),
        [this](const boost::system::error_code &ec, std::size_t n) {
          on_read(ec, n);
        });
  }

  void on_read(const boost::system::error_code &ec, std::size_t n) {
    if (ec) {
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
    last_activity_ = std::chrono::steady_clock::now();

    if (draining_) {
      switch (consume_body(buffer_, n)) {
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
    struct phr_header headers[64];
    size_t num_headers;
    int header_len;

    for (;;) {
      num_headers = sizeof(headers) / sizeof(headers[0]);
      header_len =
          phr_parse_response(buffer_, buffer_len_, &minor_version, &status,
                             &msg, &msg_len, headers, &num_headers, 0);
      if (header_len == -1)
        return Step::Error;
      if (header_len == -2) {
        // Incomplete; a header block larger than the buffer is an error.
        return buffer_len_ == sizeof(buffer_) ? Step::Error : Step::NeedMore;
      }
      if (status >= 100 && status < 200 && status != 101) {
        // Interim response (e.g. 100 Continue): skip it, the real one follows.
        buffer_len_ -= header_len;
        std::memmove(buffer_, buffer_ + header_len, buffer_len_);
        if (buffer_len_ == 0)
          return Step::NeedMore;
        continue;
      }
      break;
    }

    size_t content_length = 0;
    bool has_length = false;
    bool is_chunked = false;
    resp_close_ = (minor_version == 0);
    location_.clear();

    for (size_t i = 0; i < num_headers; ++i) {
      const phr_header &h = headers[i];
      if (h.name_len == 14 && strncasecmp(h.name, "Content-Length", 14) == 0) {
        size_t cl = 0;
        for (size_t j = 0; j < h.value_len; ++j) {
          if (h.value[j] >= '0' && h.value[j] <= '9')
            cl = cl * 10 + (h.value[j] - '0');
        }
        content_length = cl;
        has_length = true;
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
        if (parent_->config_.follow_redirects)
          location_.assign(h.value, h.value_len);
      }
    }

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
    return consume_body(buffer_ + header_len, buffer_len_ - header_len);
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
      draining_ = true;
      buffer_len_ = 0;
      return Step::NeedMore;
    }
    if (leftover > 0)
      std::memmove(buffer_, p, leftover);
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

    if (parent_->config_.follow_redirects && is_redirect &&
        slot.redirects < 5 && !location_.empty()) {
      // Same job, new path: queue it again behind everything else.
      slot.redirects++;
      if (location_.find("http") == 0) {
        size_t path_start = location_.find('/', 8);
        if (path_start != std::string::npos)
          slot.path.assign(location_, path_start);
        else
          slot.path = "/";
      } else {
        slot.path = location_;
      }
      if (count_ == slots_.size())
        slots_.emplace_back();
      std::swap(slots_[head_], slots_[count_]);
      count_++;
    } else {
      parent_->register_hit(slot.path, status, resp_size_);
    }
    head_++;
    responses_on_conn_++;

    if (resp_close_) {
      if (head_ < sent_ && responses_on_conn_ <= 1) {
        // Closed after a single response with more requests queued behind
        // it: this server doesn't do keep-alive, so pipelining only wastes
        // re-sends.
        depth_ = 1;
      }
      reset_connection();
      fill();
      if (count_ == 0) {
        timer_.cancel();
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
    std::string u = config_.proxy_url;
    proxy_port_ = "8080";
    if (u.find("http://") == 0)
      u = u.substr(7);
    else if (u.find("https://") == 0)
      u = u.substr(8);
    size_t colon = u.find(':');
    if (colon != std::string::npos) {
      proxy_host_ = u.substr(0, colon);
      proxy_port_ = u.substr(colon + 1);
    } else
      proxy_host_ = u;
  }

  // SNI must be a hostname; IP literals are not allowed in it.
  boost::system::error_code ip_ec;
  boost::asio::ip::make_address(host_, ip_ec);
  if (ip_ec)
    sni_host_ = host_;
  is_head_ = (config_.method == "HEAD");

  m_codes = parse_ranges(config_.match_codes);
  f_codes = parse_ranges(config_.filter_codes);
  m_sizes = parse_ranges(config_.match_sizes);
  f_sizes = parse_ranges(config_.filter_sizes);
}

std::string Fuzzer::hash_payload(const std::string &input,
                                 const std::string &algo) {
  const EVP_MD *md = EVP_get_digestbyname(algo.c_str());
  if (!md)
    return input;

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
  const EVP_MD *md = config_.mutator.empty()
                         ? nullptr
                         : EVP_get_digestbyname(config_.mutator.c_str());

  for (const auto &info : config_.wordlists) {
    std::ifstream file(info.path, std::ios::binary);
    if (!file.is_open())
      throw std::runtime_error("Failed to open wordlist: " + info.path);

    Wordlist wl;
    wl.keyword = info.keyword;
    wl.blob.assign(std::istreambuf_iterator<char>(file),
                   std::istreambuf_iterator<char>());

    const char *p = wl.blob.data();
    const char *const end = p + wl.blob.size();
    while (p < end) {
      const char *nl = static_cast<const char *>(std::memchr(p, '\n', end - p));
      const char *line_end = nl ? nl : end;
      size_t len = line_end - p;
      if (len > 0 && p[len - 1] == '\r')
        --len;
      if (len > 0)
        wl.words.emplace_back(p, len);
      p = line_end + 1;
    }

    if (md) {
      wl.mutated.reserve(wl.words.size());
      for (std::string_view w : wl.words)
        wl.mutated.push_back(hash_payload(std::string(w), config_.mutator));
    }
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
    }
  }
  wave_prefixes_.assign(1, std::string());
  total_jobs_ = template_count_;

  head_prefix_ = config_.method + " ";
  if (!proxy_host_.empty()) {
    head_prefix_ += (config_.is_https ? "https://" : "http://") + host_ + ":" +
                    port_;
  }
  std::string tail =
      " HTTP/1.1\r\nHost: " + host_ + "\r\nConnection: keep-alive\r\n";
  for (const auto &hdr : config_.headers)
    tail += hdr + "\r\n";

  path_tmpl_c_ = compile_template(path_template_);
  tail_tmpl_ = compile_template(tail);

  for (const auto &hdr : config_.headers)
    header_tmpls_.push_back(compile_template(hdr));
  const bool default_port = port_ == (config_.is_https ? "443" : "80");
  h2_authority_ = default_port ? host_ : host_ + ":" + port_;
  if (config_.pipeline > 0)
    h2_streams_ = config_.pipeline;
  body_tmpl_ = compile_template(config_.post_data);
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
                    const std::string_view *words,
                    std::string_view prefix) const {
  for (const auto &seg : t.segs) {
    out.append(seg.lit);
    if (seg.kw < 0)
      continue;
    std::string_view w = words[seg.kw];
    if (w.data() != nullptr) {
      out.append(prefix);
      out.append(w);
    } else {
      out.append(wordlists_[seg.kw].keyword); // not this job's keyword
    }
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

void Fuzzer::execute_fuzzing() {
  boost::asio::io_context temp_ioc;
  tcp::resolver temp_resolver(temp_ioc);
  resolved_endpoints_ =
      temp_resolver.resolve(proxy_host_.empty() ? host_ : proxy_host_,
                            proxy_port_.empty() ? port_ : proxy_port_);

  if (config_.http2 && !proxy_host_.empty()) {
    std::cerr << "[!] HTTP/2 through a proxy is not supported, using "
                 "HTTP/1.1\n";
    config_.http2 = false;
  }
  if (config_.http2 && config_.is_https && !probe_h2()) {
    std::cerr << "[!] Server did not negotiate HTTP/2, using HTTP/1.1\n";
    config_.http2 = false;
  }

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

  bool skip_root = false;
  run_auto_filter_sync("", skip_root);
  if (skip_root)
    return;

  int wave = 1;
  while (true) {
    if (!config_.live_mode && wave > 1) {
      std::cout << "\n[*] Starting Wave " << wave << " with " << total_jobs_
                << " jobs...\n";
    }

    unsigned int core_count = std::thread::hardware_concurrency();
    if (core_count == 0)
      core_count = 4;
    int os_threads = std::min((int)core_count, config_.threads);

    std::vector<std::shared_ptr<boost::asio::io_context>> io_contexts;
    for (int i = 0; i < os_threads; ++i) {
      io_contexts.push_back(std::make_shared<boost::asio::io_context>(1));
    }

    // Declared after io_contexts so sessions are destroyed first.
    std::vector<std::shared_ptr<void>> sessions;
    sessions.reserve(config_.threads);
    auto spawn = [&](auto tag, boost::asio::io_context &ioc) {
      using Session = typename decltype(tag)::type;
      auto session = std::make_shared<Session>(ioc, this);
      session->start();
      sessions.push_back(std::move(session));
    };
    for (int i = 0; i < config_.threads; ++i) {
      auto &ioc = *io_contexts[i % os_threads];
      if (config_.http2 && config_.is_https) {
        spawn(std::type_identity<
                  H2SessionImpl<boost::asio::ssl::stream<tcp::socket>>>{},
              ioc);
      } else if (config_.http2) {
        spawn(std::type_identity<H2SessionImpl<tcp::socket>>{}, ioc);
      } else if (config_.is_https) {
        spawn(std::type_identity<
                  FuzzSessionImpl<boost::asio::ssl::stream<tcp::socket>>>{},
              ioc);
      } else {
        spawn(std::type_identity<FuzzSessionImpl<tcp::socket>>{}, ioc);
      }
    }

    worker_threads.clear();
    for (int i = 0; i < os_threads; ++i) {
      worker_threads.emplace_back([ioc = io_contexts[i]]() { ioc->run(); });
    }

    for (auto &th : worker_threads) {
      if (th.joinable())
        th.join();
    }

    if (!config_.recursion || discovered_dirs.empty())
      break;

    wave_prefixes_.clear();

    std::vector<std::string> next_dirs;
    {
      std::lock_guard<std::mutex> lock(queue_mutex);
      next_dirs = discovered_dirs;
      discovered_dirs.clear();
    }

    for (std::string &base_dir : next_dirs) {
      if (!base_dir.empty() && base_dir[0] == '/')
        base_dir = base_dir.substr(1);
      if (!base_dir.empty() && base_dir.back() != '/')
        base_dir += "/";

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
    wave++;
  }
}

bool Fuzzer::get_next_job(size_t &idx) {
  thread_local size_t local_idx = 0;
  thread_local size_t local_end = 0;

  if (local_idx >= local_end) {
    local_idx = job_index.fetch_add(64, std::memory_order_relaxed);
    local_end = local_idx + 64;
  }

  if (local_idx >= total_jobs_) {
    local_end = 0;
    return false;
  }
  idx = local_idx++;
  return true;
}

bool Fuzzer::is_match(int status, size_t size) {
  if (!m_codes.empty() && m_codes.find(status) == m_codes.end())
    return false;
  if (!f_codes.empty() && f_codes.find(status) != f_codes.end())
    return false;
  if (!m_sizes.empty() && m_sizes.find(size) == m_sizes.end())
    return false;
  if (!f_sizes.empty() && f_sizes.find(size) != f_sizes.end())
    return false;

  if (config_.auto_filter) {
    if (dynamic_f_sizes.find(size) != dynamic_f_sizes.end())
      return false;
  }

  return true;
}

void Fuzzer::register_hit(const std::string &path, int status, size_t size) {
  if (!is_match(status, size))
    return;

  results_trie.insert(path, status, size);
  hit_count_.fetch_add(1, std::memory_order_relaxed);

  if (config_.recursion && (status == 301 || status == 302 || status == 403)) {
    int current_depth = std::count(path.begin(), path.end(), '/');
    if (current_depth <= config_.recursion_depth) {
      std::lock_guard<std::mutex> lock(queue_mutex);
      discovered_dirs.push_back(path);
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
  size_t done = final_line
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

ankerl::unordered_dense::set<int>
Fuzzer::parse_ranges(const std::string &input) {
  ankerl::unordered_dense::set<int> res;
  if (input.empty())
    return res;
  std::stringstream ss(input);
  std::string token;
  while (std::getline(ss, token, ',')) {
    size_t dash = token.find('-');
    if (dash != std::string::npos) {
      int start = std::stoi(token.substr(0, dash));
      int end = std::stoi(token.substr(dash + 1));
      for (int i = start; i <= end; ++i)
        res.insert(i);
    } else {
      res.insert(std::stoi(token));
    }
  }
  return res;
}

bool Fuzzer::probe_h2() {
  try {
    boost::asio::io_context ioc;
    boost::asio::ssl::stream<tcp::socket> sock(ioc, *ssl_ctx_);
    boost::asio::connect(sock.next_layer(), resolved_endpoints_);
    SSL *ssl = sock.native_handle();
    if (!sni_host_.empty())
      SSL_set_tlsext_host_name(ssl, sni_host_.c_str());
    static const unsigned char alpn[] = {2, 'h', '2', 8, 'h', 't', 't',
                                         'p', '/', '1', '.', '1'};
    SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
    sock.handshake(boost::asio::ssl::stream_base::client);
    const unsigned char *proto = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &proto, &len);
    return len == 2 && std::memcmp(proto, "h2", 2) == 0;
  } catch (...) {
    return false;
  }
}

void Fuzzer::run_auto_filter_sync(const std::string &base_dir,
                                  bool &skip_directory) {
  if (!config_.auto_filter)
    return;
  try {
    boost::asio::io_context sync_ioc;
    tcp::resolver resolver(sync_ioc);

    auto sync_connect_and_read = [&](const std::string &req,
                                     std::string &out_resp) -> bool {
      tcp::socket sock(sync_ioc);
      boost::asio::connect(
          sock, resolver.resolve(proxy_host_.empty() ? host_ : proxy_host_,
                                 proxy_port_.empty() ? port_ : proxy_port_));

      char buf[8192];
      size_t len = 0;
      boost::system::error_code ec;

      if (config_.is_https) {
        boost::asio::ssl::stream<tcp::socket> ssl_sock(std::move(sock),
                                                       *ssl_ctx_);
        if (!sni_host_.empty())
          SSL_set_tlsext_host_name(ssl_sock.native_handle(), sni_host_.c_str());
        (void)ssl_sock.handshake(boost::asio::ssl::stream_base::client, ec);
        if (ec)
          return false;
        boost::asio::write(ssl_sock, boost::asio::buffer(req), ec);
        len = ssl_sock.read_some(boost::asio::buffer(buf), ec);
      } else {
        boost::asio::write(sock, boost::asio::buffer(req), ec);
        len = sock.read_some(boost::asio::buffer(buf), ec);
      }

      if (len > 0) {
        out_resp.assign(buf, len);
        return true;
      }
      return false;
    };

    std::string dir_req = config_.method + " /" + base_dir + " HTTP/1.1\r\n" +
                          "Host: " + host_ + "\r\n" +
                          "Connection: keep-alive\r\n\r\n";

    std::string resp;
    if (sync_connect_and_read(dir_req, resp)) {
      if (resp.find("Index of /") != std::string::npos ||
          resp.find("<title>Index of") != std::string::npos) {
        if (config_.live_mode) {
          live_log("Directory listing at /" + base_dir +
                   ": took its links, skipped fuzzing it");
        } else {
          std::cout << "=> Directory listing for /"
                    << (base_dir.empty() ? "" : base_dir)
                    << " (extracting links and skipping fuzzing)\n";
        }
        skip_directory = true;

        size_t pos = 0;
        while ((pos = resp.find("<a href=\"", pos)) != std::string::npos) {
          pos += 9;
          size_t end_pos = resp.find("\"", pos);
          if (end_pos != std::string::npos) {
            std::string link = resp.substr(pos, end_pos - pos);

            if (link.find("?") == std::string::npos && link.find("/") != 0 &&
                link.find("http") != 0 && link != "../" && link != "./" &&
                !link.empty()) {

              std::string full_path = "/" + base_dir + link;
              bool is_dir = false;
              if (full_path.back() == '/') {
                full_path.pop_back();
                is_dir = true;
              }

              register_hit(full_path, is_dir ? 301 : 200, 0);
            }
          }
        }
      }
    }

    if (!skip_directory) {
      std::string random_path = "/" + base_dir + "RANDOM_JUNK_1337_XYZ_ASDF";
      std::string req = config_.method + " " + random_path + " HTTP/1.1\r\n" +
                        "Host: " + host_ + "\r\n" + "Connection: close\r\n\r\n";

      if (sync_connect_and_read(req, resp)) {
        int minor_version = 0, status = 0;
        const char *msg = nullptr;
        size_t msg_len = 0;
        struct phr_header headers[32];
        size_t num_headers = 32;

        int header_len = phr_parse_response(resp.c_str(), resp.length(),
                                            &minor_version, &status, &msg,
                                            &msg_len, headers, &num_headers, 0);
        if (header_len > 0) {
          size_t content_length = 0;
          bool has_cl = false;
          for (size_t i = 0; i < num_headers; ++i) {
            if (headers[i].name_len == 14 &&
                strncasecmp(headers[i].name, "Content-Length", 14) == 0) {
              size_t cl = 0;
              for (size_t j = 0; j < headers[i].value_len; ++j) {
                if (headers[i].value[j] >= '0' && headers[i].value[j] <= '9')
                  cl = cl * 10 + (headers[i].value[j] - '0');
              }
              content_length = cl;
              has_cl = true;
            }
          }
          // HTTP/2 has no header bytes on the wire to count, so there the
          // size is the body alone. Keep the filter in the same unit.
          size_t body_size =
              has_cl ? content_length : resp.length() - header_len;
          size_t total_size =
              config_.http2 ? body_size : header_len + body_size;

          std::lock_guard<std::mutex> lock(queue_mutex);
          if (dynamic_f_sizes.find(total_size) == dynamic_f_sizes.end()) {
            dynamic_f_sizes.insert(total_size);
            if (config_.live_mode) {
              live_log("Auto-filter: /" + base_dir + " answers unknown paths with " +
                       std::to_string(status) + " (" + std::to_string(total_size) +
                       " bytes); hiding responses of that size");
            } else {
              std::cout << status << "      " << config_.method
                        << "        -l       -w      " << total_size
                        << "c Auto-filtering found " << status
                        << "-like response and created new filter; toggle off "
                           "with --dont-filter\n";
            }
          }
        }
      }
    }
  } catch (...) {
  }
}
