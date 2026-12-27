#include "fuzzer.hpp"
#include "h2_session.hpp"
#include <charconv>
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
    phase_start_ = std::chrono::steady_clock::now();
    body_timed_out_ = false;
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
  bool body_timed_out_ = false; // gave up on the body, headers are usable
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
      parent_->resolve_job(idx, words_.data(), prefix_);
      slot.path.assign(prefix_);
      parent_->expand(parent_->path_tmpl_c_, slot.path, words_.data());
    }
  }

  void start_timeout_heartbeat() {
    timer_.expires_after(std::chrono::seconds(1));
    timer_.async_wait([this](const boost::system::error_code &ec) {
      if (ec)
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
      parent_->expand(parent_->tail_tmpl_, request_buf_, words_.data());

      body_buf_.clear();
      parent_->expand(parent_->body_tmpl_, body_buf_, words_.data());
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
        boost::asio::buffer(buffer_ + buffer_len_,
                            sizeof(buffer_) - buffer_len_),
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
      if (!draining_)
        phase_start_ = std::chrono::steady_clock::now();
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

    if (wl.words.empty())
      throw std::runtime_error("Wordlist is empty: " + info.path);

    if (mutate) {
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
    } else {
      throw std::runtime_error("Unknown mode: " + config_.mode +
                               " (use clusterbomb, pitchfork or sniper)");
    }
  }
  total_jobs_ = template_count_;

  head_prefix_ = config_.method + " ";
  if (!proxy_host_.empty()) {
    head_prefix_ += (config_.is_https ? "https://" : "http://") + host_ + ":" +
                    port_;
  }
  const bool default_port = port_ == (config_.is_https ? "443" : "80");
  std::string authority = default_port ? host_ : host_ + ":" + port_;
  std::string host_line = "Host: " + authority + "\r\n";
  for (const auto &hdr : config_.headers) {
    if (hdr.size() >= 5 && strncasecmp(hdr.c_str(), "Host:", 5) == 0) {
      host_line.clear(); // the user's own Host header replaces ours
      size_t start = hdr.find_first_not_of(" \t", 5);
      authority = start == std::string::npos ? "" : hdr.substr(start);
    }
  }
  std::string tail =
      " HTTP/1.1\r\n" + host_line + "Connection: keep-alive\r\n";
  for (const auto &hdr : config_.headers)
    tail += hdr + "\r\n";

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
  wave_prefixes_.assign(1, root_dir_);
  seen_dirs_.insert(root_dir_);
  tail_tmpl_ = compile_template(tail);

  for (const auto &hdr : config_.headers)
    header_tmpls_.push_back(compile_template(hdr));
  h2_authority_ = compile_template(authority);
  if (config_.pipeline > 0)
    h2_streams_ = config_.pipeline;
  body_tmpl_ = compile_template(config_.post_data);

  for (size_t k = 0; k < wordlists_.size(); ++k) {
    const int kw = static_cast<int>(k);
    if (path_tmpl_c_.uses(kw)) {
      path_has_keyword_ = true;
    } else if (tail_tmpl_.uses(kw) || body_tmpl_.uses(kw)) {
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
  run_auto_filter_sync(root_dir_, skip_root);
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
    if (dynamic_filters_.find(filter_key(status, size)) !=
        dynamic_filters_.end())
      return false;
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
  if (!is_match(status, size))
    return;

  // Words that went into a header or the body are not visible in the path.
  const bool labelled = job != kNoJob && !label_keywords_.empty();
  const std::string label = labelled ? label_hit(raw_path, job) : std::string();
  const std::string &path = labelled ? label : raw_path;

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
  auto number = [&](std::string_view t) {
    int v = 0;
    auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), v);
    if (ec != std::errc() || end != t.data() + t.size() || v < 0)
      throw std::runtime_error("Invalid number or range: " + input);
    return v;
  };
  std::stringstream ss(input);
  std::string token;
  while (std::getline(ss, token, ',')) {
    token.erase(0, token.find_first_not_of(" \t"));
    token.erase(token.find_last_not_of(" \t") + 1);
    size_t dash = token.find('-');
    if (dash != std::string::npos) {
      int start = number(std::string_view(token).substr(0, dash));
      int end = number(std::string_view(token).substr(dash + 1));
      if (start > end)
        throw std::runtime_error("Invalid number or range: " + input);
      for (int64_t i = start; i <= end; ++i)
        res.insert(static_cast<int>(i));
    } else {
      res.insert(number(token));
    }
  }
  return res;
}

// Blocking connection used before a scan starts. Everything it does, from
// connect to the last read, has to finish within --timeout seconds.
class Fuzzer::ProbeConnection {
public:
  explicit ProbeConnection(Fuzzer &f)
      : f_(f), sock_(ioc_), deadline_(std::chrono::steady_clock::now() +
                                      std::chrono::seconds(f.config_.timeout)) {
  }

  bool open(bool offer_h2 = false) {
    auto ec = run([&](auto done) {
      boost::asio::async_connect(
          sock_, f_.resolved_endpoints_,
          [done](const boost::system::error_code &e, const tcp::endpoint &) {
            done(e, 0);
          });
    });
    if (ec)
      return false;
    if (!f_.config_.is_https)
      return true;

    tls_.emplace(sock_, *f_.ssl_ctx_);
    SSL *ssl = tls_->native_handle();
    if (!f_.sni_host_.empty())
      SSL_set_tlsext_host_name(ssl, f_.sni_host_.c_str());
    if (offer_h2) {
      static const unsigned char alpn[] = {2,   'h', '2', 8,   'h', 't',
                                           't', 'p', '/', '1', '.', '1'};
      SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
    }
    ec = run([&](auto done) {
      tls_->async_handshake(
          boost::asio::ssl::stream_base::client,
          [done](const boost::system::error_code &e) { done(e, 0); });
    });
    return !ec;
  }

  bool negotiated_h2() {
    const unsigned char *proto = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(tls_->native_handle(), &proto, &len);
    return len == 2 && std::memcmp(proto, "h2", 2) == 0;
  }

  // Sends one request and reads the whole response. Sizes are counted the way
  // the scan counts them, so they can be compared directly.
  std::optional<ProbeResult> request(const std::string &req) {
    auto ec = run([&](auto done) {
      auto buf = boost::asio::buffer(req);
      if (tls_)
        boost::asio::async_write(*tls_, buf, done);
      else
        boost::asio::async_write(sock_, buf, done);
    });
    if (ec)
      return std::nullopt;

    ProbeResult res;
    std::string head;
    char buf[16384];
    size_t header_len = 0;
    size_t wire_body = 0; // body bytes including chunk framing
    size_t body_size = 0; // body bytes proper
    std::optional<size_t> length;
    bool chunked = false;
    phr_chunked_decoder decoder{};
    decoder.consume_trailer = 1;

    // Returns true once the body is complete.
    auto take_body = [&](char *p, size_t n) {
      if (length)
        n = std::min(n, *length - body_size);
      size_t decoded = n;
      bool done = false;
      if (chunked && n > 0) {
        ssize_t r = phr_decode_chunked(&decoder, p, &decoded);
        if (r == -1)
          return true;
        done = r >= 0;
        n -= done ? static_cast<size_t>(r) : 0;
      }
      wire_body += n;
      body_size += decoded;
      if (res.body.size() < kMaxProbeBody)
        res.body.append(p, std::min(decoded, kMaxProbeBody - res.body.size()));
      return done || (length && body_size == *length);
    };

    for (bool complete = false; !complete;) {
      size_t n = 0;
      ec = run(
          [&](auto done) {
            if (tls_)
              tls_->async_read_some(boost::asio::buffer(buf), done);
            else
              sock_.async_read_some(boost::asio::buffer(buf), done);
          },
          &n);
      if (ec) {
        // Only a body without a length may end with the connection.
        const bool eof = ec == boost::asio::error::eof ||
                         ec == boost::asio::ssl::error::stream_truncated;
        if (header_len > 0 && eof && !length && !chunked)
          break;
        return std::nullopt;
      }
      if (header_len > 0) {
        complete = take_body(buf, n);
        continue;
      }

      head.append(buf, n);
      for (;;) {
        int minor = 0, status = 0;
        const char *msg = nullptr;
        size_t msg_len = 0;
        phr_header headers[64];
        size_t num_headers = 64;
        int r = phr_parse_response(head.data(), head.size(), &minor, &status,
                                   &msg, &msg_len, headers, &num_headers, 0);
        if (r == -1 || (r == -2 && head.size() > 65536))
          return std::nullopt;
        if (r == -2)
          break; // need more
        if (status >= 100 && status < 200 && status != 101) {
          head.erase(0, r);
          continue;
        }
        header_len = r;
        res.status = status;
        for (size_t i = 0; i < num_headers; ++i) {
          std::string_view name(headers[i].name, headers[i].name_len);
          std::string_view value(headers[i].value, headers[i].value_len);
          if (name.size() == 14 &&
              strncasecmp(name.data(), "Content-Length", 14) == 0) {
            size_t v = 0;
            std::from_chars(value.data(), value.data() + value.size(), v);
            length = v;
          } else if (name.size() == 17 &&
                     strncasecmp(name.data(), "Transfer-Encoding", 17) == 0) {
            chunked = value.size() >= 7 &&
                      strncasecmp(value.data(), "chunked", 7) == 0;
          }
        }
        if (f_.is_head_ || status == 204 || status == 304) {
          chunked = false;
          length = 0;
        } else if (chunked) {
          length.reset();
        }
        complete = take_body(head.data() + header_len, head.size() - header_len);
        break;
      }
    }

    // HTTP/2 has no header bytes on the wire to count, so there the size is
    // the body alone.
    res.size = f_.config_.http2 ? body_size : header_len + wire_body;
    return res;
  }

private:
  static constexpr size_t kMaxProbeBody = 1 << 20;

  Fuzzer &f_;
  boost::asio::io_context ioc_;
  tcp::socket sock_;
  std::optional<boost::asio::ssl::stream<tcp::socket &>> tls_;
  std::chrono::steady_clock::time_point deadline_;

  // Runs one async operation to completion or until the deadline.
  template <typename Start>
  boost::system::error_code run(Start start, size_t *transferred = nullptr) {
    boost::system::error_code result = boost::asio::error::timed_out;
    bool finished = false;
    start([&](const boost::system::error_code &ec, size_t n) {
      finished = true;
      result = ec;
      if (transferred)
        *transferred = n;
    });
    ioc_.restart();
    ioc_.run_until(deadline_);
    if (!finished) {
      boost::system::error_code ignored;
      sock_.close(ignored);
      ioc_.restart();
      ioc_.run(); // let the cancelled handler finish while `result` is alive
      return boost::asio::error::timed_out;
    }
    return result;
  }
};

bool Fuzzer::probe_h2() {
  ProbeConnection conn(*this);
  return conn.open(true) && conn.negotiated_h2();
}

std::optional<Fuzzer::ProbeResult>
Fuzzer::probe(const std::string &path, const std::vector<std::string_view> &words,
              bool with_body) {
  // Same request line, headers and body as the scan itself. Anything that
  // differs (a missing cookie, another Connection header) can change the
  // response and with it the size the filter learns.
  std::string req = head_prefix_ + path;
  expand(tail_tmpl_, req, words.data());
  std::string body;
  if (with_body)
    expand(body_tmpl_, body, words.data());
  if (!body.empty())
    req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  req += "\r\n" + body;

  ProbeConnection conn(*this);
  if (!conn.open())
    return std::nullopt;
  return conn.request(req);
}

void Fuzzer::notice(const std::string &msg) {
  if (config_.live_mode)
    live_log(msg);
  else
    std::cout << msg << "\n";
}

void Fuzzer::run_auto_filter_sync(const std::string &base_dir,
                                  bool &skip_directory) {
  if (!config_.auto_filter)
    return;

  const std::vector<std::string_view> junk(wordlists_.size(),
                                           "RANDOM_JUNK_1337_XYZ_ASDF");

  // A directory index already lists what brute force would look for. That only
  // helps when it is paths that are being fuzzed.
  if (path_has_keyword_) {
    auto res = probe(base_dir, junk, false);
    if (res && (res->body.find("Index of /") != std::string::npos ||
                res->body.find("<title>Index of") != std::string::npos)) {
      notice("Directory listing at " + base_dir +
             ": took its links, skipped fuzzing it");
      skip_directory = true;
      take_listing_links(base_dir, res->body);
      return;
    }
  }

  std::string path = base_dir;
  expand(path_tmpl_c_, path, junk.data());
  auto res = probe(path, junk, true);
  if (!res) {
    notice("Auto-filter: no usable answer for " + path + " within " +
           std::to_string(config_.timeout) + " s, continuing without a filter");
    return;
  }
  if (dynamic_filters_.insert(filter_key(res->status, res->size)).second) {
    notice("Auto-filter: " + path + " answered " +
           std::to_string(res->status) + " (" + std::to_string(res->size) +
           " bytes); hiding responses like that. Turn off with --dont-filter");
  }
}

void Fuzzer::take_listing_links(const std::string &base_dir,
                                const std::string &html) {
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

    std::string full_path = base_dir + link;
    bool is_dir = full_path.back() == '/';
    if (is_dir)
      full_path.pop_back();
    register_hit(full_path, is_dir ? 301 : 200, 0, kNoJob);
  }
}
