// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#pragma once
// HTTP/2 session. Included by fuzzer.cpp only (it needs Fuzzer's internals).
//
// One connection carries up to `depth_` requests at once as independent
// streams, so a slow response does not hold up the ones behind it (unlike
// HTTP/1.1 pipelining) and servers support it by design. Framing, HPACK and
// flow control are nghttp2's job; this class feeds it bytes and jobs.

#include "fuzzer.hpp"
#include <charconv>
#include <cstring>
#include <nghttp2/nghttp2.h>
#include <sys/types.h>
#include <type_traits>

// nghttp2 1.60 introduced nghttp2_ssize and the "2" variants of these calls.
// Ubuntu 24.04 and Debian 12 ship older versions, where the plain names do the
// same thing.
#if NGHTTP2_VERSION_NUM < 0x013c00
using nghttp2_ssize = ssize_t;
using nghttp2_data_provider2 = nghttp2_data_provider;
#define nghttp2_submit_request2 nghttp2_submit_request
#define nghttp2_session_mem_send2 nghttp2_session_mem_send
#define nghttp2_session_mem_recv2 nghttp2_session_mem_recv
#endif

// Header list of one request. The entries of `nv` point into the other members
// and into the path they were built from.
struct Fuzzer::H2Head {
  std::vector<std::string> lines;
  std::string authority;
  char length[24];
  std::vector<nghttp2_nv> nv;

  void add(std::string_view name, std::string_view value) {
    nv.push_back({reinterpret_cast<uint8_t *>(const_cast<char *>(name.data())),
                  reinterpret_cast<uint8_t *>(const_cast<char *>(value.data())),
                  name.size(), value.size(), NGHTTP2_NV_FLAG_NONE});
  }
};

inline void Fuzzer::build_h2_head(H2Head &head, const Auth &auth,
                                  const std::string_view *words,
                                  const std::string &path,
                                  size_t body_size) const {
  // Not allowed in HTTP/2, or supplied by us.
  auto is_connection_header = [](std::string_view name) {
    return name == "host" || name == "connection" || name == "keep-alive" ||
           name == "proxy-connection" || name == "transfer-encoding" ||
           name == "upgrade" || name == "content-length";
  };

  head.nv.clear();
  head.add(":method", config_.method);
  head.add(":scheme", config_.is_https ? "https" : "http");
  head.authority.clear();
  expand(h2_authority_, head.authority, words);
  head.add(":authority", head.authority);
  head.add(":path", path);

  head.lines.resize(auth.headers.size());
  for (size_t h = 0; h < auth.headers.size(); ++h) {
    std::string &line = head.lines[h];
    line.clear();
    expand(auth.headers[h], line, words);
    size_t colon = line.find(':');
    if (colon == std::string::npos || colon == 0)
      continue;
    for (size_t k = 0; k < colon; ++k) // HTTP/2 wants lowercase names
      line[k] =
          static_cast<char>(std::tolower(static_cast<unsigned char>(line[k])));
    std::string_view name(line.data(), colon);
    std::string_view value(line.data() + colon + 1, line.size() - colon - 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
      value.remove_prefix(1);
    if (!is_connection_header(name))
      head.add(name, value);
  }
  if (body_size > 0) {
    int n = snprintf(head.length, sizeof(head.length), "%zu", body_size);
    head.add("content-length", std::string_view(head.length, n));
  }
}

template <typename Stream> class Fuzzer::H2SessionImpl {
  static constexpr bool kIsTls = !std::is_same_v<Stream, tcp::socket>;

  enum class SlotState : uint8_t { Free, Pending, Active };

  // A job owned by this session. Pending = must be (re)submitted,
  // Active = a stream is open for it.
  struct Slot {
    SlotState state = SlotState::Free;
    size_t job = 0;
    std::string path;
    std::string body;
    size_t body_off = 0;
    std::string location;
    int32_t stream_id = 0;
    int status = 0;
    size_t size = 0; // response body bytes
    std::optional<size_t> length; // Content-Length, if the server sent one
    bool in_body = false;         // final response head received
    bool body_timed_out = false;  // gave up on the body, head is usable
    std::chrono::steady_clock::time_point body_start;
    int redirects = 0;
    int retries = 0;
    int new_sessions = 0; // times it was sent again after a new login
    unsigned login = 0;   // login it was sent with
  };

  struct SessionDeleter {
    void operator()(nghttp2_session *s) const { nghttp2_session_del(s); }
  };

public:
  H2SessionImpl(boost::asio::io_context &ioc, Fuzzer *parent, Target &target,
                Siblings &)
      : ioc_(ioc), timer_(ioc), parent_(parent), target_(target),
        words_(parent->wordlists_.size()),
        slots_(static_cast<size_t>(parent->h2_streams_)) {
    free_.reserve(slots_.size());
    for (size_t i = slots_.size(); i-- > 0;)
      free_.push_back(static_cast<uint32_t>(i));
    make_stream();
  }

  H2SessionImpl(const H2SessionImpl &) = delete;
  H2SessionImpl &operator=(const H2SessionImpl &) = delete;

  void start() {
    last_progress_ = std::chrono::steady_clock::now();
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
  std::unique_ptr<nghttp2_session, SessionDeleter> h2_;

  std::vector<std::string_view> words_; // scratch: one job's word per list
  std::string_view prefix_;
  std::vector<Slot> slots_;    // fixed size, so Slot pointers stay valid
  std::vector<uint32_t> free_; // indices of Free slots
  size_t active_ = 0;          // slots with an open stream

  H2Head head_;

  char buffer_[16384];
  std::string out_;      // bytes handed to async_write
  bool reading_ = false; // an async read is outstanding
  bool writing_ = false; // an async write is outstanding
  bool broken_ = false;  // connection is being torn down
  bool penalize_ = false;
  bool goaway_ = false; // no new streams on this connection
  bool done_ = false;
  // Last time a response head arrived or a stream finished. Body data does not
  // count: each body has its own limit, so a trickling one can't keep the
  // connection alive.
  std::chrono::steady_clock::time_point last_progress_;

  size_t owned() const { return slots_.size() - free_.size(); }

  void make_stream() {
    if constexpr (kIsTls) {
      stream_.emplace(ioc_, *parent_->ssl_ctx_);
      SSL *ssl = stream_->native_handle();
      if (!parent_->sni_host_.empty())
        SSL_set_tlsext_host_name(ssl, parent_->sni_host_.c_str());
      static const unsigned char alpn[] = {2, 'h', '2'};
      SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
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

  void start_timeout_heartbeat() {
    timer_.expires_after(std::chrono::seconds(1));
    timer_.async_wait([this](const boost::system::error_code &ec) {
      if (ec || done_)
        return;
      const auto now = std::chrono::steady_clock::now();
      const auto limit = std::chrono::seconds(parent_->config_.timeout);

      bool reading_bodies = false;
      bool cancelled = false;
      for (Slot &slot : slots_) {
        if (slot.state != SlotState::Active || !slot.in_body ||
            slot.body_timed_out)
          continue;
        if (now - slot.body_start < limit) {
          reading_bodies = true;
          continue;
        }
        slot.body_timed_out = true;
        cancelled = true;
        nghttp2_submit_rst_stream(h2_.get(), NGHTTP2_FLAG_NONE, slot.stream_id,
                                  NGHTTP2_CANCEL);
      }

      if (!reading_bodies && !cancelled && now - last_progress_ >= limit) {
        // Only close: the outstanding operation fails and fail() takes over.
        boost::system::error_code ignored;
        lowest_layer().close(ignored);
        return;
      }
      start_timeout_heartbeat();
      if (cancelled)
        flush();
    });
  }

  // ---- connection lifecycle ------------------------------------------------

  // Tears the connection down. A read and a write can be outstanding at the
  // same time, so the actual restart waits until both handlers have run.
  void fail(bool penalize) {
    if (!broken_) {
      broken_ = true;
      penalize_ = penalize;
      boost::system::error_code ignored;
      lowest_layer().close(ignored);
    }
    if (reading_ || writing_)
      return;

    timer_.cancel();
    h2_.reset();
    make_stream();
    active_ = 0;
    for (size_t i = 0; i < slots_.size(); ++i) {
      Slot &slot = slots_[i];
      if (slot.state == SlotState::Free)
        continue;
      slot.state = SlotState::Pending;
      // A graceful shutdown (GOAWAY) is not the jobs' fault.
      if (penalize_ && ++slot.retries > 3) {
        release(i);
        parent_->note_dropped(slot.job);
      }
    }
    broken_ = false;
    goaway_ = false;

    if (owned() == 0 && !take_job()) {
      done_ = true;
      return;
    }
    start();
  }

  void finish() {
    done_ = true;
    timer_.cancel();
    boost::system::error_code ignored;
    lowest_layer().close(ignored);
  }

  void on_connect(const boost::system::error_code &ec) {
    if (ec) {
      fail(true);
      return;
    }
    boost::system::error_code opt_ec;
    lowest_layer().set_option(tcp::no_delay(true), opt_ec);

    if constexpr (kIsTls) {
      stream_->async_handshake(boost::asio::ssl::stream_base::client,
                               [this](const boost::system::error_code &e) {
                                 const unsigned char *proto = nullptr;
                                 unsigned int len = 0;
                                 if (!e)
                                   SSL_get0_alpn_selected(
                                       stream_->native_handle(), &proto, &len);
                                 if (e || len != 2 ||
                                     std::memcmp(proto, "h2", 2) != 0)
                                   fail(true);
                                 else
                                   open_session();
                               });
    } else {
      open_session(); // cleartext: HTTP/2 with prior knowledge
    }
  }

  void open_session() {
    nghttp2_session_callbacks *cbs = nullptr;
    nghttp2_session_callbacks_new(&cbs);
    nghttp2_session_callbacks_set_on_header_callback(cbs, &on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &on_data);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs,
                                                           &on_stream_close);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &on_frame_recv);
    nghttp2_session *raw = nullptr;
    int rv = nghttp2_session_client_new(&raw, cbs, this);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
      fail(true);
      return;
    }
    h2_.reset(raw);

    // Bodies are only counted, so give the server plenty of window.
    const nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}};
    nghttp2_submit_settings(h2_.get(), NGHTTP2_FLAG_NONE, settings, 2);
    nghttp2_session_set_local_window_size(h2_.get(), NGHTTP2_FLAG_NONE, 0,
                                          1 << 24);

    for (size_t i = 0; i < slots_.size(); ++i) {
      if (slots_[i].state == SlotState::Pending)
        submit(i);
    }
    fill();
    if (owned() == 0) {
      finish();
      return;
    }
    do_read();
    flush();
  }

  // ---- jobs ------------------------------------------------------------------

  void release(size_t i) {
    slots_[i].state = SlotState::Free;
    free_.push_back(static_cast<uint32_t>(i));
  }

  // Claims one job into a free slot (left Pending). False if none are left.
  bool take_job() {
    if (free_.empty())
      return false;
    size_t idx;
    if (!parent_->get_next_job(idx))
      return false;
    Slot &slot = slots_[free_.back()];
    free_.pop_back();
    slot.state = SlotState::Pending;
    slot.job = idx;
    slot.redirects = 0;
    slot.retries = 0;
    slot.new_sessions = 0;
    parent_->render_path(idx, words_.data(), slot.path);
    return true;
  }

  // Opens streams for fresh jobs until every slot is in use.
  void fill() {
    while (!goaway_ && !free_.empty()) {
      size_t i = free_.back();
      if (!take_job())
        break;
      submit(i);
    }
  }

  // Opens a stream for slot i. On failure the slot stays Pending and the
  // connection is retired.
  void submit(size_t i) {
    Slot &slot = slots_[i];
    if (goaway_)
      return;
    if (parent_->words_outside_path_)
      parent_->resolve_job(slot.job, words_.data(), prefix_);

    slot.body.clear();
    const Auth &auth = *target_.auth.load(std::memory_order_acquire);
    slot.login = auth.login;
    parent_->expand(auth.body, slot.body, words_.data());
    slot.body_off = 0;
    parent_->build_h2_head(head_, auth, words_.data(), slot.path,
                           slot.body.size());
    nghttp2_data_provider2 provider{};
    provider.source.ptr = &slot;
    provider.read_callback = &read_body;

    slot.status = 0;
    slot.size = 0;
    slot.length.reset();
    slot.in_body = false;
    slot.body_timed_out = false;
    slot.location.clear();

    int32_t stream_id = nghttp2_submit_request2(
        h2_.get(), nullptr, head_.nv.data(), head_.nv.size(),
        slot.body.empty() ? nullptr : &provider,
        reinterpret_cast<void *>(static_cast<uintptr_t>(i + 1)));
    if (stream_id < 0) {
      goaway_ = true; // e.g. stream ids exhausted; finish up and reconnect
      return;
    }
    slot.stream_id = stream_id;
    slot.state = SlotState::Active;
    active_++;
  }

  void stream_closed(size_t i, uint32_t error_code) {
    Slot &slot = slots_[i];
    active_--;
    last_progress_ = std::chrono::steady_clock::now();

    if (slot.body_timed_out) {
      // We cancelled it ourselves: the status is good, the body was endless or
      // very slow. Use the announced size, or what came so far.
      slot.size = slot.length.value_or(slot.size);
    } else if (error_code != NGHTTP2_NO_ERROR) {
      // REFUSED_STREAM means the server never looked at it: free retry.
      slot.state = SlotState::Pending;
      if (error_code != NGHTTP2_REFUSED_STREAM && ++slot.retries > 3) {
        release(i);
        parent_->note_dropped(slot.job);
        fill();
        return;
      }
      submit(i);
      return;
    }

    const int status = slot.status;
    if (slot.login > 0 && slot.new_sessions < 3 &&
        parent_->looks_logged_out(status, slot.location) &&
        parent_->session_lost(target_, slot.login)) {
      slot.new_sessions++;
      slot.redirects = 0;
      parent_->render_path(slot.job, words_.data(), slot.path);
      slot.state = SlotState::Pending;
      submit(i);
      return;
    }
    const bool is_redirect =
        status == 301 || status == 302 || status == 307 || status == 308;
    if (parent_->config_.follow_redirects && is_redirect &&
        slot.redirects < 5 && !slot.location.empty()) {
      slot.redirects++;
      slot.path = resolve_location(slot.path, slot.location);
      slot.state = SlotState::Pending;
      submit(i);
      return;
    }

    parent_->register_hit(slot.path, status, slot.size, slot.job);
    release(i);
    fill();
  }

  // ---- nghttp2 callbacks -------------------------------------------------------

  Slot *slot_of(int32_t stream_id, size_t *index = nullptr) {
    void *ud = nghttp2_session_get_stream_user_data(h2_.get(), stream_id);
    if (!ud)
      return nullptr;
    size_t i = reinterpret_cast<uintptr_t>(ud) - 1;
    if (index)
      *index = i;
    return &slots_[i];
  }

  static int on_header(nghttp2_session *, const nghttp2_frame *frame,
                       const uint8_t *name, size_t namelen,
                       const uint8_t *value, size_t valuelen, uint8_t,
                       void *user_data) {
    auto *self = static_cast<H2SessionImpl *>(user_data);
    if (frame->hd.type != NGHTTP2_HEADERS)
      return 0;
    Slot *slot = self->slot_of(frame->hd.stream_id);
    if (!slot)
      return 0;
    if (namelen == 7 && std::memcmp(name, ":status", 7) == 0) {
      int status = 0;
      for (size_t i = 0; i < valuelen; ++i)
        status = status * 10 + (value[i] - '0');
      slot->status = status;
    } else if (namelen == 8 && std::memcmp(name, "location", 8) == 0 &&
               self->parent_->keep_location_) {
      slot->location.assign(reinterpret_cast<const char *>(value), valuelen);
    } else if (namelen == 14 && std::memcmp(name, "content-length", 14) == 0) {
      size_t v = 0;
      const char *p = reinterpret_cast<const char *>(value);
      if (std::from_chars(p, p + valuelen, v).ec == std::errc())
        slot->length = v;
    }
    return 0;
  }

  static int on_data(nghttp2_session *, uint8_t, int32_t stream_id,
                     const uint8_t *, size_t len, void *user_data) {
    auto *self = static_cast<H2SessionImpl *>(user_data);
    if (Slot *slot = self->slot_of(stream_id))
      slot->size += len;
    return 0;
  }

  static int on_stream_close(nghttp2_session *, int32_t stream_id,
                             uint32_t error_code, void *user_data) {
    auto *self = static_cast<H2SessionImpl *>(user_data);
    size_t i;
    if (self->slot_of(stream_id, &i))
      self->stream_closed(i, error_code);
    return 0;
  }

  static int on_frame_recv(nghttp2_session *, const nghttp2_frame *frame,
                           void *user_data) {
    auto *self = static_cast<H2SessionImpl *>(user_data);
    if (frame->hd.type == NGHTTP2_GOAWAY) {
      self->goaway_ = true;
    } else if (frame->hd.type == NGHTTP2_HEADERS) {
      Slot *slot = self->slot_of(frame->hd.stream_id);
      if (slot && slot->status >= 200 && !slot->in_body) {
        slot->in_body = true;
        slot->body_start = std::chrono::steady_clock::now();
        self->last_progress_ = slot->body_start;
      }
    }
    return 0;
  }

  static nghttp2_ssize read_body(nghttp2_session *, int32_t, uint8_t *buf,
                                 size_t length, uint32_t *data_flags,
                                 nghttp2_data_source *source, void *) {
    Slot *slot = static_cast<Slot *>(source->ptr);
    size_t n = std::min(length, slot->body.size() - slot->body_off);
    std::memcpy(buf, slot->body.data() + slot->body_off, n);
    slot->body_off += n;
    if (slot->body_off == slot->body.size())
      *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return static_cast<nghttp2_ssize>(n);
  }

  // ---- I/O -----------------------------------------------------------------------

  // Sends whatever nghttp2 has queued (new requests, window updates, ...).
  void flush() {
    if (writing_ || broken_ || done_)
      return;
    out_.clear();
    while (out_.size() < 65536) {
      const uint8_t *data;
      nghttp2_ssize n = nghttp2_session_mem_send2(h2_.get(), &data);
      if (n < 0) {
        fail(true);
        return;
      }
      if (n == 0)
        break;
      out_.append(reinterpret_cast<const char *>(data),
                  static_cast<size_t>(n));
    }
    if (out_.empty()) {
      if (owned() == 0)
        finish(); // the last stream was cancelled, nothing else will arrive
      return;
    }
    writing_ = true;
    boost::asio::async_write(
        *stream_, boost::asio::buffer(out_),
        [this](const boost::system::error_code &ec, std::size_t) {
          writing_ = false;
          if (done_)
            return;
          if (ec || broken_) {
            fail(!goaway_);
            return;
          }
          flush();
        });
  }

  void do_read() {
    reading_ = true;
    stream_->async_read_some(
        boost::asio::buffer(buffer_, sizeof(buffer_)),
        [this](const boost::system::error_code &ec, std::size_t n) {
          reading_ = false;
          if (done_)
            return;
          if (ec || broken_) {
            fail(!goaway_);
            return;
          }
          on_read(n);
        });
  }

  void on_read(std::size_t n) {
    nghttp2_ssize rv = nghttp2_session_mem_recv2(
        h2_.get(), reinterpret_cast<const uint8_t *>(buffer_), n);
    if (rv < 0) {
      fail(true);
      return;
    }
    if (goaway_ && active_ == 0) {
      fail(false); // server is done with this connection: open a new one
      return;
    }
    if (owned() == 0) {
      finish();
      return;
    }
    do_read(); // before flush(), which may tear the connection down
    flush();
  }
};
