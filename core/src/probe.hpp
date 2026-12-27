// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#pragma once
// The blocking HTTP client behind everything that is not the scan itself: the
// auto-filter, logging in, health checks and crash triage.

#include "fuzzer.hpp"
#include "h2_session.hpp"
#include <charconv>
#include <chrono>
#include <cstring>

inline constexpr size_t kMaxTunnelReply = 16384;

// True for "HTTP/1.x 2xx ...".
inline bool tunnel_opened(std::string_view reply) {
  return reply.size() > 9 && reply.starts_with("HTTP/1.") && reply[9] == '2';
}

// Blocking connection for single requests outside the scan's own connections.
// Everything it does, from connect to the last read, has to finish within
// --timeout seconds.
class Fuzzer::ProbeConnection {
public:
  ProbeConnection(Fuzzer &f, const Target &target, bool http2)
      : f_(f), target_(target), http2_(http2), sock_(ioc_),
        deadline_(std::chrono::steady_clock::now() +
                  std::chrono::seconds(f.config_.timeout)) {}

  bool open() {
    auto ec = run([&](auto done) {
      boost::asio::async_connect(
          sock_, target_.endpoints,
          [done](const boost::system::error_code &e, const tcp::endpoint &) {
            done(e, 0);
          });
    });
    if (ec)
      return false;
    if (!f_.config_.is_https)
      return true;

    if (!f_.connect_request_.empty()) {
      std::string reply;
      ec = run([&](auto done) {
        boost::asio::async_write(sock_, boost::asio::buffer(f_.connect_request_),
                                 done);
      });
      if (!ec)
        ec = run([&](auto done) {
          boost::asio::async_read_until(
              sock_, boost::asio::dynamic_buffer(reply, kMaxTunnelReply),
              "\r\n\r\n", done);
        });
      if (ec)
        return false;
      if (!tunnel_opened(reply)) {
        f_.note_tunnel_refused(reply);
        return false;
      }
    }

    tls_.emplace(sock_, *f_.ssl_ctx_);
    SSL *ssl = tls_->native_handle();
    if (!f_.sni_host_.empty())
      SSL_set_tlsext_host_name(ssl, f_.sni_host_.c_str());
    if (http2_) {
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
    auto ec = write(req);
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
      ec = read(buf, n);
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
        phr_header headers[128];
        size_t num_headers = 128;
        int r = phr_parse_response(head.data(), head.size(), &minor, &status,
                                   &msg, &msg_len, headers, &num_headers, 0);
        if (r == -1 || (r == -2 && head.size() > 256 * 1024))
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
          } else if (name.size() == 8 &&
                     strncasecmp(name.data(), "Location", 8) == 0) {
            res.location = value;
          } else if (name.size() == 10 &&
                     strncasecmp(name.data(), "Set-Cookie", 10) == 0) {
            res.cookies.emplace_back(value);
          }
        }
        if (req.starts_with("HEAD ") || status == 204 || status == 304) {
          chunked = false;
          length = 0;
        } else if (chunked) {
          length.reset();
        }
        complete = take_body(head.data() + header_len, head.size() - header_len);
        break;
      }
    }

    res.size = header_len + wire_body;
    return res;
  }

  // The same over HTTP/2, where the size is the body alone.
  std::optional<ProbeResult> request_h2(const std::string &path,
                                        const std::string_view *words,
                                        const std::string &body) {
    struct State {
      ProbeResult res;
      std::string_view unsent;
      bool closed = false;
      bool ok = false;
    } st;
    st.unsent = body;

    nghttp2_session_callbacks *cbs = nullptr;
    nghttp2_session_callbacks_new(&cbs);
    nghttp2_session_callbacks_set_on_header_callback(
        cbs, [](nghttp2_session *, const nghttp2_frame *, const uint8_t *name,
                size_t namelen, const uint8_t *value, size_t valuelen, uint8_t,
                void *user) {
          if (namelen == 7 && std::memcmp(name, ":status", 7) == 0) {
            const char *p = reinterpret_cast<const char *>(value);
            std::from_chars(p, p + valuelen,
                            static_cast<State *>(user)->res.status);
          }
          return 0;
        });
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
        cbs, [](nghttp2_session *, uint8_t, int32_t, const uint8_t *data,
                size_t len, void *user) {
          ProbeResult &res = static_cast<State *>(user)->res;
          res.size += len;
          if (res.body.size() < kMaxProbeBody)
            res.body.append(reinterpret_cast<const char *>(data),
                            std::min(len, kMaxProbeBody - res.body.size()));
          return 0;
        });
    nghttp2_session_callbacks_set_on_stream_close_callback(
        cbs, [](nghttp2_session *, int32_t, uint32_t error, void *user) {
          static_cast<State *>(user)->closed = true;
          static_cast<State *>(user)->ok = error == NGHTTP2_NO_ERROR;
          return 0;
        });
    nghttp2_session *raw = nullptr;
    const int rv = nghttp2_session_client_new(&raw, cbs, &st);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0)
      return std::nullopt;
    std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)> h2(
        raw, &nghttp2_session_del);

    nghttp2_data_provider2 provider{};
    provider.source.ptr = &st.unsent;
    provider.read_callback = [](nghttp2_session *, int32_t, uint8_t *buf,
                                size_t length, uint32_t *flags,
                                nghttp2_data_source *source,
                                void *) -> nghttp2_ssize {
      auto *unsent = static_cast<std::string_view *>(source->ptr);
      const size_t n = unsent->copy(reinterpret_cast<char *>(buf), length);
      unsent->remove_prefix(n);
      if (unsent->empty())
        *flags |= NGHTTP2_DATA_FLAG_EOF;
      return static_cast<nghttp2_ssize>(n);
    };
    H2Head head;
    f_.build_h2_head(head, *target_.auth.load(), words, path, body.size());
    const nghttp2_settings_entry no_push{NGHTTP2_SETTINGS_ENABLE_PUSH, 0};
    nghttp2_submit_settings(raw, NGHTTP2_FLAG_NONE, &no_push, 1);
    if (nghttp2_submit_request2(raw, nullptr, head.nv.data(), head.nv.size(),
                                body.empty() ? nullptr : &provider,
                                nullptr) < 0)
      return std::nullopt;

    char buf[16384];
    for (;;) {
      std::string out;
      const uint8_t *data;
      nghttp2_ssize n;
      while ((n = nghttp2_session_mem_send2(raw, &data)) > 0)
        out.append(reinterpret_cast<const char *>(data), n);
      if (st.closed)
        return st.ok ? std::optional(std::move(st.res)) : std::nullopt;
      size_t got = 0;
      if (n < 0 || (!out.empty() && write(out)) || read(buf, got) ||
          nghttp2_session_mem_recv2(raw, reinterpret_cast<uint8_t *>(buf),
                                    got) < 0)
        return std::nullopt;
    }
  }

private:
  static constexpr size_t kMaxProbeBody = 1 << 20;

  Fuzzer &f_;
  const Target &target_;
  const bool http2_; // offer HTTP/2 in the TLS handshake
  boost::asio::io_context ioc_;
  tcp::socket sock_;
  std::optional<boost::asio::ssl::stream<tcp::socket &>> tls_;
  std::chrono::steady_clock::time_point deadline_;

  boost::system::error_code write(const std::string &data) {
    return run([&](auto done) {
      auto buf = boost::asio::buffer(data);
      if (tls_)
        boost::asio::async_write(*tls_, buf, done);
      else
        boost::asio::async_write(sock_, buf, done);
    });
  }

  template <size_t N>
  boost::system::error_code read(char (&buf)[N], size_t &n) {
    return run(
        [&](auto done) {
          if (tls_)
            tls_->async_read_some(boost::asio::buffer(buf), done);
          else
            sock_.async_read_some(boost::asio::buffer(buf), done);
        },
        &n);
  }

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
