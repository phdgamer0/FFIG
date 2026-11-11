#pragma once

#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

class Trie {
public:
  struct Node {
    std::unordered_map<std::string, Node *> children;
    int status_code = 0;
    size_t content_length = 0;
    bool is_hit = false;
    ~Node() {
      for (auto &[key, child] : children)
        delete child;
    }
  };

public:
  Trie() : root(new Node()) {};

public:
  ~Trie() { delete root; }

public:
  Trie(const Trie &) = delete;

public:
  Trie &operator=(const Trie &) = delete;

public:
  /**
   * @brief Thread-safe insertion of a discovered path segment by segment.
   * @param path The discovered path (e.g., "api/v1/users")
   * @param status The HTTP status code
   * @param length The response content length
   */
  void insert(const std::string &path, int status, size_t length) {
    std::vector<std::string> segments = split_path(path);
    // Lock the entire mutation to ensure consistency across multiple worker
    // threads
    std::lock_guard<std::mutex> lock(trie_mutex);
    Node *current = root;
    for (const auto &segment : segments) {
      if (segment.empty())
        continue;
      if (current->children.find(segment) == current->children.end())
        current->children[segment] = new Node();
      current = current->children[segment];
    }
    current->is_hit = true;
    current->status_code = status;
    current->content_length = length;
  }

public:
  /**
   * @brief Serializes the entire trie into a standard JSON string.
   */
  std::string to_json() {
    std::lock_guard<std::mutex> lock(trie_mutex);
    std::stringstream ss;
    serialize_node(root, "root", ss);
    return ss.str();
  }

private:
  Node *root;

private:
  std::mutex trie_mutex;

private:
  std::vector<std::string> split_path(const std::string &path) {
    std::vector<std::string> segments;
    segments.reserve(10);
    size_t start = 0, end;
    while ((end = path.find('/', start)) != std::string::npos) {
      if (end != start)
        segments.push_back(path.substr(start, end - start));
      start = end + 1;
    }
    if (start < path.length())
      segments.push_back(path.substr(start));
    return segments;
  }

public:
  // Appends s to out as the inside of a JSON string. Paths come from the
  // wordlist and the target, so quotes, backslashes and control bytes all
  // turn up.
  static void json_escape(std::string_view s, std::string &out) {
    static const char hex[] = "0123456789abcdef";
    for (unsigned char c : s) {
      if (c == '"' || c == '\\') {
        out += '\\';
        out += static_cast<char>(c);
      } else if (c < 0x20) {
        out += "\\u00";
        out += hex[c >> 4];
        out += hex[c & 15];
      } else {
        out += static_cast<char>(c);
      }
    }
  }

private:
  void serialize_node(Node *node, const std::string &name,
                      std::stringstream &ss) {
    std::string escaped;
    json_escape(name, escaped);
    ss << "{";
    ss << "\"name\":\"" << escaped << "\",";
    ss << "\"is_hit\":" << (node->is_hit ? "true" : "false") << ",";
    ss << "\"status\":" << node->status_code << ",";
    ss << "\"size\":" << node->content_length << ",";
    ss << "\"children\":[";
    bool first = true;
    for (const auto &[key, child] : node->children) {
      if (!first)
        ss << ",";
      serialize_node(child, key, ss);
      first = false;
    }
    ss << "]}";
  }
};
