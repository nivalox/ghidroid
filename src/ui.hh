// Colors, progress bar, settings and zip output for the Ghidroid shell.
#pragma once
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace ui {

inline bool color = true;        // user setting
inline bool redirecting = false; // output is going to a file
inline bool detail = false;      // show everything
inline volatile sig_atomic_t interrupted = 0;

inline const char *TITLE = "1;36", *ADDR = "33", *NAME = "94", *STR = "32", *DIM = "90",
                  *ERR = "1;31", *OK = "1;32", *KEY = "35", *TYPE = "36", *NUM = "93";

inline bool colored() { return color && !redirecting && isatty(1); }
inline std::string paint(const char *c, const std::string &s) {
  return colored() ? std::string("\x1b[") + c + "m" + s + "\x1b[0m" : s;
}
inline int columns() {
  winsize w{};
  return (ioctl(2, TIOCGWINSZ, &w) == 0 && w.ws_col) ? w.ws_col : 80;
}

// Drawn on stderr, so it never ends up in saved output
class Bar {
  std::string label;
  size_t total;
  int last = -1;
  bool tty = isatty(2), counts;
  size_t at = 0;
  std::string tail;
public:
  Bar(const std::string &l, size_t t, bool c = false) : label(l), total(t ? t : 1), counts(c) { set(0); }
  void set(size_t n) {
    at = n > total ? total : n;
    draw(counts ? std::to_string(at) + "/" + std::to_string(total) : "");
  }
  void note(const std::string &text) { draw(text); }  // e.g. which function is slow
private:
  void draw(std::string text) {
    int pct = (int)(100 * at / total);
    if (!tty || (pct == last && text == tail)) return;
    last = pct;
    tail = text;
    int room = columns() - (int)label.size() - 9;
    int most = room - 10 > 0 ? room - 10 : 0;  // never wrap the line
    if ((int)text.size() > most) text.erase(0, text.size() - most);
    int width = room - (int)text.size() - 1;
    width = width > 28 ? 28 : width < 8 ? 8 : width;
    int fill = width * pct / 100;
    std::string a, b;
    for (int i = 0; i < width; i++) (i < fill ? a : b) += i < fill ? "█" : "░";
    if (color) a = "\x1b[32m" + a + "\x1b[90m", b += "\x1b[0m";
    fprintf(stderr, "\r\x1b[K%s %s%s %3d%% %s", label.c_str(), a.c_str(), b.c_str(), pct, text.c_str());
    fflush(stderr);
  }
public:
  ~Bar() { if (tty) { fprintf(stderr, "\r\x1b[K"); fflush(stderr); } }
};

inline std::string expand(std::string p) {
  const char *home = getenv("HOME");
  if (home && (p == "~" || p.compare(0, 2, "~/") == 0)) p.replace(0, 1, home);
  return p;
}
inline bool makeDirs(const std::string &p) {
  for (size_t i = 1; i <= p.size(); i++)
    if (i == p.size() || p[i] == '/') mkdir(p.substr(0, i).c_str(), 0755);
  struct stat st;
  return stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}
inline std::string safeName(const std::string &s) {
  std::string o;
  for (char c : s) o += isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_' ? c : '_';
  if (o.size() > 80) o.resize(80);
  return o.empty() || o == "." || o == ".." ? "item" : o;
}

struct Settings {
  std::string outdir = "~/ghidroid-out";
  int timeout = 20;  // seconds per function during export
  bool detail = false;
  int jobs = 0;      // export workers, 0 = auto
  static std::string dir() { return expand("~/.config/ghidroid"); }
  void load() {
    std::ifstream in(dir() + "/config");
    for (std::string line; std::getline(in, line);) {
      if (line.compare(0, 7, "outdir=") == 0 && line.size() > 7) outdir = line.substr(7);
      if (line == "color=off") color = false;
      if (line == "detail=on") detail = true;
      if (line.compare(0, 8, "timeout=") == 0) timeout = atoi(line.c_str() + 8);
      if (timeout < 1) timeout = 20;
      if (line.compare(0, 5, "jobs=") == 0) jobs = atoi(line.c_str() + 5);
      if (jobs < 0 || jobs > 32) jobs = 0;
    }
  }
  bool save() const {
    makeDirs(dir());
    std::ofstream out(dir() + "/config");
    out << "outdir=" << outdir << "\ncolor=" << (color ? "on" : "off") << "\ntimeout=" << timeout << "\ndetail=" << (detail ? "on" : "off") << "\njobs=" << jobs << "\n";
    return (bool)out.flush();
  }
};

// Minimal zip writer (deflate, no zip64)
class Zip {
  struct Entry { std::string name; uint32_t crc, csize, size, offset; };
  std::ofstream f;
  std::vector<Entry> entries;
  uint16_t time_ = 0, date_ = 0;
  void u16(uint32_t v) { f.put(v & 255); f.put((v >> 8) & 255); }
  void u32(uint32_t v) { u16(v & 0xffff); u16(v >> 16); }
  void common(const Entry &e) {  // fields shared by local and central headers
    u16(20); u16(0x800); u16(8); u16(time_); u16(date_);
    u32(e.crc); u32(e.csize); u32(e.size); u16(e.name.size()); u16(0);
  }
public:
  bool open(const std::string &path) {
    time_t now = ::time(nullptr);
    tm *t = localtime(&now);
    time_ = (t->tm_hour << 11) | (t->tm_min << 5) | (t->tm_sec / 2);
    date_ = ((t->tm_year - 80) << 9) | ((t->tm_mon + 1) << 5) | t->tm_mday;
    f.open(path, std::ios::binary);
    return (bool)f;
  }
  bool add(const std::string &name, const std::string &data) {
    z_stream z{};
    if (entries.size() >= 65535 || deflateInit2(&z, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) return false;
    std::vector<unsigned char> out(deflateBound(&z, data.size()) + 16);
    z.next_in = (Bytef *)data.data();
    z.avail_in = data.size();
    z.next_out = out.data();
    z.avail_out = out.size();
    int rc = deflate(&z, Z_FINISH);
    size_t n = z.total_out;
    deflateEnd(&z);
    if (rc != Z_STREAM_END) return false;
    Entry e{name, (uint32_t)::crc32(0, (const Bytef *)data.data(), data.size()), (uint32_t)n,
            (uint32_t)data.size(), (uint32_t)f.tellp()};
    u32(0x04034b50);
    common(e);
    f.write(name.data(), name.size());
    f.write((const char *)out.data(), n);
    entries.push_back(e);
    return (bool)f;
  }
  std::pair<uint32_t, uint32_t> last() const {  // size, compressed size
    return entries.empty() ? std::make_pair(0u, 0u) : std::make_pair(entries.back().size, entries.back().csize);
  }
  size_t count() const { return entries.size(); }
  bool close() {
    uint32_t start = f.tellp();
    for (auto &e : entries) {
      u32(0x02014b50);
      u16(20);
      common(e);
      u16(0); u16(0); u16(0); u32(0); u32(e.offset);
      f.write(e.name.data(), e.name.size());
    }
    uint32_t size = (uint32_t)f.tellp() - start;
    u32(0x06054b50); u16(0); u16(0); u16(entries.size()); u16(entries.size());
    u32(size); u32(start); u16(0);
    f.close();
    return !f.fail();
  }
};

// Syntax coloring for decompiled C
inline std::string highlight(const std::string &s) {
  if (!colored()) return s;
  static const std::string keys = " if else while do for switch case default break continue return goto sizeof struct union enum typedef ";
  std::string o;
  size_t i = 0, n = s.size();
  auto word = [&](size_t j) { return j < n && (isalnum((unsigned char)s[j]) || s[j] == '_'); };
  while (i < n) {
    size_t j = i + 1;
    char c = s[i];
    if (s.compare(i, 2, "//") == 0) {
      j = s.find('\n', i);
      j = j == std::string::npos ? n : j;
      o += paint(DIM, s.substr(i, j - i));
    } else if (s.compare(i, 2, "/*") == 0) {
      j = s.find("*/", i + 2);
      j = j == std::string::npos ? n : j + 2;
      o += paint(DIM, s.substr(i, j - i));
    } else if (c == '"' || c == '\'') {
      while (j < n && s[j] != c && s[j] != '\n') j += s[j] == '\\' ? 2 : 1;
      j = j < n ? j + 1 : n;
      o += paint(STR, s.substr(i, j - i));
    } else if (isdigit((unsigned char)c)) {
      while (word(j)) j++;
      o += paint(NUM, s.substr(i, j - i));
    } else if (isalpha((unsigned char)c) || c == '_') {
      while (word(j) || (j < n && s.compare(j, 2, "::") == 0 && (j += 2))) j++;
      std::string w = s.substr(i, j - i);
      bool type = w == "void" || w == "char" || w == "bool" || w == "code" || w.compare(0, 3, "JNI") == 0;
      for (const char *p : {"int", "uint", "float", "xunknown", "wchar"}) {
        size_t len = std::string(p).size();
        type |= w.size() > len && w.compare(0, len, p) == 0 && isdigit((unsigned char)w[len]);
      }
      if (keys.find(" " + w + " ") != std::string::npos) o += paint(KEY, w);
      else if (type) o += paint(TYPE, w);
      else if (j < n && s[j] == '(') o += paint(NAME, w);
      else o += w;
    } else o += c;
    i = j;
  }
  return o;
}

inline void banner() {
  const char *rows[] = {"█▀▀ █ █ ▀█▀ █▀▄ █▀▄ █▀█ ▀█▀ █▀▄",
                        "█ █ █▀█  █  █ █ █▀▄ █ █  █  █ █",
                        "▀▀▀ ▀ ▀ ▀▀▀ ▀▀  ▀ ▀ ▀▀▀ ▀▀▀ ▀▀ "};
  std::cout << "\n";
  for (const char *r : rows) std::cout << "  " << paint(TITLE, r) << "\n";
  std::cout << "  " << paint(DIM, "Ghidroid · Ghidra decompiler for .so") << "\n\n";
}

}  // namespace ui
