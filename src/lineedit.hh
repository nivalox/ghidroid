// Small line editor (history, arrows, tab completion) so no readline is needed.
#pragma once
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include <functional>
#include <iostream>
#include <string>
#include <vector>

class LineEditor {
  std::vector<std::string> hist;
public:
  std::function<std::vector<std::string>(const std::string &line, const std::string &word)> complete;

  bool read(const std::string &prompt, std::string &line, bool record = true) {
    size_t shown = 0;  // prompt width without color codes
    for (size_t i = 0; i < prompt.size(); i++) {
      if (prompt[i] == 27) while (i < prompt.size() && prompt[i] != 'm') i++;
      else shown++;
    }
    termios old;
    if (!isatty(0) || tcgetattr(0, &old)) return (bool)std::getline(std::cin, line);
    termios raw = old;
    raw.c_lflag &= ~(ICANON | ECHO | ISIG);
    tcsetattr(0, TCSANOW, &raw);
    line.clear();
    size_t pos = 0, hi = hist.size();
    bool ok = true;
    auto draw = [&]() {  // scroll sideways so long lines never wrap on a phone
      winsize w{};
      int cols = (ioctl(1, TIOCGWINSZ, &w) == 0 && w.ws_col) ? w.ws_col : 80;
      size_t room = cols > (int)shown + 2 ? cols - shown - 1 : 10;
      size_t from = pos > room - 1 ? pos - (room - 1) : 0;
      std::string out = "\r\x1b[K" + prompt + line.substr(from, room) + "\r\x1b[" +
                        std::to_string(shown + pos - from) + "C";
      std::cout << out << std::flush;
    };
    auto key = [](char &c) { return ::read(0, &c, 1) == 1; };
    draw();
    for (char c;;) {
      if (!key(c)) { ok = false; break; }
      if (c == '\r' || c == '\n') break;
      if (c == 4 && line.empty()) { ok = false; break; }
      if (c == 3) { line.clear(); std::cout << "^C"; break; }
      if (c == 127 || c == 8) { if (pos) line.erase(--pos, 1); }
      else if (c == 1) pos = 0;
      else if (c == 5) pos = line.size();
      else if (c == 21) { line.clear(); pos = 0; }
      else if (c == '\t') {
        size_t s = line.rfind(' ', pos ? pos - 1 : 0);
        s = (s == std::string::npos || !pos) ? 0 : s + 1;
        std::string word = line.substr(s, pos - s);
        auto m = complete ? complete(line, word) : std::vector<std::string>();
        if (!m.empty()) {
          std::string common = m[0];
          for (auto &x : m) {
            size_t n = 0;
            while (n < common.size() && n < x.size() && common[n] == x[n]) n++;
            common.resize(n);
          }
          if (m.size() == 1 && common.find(' ') == std::string::npos && common.back() != '/') common += ' ';
          if (common.size() > word.size()) { line.replace(s, pos - s, common); pos = s + common.size(); }
          else if (m.size() > 1) {
            std::cout << "\n";
            for (size_t i = 0; i < m.size() && i < 30; i++) std::cout << m[i] << "\n";
            if (m.size() > 30) std::cout << "... " << m.size() - 30 << " more\n";
          }
        }
      } else if (c == 27) {
        char a, b;
        if (!key(a) || !key(b)) continue;
        if (b == 'D' && pos) pos--;
        else if (b == 'C' && pos < line.size()) pos++;
        else if (b == 'H') pos = 0;
        else if (b == 'F') pos = line.size();
        else if (b == 'A' && hi > 0) { line = hist[--hi]; pos = line.size(); }
        else if (b == 'B' && hi < hist.size()) { line = ++hi < hist.size() ? hist[hi] : ""; pos = line.size(); }
        else if (b >= '0' && b <= '9') { char t; if (key(t) && b == '3' && pos < line.size()) line.erase(pos, 1); }
      } else if ((unsigned char)c >= 32) line.insert(pos++, 1, c);
      draw();
    }
    std::cout << "\n" << std::flush;
    tcsetattr(0, TCSANOW, &old);
    if (ok && record && !line.empty()) hist.push_back(line);
    return ok;
  }
};
