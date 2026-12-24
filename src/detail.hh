// Extra ELF facts shown in --detail mode.
#pragma once
#include "elfimage.hh"

inline std::string hexs(uint64_t v) {
  char b[32];
  snprintf(b, sizeof b, "0x%llx", (unsigned long long)v);
  return b;
}
inline std::string sizeText(uint64_t n) {
  char b[32];
  if (n < 1024) snprintf(b, sizeof b, "%llu B", (unsigned long long)n);
  else if (n < 1024 * 1024) snprintf(b, sizeof b, "%.1f KB", n / 1024.0);
  else snprintf(b, sizeof b, "%.2f MB", n / 1048576.0);
  return b;
}
inline uint64_t fileWord(const ElfImage &img, uint64_t off, int n) {
  uint64_t v = 0;
  if (off <= img.file.size() && (uint64_t)n <= img.file.size() - off) memcpy(&v, &img.file[off], n);
  return v;
}
inline std::string fileString(const ElfImage &img, uint64_t off) {
  std::string s;
  while (off < img.file.size() && img.file[off] && s.size() < 512) s += (char)img.file[off++];
  return s;
}
inline std::string sectionAt(const ElfImage &img, uint64_t a) {
  for (auto &s : img.secs)
    if ((s.flags & 2) && a >= ElfImage::BASE + s.addr && a < ElfImage::BASE + s.addr + s.size) return s.name;
  return "-";
}

// label/value pairs: segments, SONAME, dependencies, build id, symbol and relocation tables
inline std::vector<std::pair<std::string, std::string>> elfFacts(const ElfImage &img) {
  std::vector<std::pair<std::string, std::string>> out;
  bool w = img.ptr == 8;
  uint64_t phoff = fileWord(img, w ? 32 : 28, img.ptr), ent = fileWord(img, w ? 54 : 42, 2),
           num = fileWord(img, w ? 56 : 44, 2);
  out.push_back({"entry", hexs(fileWord(img, 24, img.ptr))});
  for (uint64_t i = 0; i < num; i++) {
    uint64_t p = phoff + i * ent;
    if (fileWord(img, p, 4) != 1) continue;  // PT_LOAD
    uint64_t fl = fileWord(img, p + (w ? 4 : 24), 4), off = fileWord(img, p + (w ? 8 : 4), img.ptr),
             va = fileWord(img, p + (w ? 16 : 8), img.ptr), fs = fileWord(img, p + (w ? 32 : 16), img.ptr),
             ms = fileWord(img, p + (w ? 40 : 20), img.ptr);
    std::string perms = std::string(fl & 4 ? "r" : "-") + (fl & 2 ? "w" : "-") + (fl & 1 ? "x" : "-");
    out.push_back({"segment", perms + " vaddr " + hexs(va) + " off " + hexs(off) + " file " + sizeText(fs) +
                                  " mem " + sizeText(ms)});
  }
  for (auto &s : img.secs) {
    if (s.type == 6 && s.link < img.secs.size()) {  // .dynamic
      for (uint64_t o = 0; o + 2 * img.ptr <= s.size; o += 2 * img.ptr) {
        uint64_t tag = fileWord(img, s.off + o, img.ptr), val = fileWord(img, s.off + o + img.ptr, img.ptr);
        if (!tag) break;
        if (tag == 1) out.push_back({"needs", fileString(img, img.secs[s.link].off + val)});
        if (tag == 14) out.push_back({"soname", fileString(img, img.secs[s.link].off + val)});
      }
    }
    if (s.name == ".note.gnu.build-id") {
      uint64_t ns = fileWord(img, s.off, 4), ds = fileWord(img, s.off + 4, 4), d = s.off + 12 + ((ns + 3) & ~3ULL);
      std::string id;
      for (uint64_t i = 0; i < ds && i < 64; i++) {
        char b[3];
        snprintf(b, sizeof b, "%02x", (unsigned)fileWord(img, d + i, 1));
        id += b;
      }
      out.push_back({"build id", id});
    }
    if ((s.type == 2 || s.type == 11) && s.ent)
      out.push_back({"symbols", s.name + ": " + std::to_string(s.size / s.ent)});
    if ((s.type == 4 || s.type == 9) && s.ent)
      out.push_back({"relocs", s.name + ": " + std::to_string(s.size / s.ent)});
    if (s.type == 19 || s.type == 0x6fffff00 || s.type == 0x60000001 || s.type == 0x60000002)
      out.push_back({"relocs", s.name + ": packed, " + sizeText(s.size)});
  }
  return out;
}

// Java_pkg_Class_method -> pkg.Class.method
inline std::string javaName(const std::string &raw) {
  if (raw.compare(0, 5, "Java_")) return "";
  std::string o;
  for (size_t i = 5; i < raw.size(); i++) {
    if (raw.compare(i, 2, "__") == 0) break;  // overload signature follows
    if (raw.compare(i, 2, "_1") == 0) o += '_', i++;
    else o += raw[i] == '_' ? '.' : raw[i];
  }
  return o;
}
