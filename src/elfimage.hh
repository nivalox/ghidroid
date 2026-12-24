// ELF loader for Android shared objects: segments, symbols, relocations, PLT, unwind tables.
#pragma once
#include <cxxabi.h>
#include <elf.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

struct Sec { std::string name; uint32_t type, link; uint64_t flags, addr, off, size, ent; };
struct Func { std::string name, raw; uint64_t size = 0; bool thumb = false, exported = false, plt = false, named = false; };
struct Obj { std::string name; uint64_t size; };

inline std::string demangle(const std::string &raw) {
  if (raw.compare(0, 2, "_Z")) return raw;
  int st = 0;
  char *d = abi::__cxa_demangle(raw.c_str(), nullptr, nullptr, &st);
  if (!d) return raw;
  std::string s = d;
  free(d);
  for (size_t p; (p = s.find("(anonymous namespace)")) != std::string::npos;) s.replace(p, 21, "anon");
  int depth = 0;  // cut the parameter list, keeping templates and operator()
  for (size_t i = 0; i < s.size(); i++) {
    if (s.compare(i, 10, "operator()") == 0) { i += 9; continue; }
    if (s.compare(i, 8, "operator") == 0) { i += 8; while (i < s.size() && strchr("<>=-", s[i])) i++; i--; continue; }
    if (s[i] == '<') depth++;
    else if (s[i] == '>') depth--;
    else if (s[i] == '(' && depth == 0) return s.substr(0, i);
  }
  return s;
}

class ElfImage {
public:
  static constexpr uint64_t BASE = 0x100000;  // same default image base as Ghidra
  std::vector<uint8_t> file, mem;
  std::vector<Sec> secs;
  std::vector<std::pair<uint64_t, uint64_t>> code, ro, mapped;  // [start,end)
  std::map<uint64_t, Func> funcs;
  std::map<uint64_t, Obj> objs;
  std::set<std::string> imports;
  std::map<uint64_t, bool> modes;  // ARM mapping symbols: address -> thumb
  std::string path, arch, abi;
  int ptr = 8, machine = 0;

  uint64_t end() const { return BASE + mem.size(); }
  bool valid(uint64_t a, uint64_t n = 1) const { return a >= BASE && a - BASE < mem.size() && n <= end() - a; }
  uint64_t read(uint64_t a, int n) const {
    uint64_t v = 0;
    if (n > 0 && n <= 8 && valid(a, n)) memcpy(&v, &mem[a - BASE], n);  // all supported targets are little endian
    return v;
  }
  void write(uint64_t a, uint64_t v) { if (valid(a, ptr)) memcpy(&mem[a - BASE], &v, ptr); }
  std::string cstr(uint64_t a, size_t max = 512) const {
    std::string s;
    while (valid(a) && s.size() < max && mem[a - BASE]) s += (char)mem[a++ - BASE];
    return s;
  }
  static bool within(const std::vector<std::pair<uint64_t, uint64_t>> &v, uint64_t a) {
    for (auto &r : v) if (a >= r.first && a < r.second) return true;
    return false;
  }

  void load(const std::string &p) {
    path = p;
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + p);
    file.assign(std::istreambuf_iterator<char>(in), {});
    if (file.size() < 52 || memcmp(file.data(), "\x7f" "ELF", 4)) throw std::runtime_error("not an ELF file");
    if (file[5] != 1) throw std::runtime_error("big-endian ELF is not supported");
    if (file[4] == 2) parse<Elf64_Ehdr, Elf64_Phdr, Elf64_Shdr, Elf64_Sym>();
    else { ptr = 4; parse<Elf32_Ehdr, Elf32_Phdr, Elf32_Shdr, Elf32_Sym>(); }
  }

private:
  struct SymRec { std::string name; uint64_t value, size; int type, bind; bool defined; };
  std::map<size_t, std::vector<SymRec>> tables;  // by section index
  std::map<uint64_t, std::string> gotNames;
  std::map<std::string, uint64_t> externals;
  uint64_t externBase = 0, externNext = 0;

  template <class T> T at(uint64_t off) const {
    T t;
    if (off > file.size() || sizeof(T) > file.size() - off) throw std::runtime_error("truncated or corrupt ELF");
    memcpy(&t, &file[off], sizeof(T));
    return t;
  }

  template <class Eh, class Ph, class Sh, class Sy> void parse() {
    Eh eh = at<Eh>(0);
    machine = eh.e_machine;
    if (machine == 183) { arch = "AARCH64:LE:64:v8A:default"; abi = "arm64-v8a"; }
    else if (machine == 40) { arch = "ARM:LE:32:v8:default"; abi = "armeabi-v7a"; }
    else if (machine == 62) { arch = "x86:LE:64:default:gcc"; abi = "x86_64"; }
    else if (machine == 3) { arch = "x86:LE:32:default:gcc"; abi = "x86"; }
    else throw std::runtime_error("unsupported machine type " + std::to_string(machine));

    std::vector<Ph> loads;
    uint64_t top = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
      Ph ph = at<Ph>(eh.e_phoff + (uint64_t)i * eh.e_phentsize);
      if (ph.p_type != 1) continue;  // PT_LOAD
      if (ph.p_vaddr > (1u << 29) || ph.p_memsz > (1u << 29) || ph.p_filesz > ph.p_memsz ||
          ph.p_offset > file.size() || ph.p_filesz > file.size() - ph.p_offset)
        throw std::runtime_error("bad or oversized load segment");
      loads.push_back(ph);
      top = std::max<uint64_t>(top, ph.p_vaddr + ph.p_memsz);
    }
    if (loads.empty()) throw std::runtime_error("no loadable segments");
    top = (top + 0xfff) & ~0xfffULL;
    mem.assign(top + 0x10000, 0);  // extra room for the fake EXTERNAL block
    externBase = externNext = BASE + top;
    for (auto &ph : loads) {
      if (ph.p_filesz) memcpy(&mem[ph.p_vaddr], &file[ph.p_offset], ph.p_filesz);
      mapped.push_back({BASE + ph.p_vaddr, BASE + ph.p_vaddr + ph.p_memsz});
    }
    mapped.push_back({externBase, end()});

    std::vector<Sh> sh;
    for (int i = 0; i < eh.e_shnum; i++) sh.push_back(at<Sh>(eh.e_shoff + (uint64_t)i * eh.e_shentsize));
    Sh strs{};
    if (eh.e_shstrndx < sh.size()) strs = sh[eh.e_shstrndx];
    for (auto &s : sh)
      secs.push_back({fstr(strs.sh_offset + s.sh_name), s.sh_type, s.sh_link, s.sh_flags,
                      s.sh_addr, s.sh_offset, s.sh_size, s.sh_entsize});
    for (auto &s : secs) {
      if (!(s.flags & 2) || !s.size) continue;  // SHF_ALLOC
      std::pair<uint64_t, uint64_t> r{BASE + s.addr, BASE + s.addr + s.size};
      if (s.flags & 4) code.push_back(r);
      bool relro = s.name == ".got" || s.name == ".got.plt" || s.name.compare(0, 12, ".data.rel.ro") == 0;
      if (!(s.flags & 1) || relro) ro.push_back(r);
    }
    if (code.empty())
      for (auto &ph : loads)
        if (ph.p_flags & 1) code.push_back({BASE + ph.p_vaddr, BASE + ph.p_vaddr + ph.p_memsz});

    for (size_t i = 0; i < secs.size(); i++) {
      Sec &s = secs[i];
      if ((s.type != 2 && s.type != 11) || s.link >= secs.size()) continue;  // SYMTAB, DYNSYM
      auto &tab = tables[i];
      for (uint64_t o = 0; o + sizeof(Sy) <= s.size; o += sizeof(Sy)) {
        Sy y = at<Sy>(s.off + o);
        tab.push_back({fstr(secs[s.link].off + y.st_name), y.st_value, y.st_size,
                       y.st_info & 0xf, y.st_info >> 4, y.st_shndx != 0});
      }
      for (auto &y : tab) addSymbol(y, s.type == 11);
    }
    relocate();
    unwind();
    plt();
    for (auto &f : funcs)
      if (!f.second.named) {
        char b[32];
        snprintf(b, sizeof b, "FUN_%08llx", (unsigned long long)f.first);
        f.second.name = f.second.raw = b;
      }
  }

  std::string fstr(uint64_t off) const {
    std::string s;
    while (off < file.size() && file[off] && s.size() < 4096) s += (char)file[off++];
    return s;
  }

  void nameFunc(uint64_t a, const std::string &raw, uint64_t size, bool exported) {
    Func &f = funcs[a];
    if (!f.named || (exported && !f.exported)) { f.raw = raw; f.name = demangle(raw); f.named = true; }
    f.size = std::max(f.size, size);
    f.exported |= exported;
  }

  void addSymbol(const SymRec &y, bool dynamic) {
    if (y.name.empty()) return;
    if (machine == 40 && y.name[0] == '$') {
      if (y.name[1] == 't' || y.name[1] == 'a') modes[BASE + y.value] = y.name[1] == 't';
      return;
    }
    if (y.name[0] == '$') return;
    size_t ver = y.name.find('@');
    if (ver != std::string::npos) { SymRec z = y; z.name.resize(ver); addSymbol(z, dynamic); return; }
    if (!y.defined) { imports.insert(y.name); return; }
    uint64_t v = y.value;
    bool thumb = machine == 40 && (v & 1) && y.type == 2;
    if (thumb) v &= ~1ULL;
    uint64_t a = BASE + v;
    if (!valid(a)) return;
    bool exp = dynamic && y.bind != 0;
    if (y.type == 2 && within(code, a)) { nameFunc(a, y.name, y.size, exp); funcs[a].thumb = thumb; }
    else if (y.type == 1) objs[a] = {demangle(y.name), y.size};
  }

  uint64_t external(const SymRec &y) {
    auto it = externals.find(y.name);
    if (it != externals.end()) return it->second;
    if (externNext + 16 > end()) return 0;
    uint64_t a = externNext;
    externNext += 16;
    externals[y.name] = a;
    imports.insert(y.name);
    if (y.type == 1) objs[a] = {y.name, (uint64_t)ptr};
    else { nameFunc(a, y.name, 0, false); funcs[a].plt = true; }
    return a;
  }

  void apply(size_t symsec, uint64_t off, uint32_t sym, uint32_t type, int64_t addend, bool hasAddend) {
    bool isRel = false, isSym = false, isGot = false;
    if (machine == 183) { isRel = type == 1027; isGot = type == 1025 || type == 1026; isSym = type == 257; }
    else if (machine == 40) { isRel = type == 23; isGot = type == 21 || type == 22; isSym = type == 2; }
    else if (machine == 62) { isRel = type == 8; isGot = type == 6 || type == 7; isSym = type == 1; }
    else { isRel = type == 8; isGot = type == 6 || type == 7; isSym = type == 1; }
    if (!isRel && !isGot && !isSym) return;
    uint64_t a = BASE + off;
    if (!valid(a, ptr)) return;
    if (!hasAddend) addend = isGot ? 0 : (ptr == 4 ? (int32_t)read(a, 4) : (int64_t)read(a, 8));
    if (isRel) { write(a, BASE + addend); return; }
    auto t = tables.find(symsec);
    if (t == tables.end() || sym >= t->second.size()) return;
    const SymRec &y = t->second[sym];
    if (isGot) { gotNames[a] = y.name; addend = 0; }
    uint64_t v = y.defined ? BASE + y.value : external(y);
    if (v) write(a, v + addend);
  }

  void relocate() {
    for (auto &s : secs) {
      bool w64 = ptr == 8;
      if (s.type == 4 || s.type == 9) {  // RELA, REL
        uint64_t n = (s.type == 4 ? 3 : 2) * ptr;
        for (uint64_t o = 0; o + n <= s.size; o += n) {
          uint64_t off = word(s.off + o), info = word(s.off + o + ptr);
          int64_t add = 0;
          if (s.type == 4) add = w64 ? (int64_t)word(s.off + o + 16) : (int32_t)word(s.off + o + 8);
          apply(s.link, off, w64 ? info >> 32 : info >> 8, w64 ? (uint32_t)info : info & 0xff, add, s.type == 4);
        }
      } else if (s.type == 19 || s.type == 0x6fffff00) {  // RELR
        uint64_t where = 0;
        auto rel = [&](uint64_t v) {
          uint64_t a = BASE + v;
          if (valid(a, ptr)) write(a, read(a, ptr) + BASE);
        };
        for (uint64_t o = 0; o + ptr <= s.size; o += ptr) {
          uint64_t e = word(s.off + o);
          if (!(e & 1)) { rel(e); where = e + ptr; continue; }
          for (int i = 0; (e >>= 1); i++) if (e & 1) rel(where + i * ptr);
          where += (8 * ptr - 1) * ptr;
        }
      } else if (s.type == 0x60000001 || s.type == 0x60000002) packed(s);
    }
  }

  uint64_t word(uint64_t off) const { return ptr == 8 ? at<uint64_t>(off) : at<uint32_t>(off); }

  void packed(const Sec &s) {  // Android APS2 packed relocations
    if (s.size < 4 || s.off + s.size > file.size() || memcmp(&file[s.off], "APS2", 4)) return;
    uint64_t p = s.off + 4, e = s.off + s.size;
    auto next = [&]() -> int64_t {
      int64_t v = 0;
      int shift = 0;
      uint8_t b = 0;
      do {
        if (p >= e || shift > 63) throw std::runtime_error("bad packed relocations");
        b = file[p++];
        v |= (int64_t)((uint64_t)(b & 0x7f) << shift);
        shift += 7;
      } while (b & 0x80);
      if (shift < 64 && (b & 0x40)) v |= -(int64_t)(1ULL << shift);
      return v;
    };
    int64_t count = next(), off = next(), addend = 0, done = 0;
    bool rela = s.type == 0x60000002;
    while (done < count && count < (1 << 24)) {
      int64_t n = next(), flags = next(), delta = 0, info = 0;
      if (flags & 2) delta = next();
      if (flags & 1) info = next();
      if ((flags & 8) && (flags & 4)) addend += next();
      if (!(flags & 8)) addend = 0;
      if (n <= 0 || n > count - done) break;
      for (int64_t i = 0; i < n; i++, done++) {
        off += (flags & 2) ? delta : next();
        if (!(flags & 1)) info = next();
        if ((flags & 8) && !(flags & 4)) addend += next();
        apply(s.link, off, ptr == 8 ? (uint64_t)info >> 32 : (uint64_t)info >> 8,
              ptr == 8 ? (uint32_t)info : info & 0xff, addend, rela);
      }
    }
  }

  void addStart(uint64_t a, uint64_t size) {
    if (!within(code, a)) return;
    Func &f = funcs[a];
    f.size = std::max(f.size, size);
  }

  // Function starts for stripped libraries: .eh_frame FDEs and ARM .ARM.exidx
  void unwind() {
    for (auto &s : secs) {
      if (s.name == ".ARM.exidx") {
        for (uint64_t o = 0; o + 8 <= s.size; o += 8) {
          uint64_t a = BASE + s.addr + o;
          int32_t rel = (int32_t)(read(a, 4) << 1) >> 1;
          uint64_t fn = (a + rel) & ~1ULL;
          if (!funcs.count(fn) && within(code, fn)) { addStart(fn, 0); funcs[fn].thumb = true; }
        }
      }
      if (s.name != ".eh_frame") continue;
      std::map<uint64_t, int> enc;
      uint64_t a = BASE + s.addr, stop = a + s.size;
      while (valid(a, 8) && a < stop) {
        uint64_t len = read(a, 4), body = a + 4;
        if (len == 0 || len == 0xffffffff || !valid(body, len)) break;
        uint32_t id = read(body, 4);
        if (id == 0) {  // CIE
          uint64_t q = body + 5;
          std::string aug = cstr(q, 16);
          q += aug.size() + 1;
          auto leb = [&]() { while (valid(q) && (read(q++, 1) & 0x80)) {} };
          leb(); leb(); leb();
          int e = 0;
          if (!aug.empty() && aug[0] == 'z') {
            leb();
            for (char c : aug) {
              if (c == 'R') { e = read(q, 1); break; }
              if (c == 'L') q++;
              if (c == 'P') { int pe = read(q++, 1) & 0xf; q += pe == 0 ? ptr : (pe & 7) == 2 ? 2 : (pe & 7) == 3 ? 4 : 8; }
            }
          }
          enc[a] = e;
        } else if (enc.count(body - id)) {
          int e = enc[body - id], f = e & 0xf;
          int w = f == 0 ? ptr : (f == 3 || f == 0xb) ? 4 : (f == 4 || f == 0xc) ? 8 : 0;
          if (w) {
            uint64_t pc = read(body + 4, w), range = read(body + 4 + w, w);
            if (w == 4 && f == 0xb) pc = (int64_t)(int32_t)pc;
            if ((e & 0x70) == 0x10) pc += body + 4;
            else pc += BASE;
            if (ptr == 4) pc &= 0xffffffff;
            addStart(pc, range);
          }
        }
        a = body + len;
      }
    }
  }

  static uint32_t armImm(uint32_t i) {
    uint32_t v = i & 0xff, r = ((i >> 8) & 0xf) * 2;
    return r ? (v >> r) | (v << (32 - r)) : v;
  }

  void stub(uint64_t a, uint64_t got) {
    auto it = gotNames.find(got);
    if (it == gotNames.end()) return;
    funcs.erase(a);
    nameFunc(a, it->second, 0, false);
    funcs[a].plt = true;
    funcs[a].thumb = false;
  }

  void plt() {
    uint64_t gotBase = 0;
    for (auto &s : secs) if (s.name == ".got.plt") gotBase = BASE + s.addr;
    for (auto &s : secs) {
      if (s.name.compare(0, 4, ".plt")) continue;
      uint64_t a = BASE + s.addr, stop = a + s.size;
      if (!valid(a, s.size)) continue;
      // Drop unwind-table entries that cover the PLT as one big function
      funcs.erase(funcs.lower_bound(a), funcs.lower_bound(stop));
      int step = (machine == 62 || machine == 3) ? 1 : 4;
      for (uint64_t p = a; p + 8 <= stop; p += step) {
        uint32_t i0 = read(p, 4), i1 = read(p + 4, 4);
        if (machine == 183 && (i0 & 0x9f00001f) == 0x90000010 && (i1 & 0xffc003ff) == 0xf9400211) {
          int64_t imm = (((i0 >> 5) & 0x7ffff) << 2) | ((i0 >> 29) & 3);
          if (imm & (1 << 20)) imm -= 1 << 21;
          uint64_t got = (p & ~0xfffULL) + imm * 4096 + ((i1 >> 10) & 0xfff) * 8;
          stub(read(p - 4, 4) == 0xd503245f ? p - 4 : p, got);
        } else if (machine == 40 && (i0 & 0xfffff000) == 0xe28fc000) {
          uint64_t v = p + 8 + armImm(i0), q = p + 4;
          while ((read(q, 4) & 0xfffff000) == 0xe28cc000) { v += armImm(read(q, 4)); q += 4; }
          uint32_t l = read(q, 4);
          if ((l & 0xfffff000) == 0xe5bcf000) stub(p, (v + (l & 0xfff)) & 0xffffffff);
        } else if ((machine == 62 || machine == 3) && read(p, 1) == 0xff) {
          uint64_t m = read(p + 1, 1), got = 0;
          uint32_t d = read(p + 2, 4);
          if (m == 0x25) got = machine == 62 ? p + 6 + (int32_t)d : d + BASE;
          else if (m == 0xa3 && machine == 3) got = (gotBase + d) & 0xffffffff;
          if (got && gotNames.count(got)) {
            uint64_t st = p;
            if (read(st - 1, 1) == 0xf2) st--;
            if ((read(st - 4, 4) & 0xfeffffff) == 0xfa1e0ff3) st -= 4;
            stub(st, got);
          }
        }
      }
    }
  }
};
