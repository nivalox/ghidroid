// Ghidroid: interactive command-line front end to Ghidra's decompiler for Android .so files.
#include <climits>
#include <memory>
#include <sstream>
#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "grammar.hh"
#include "elfimage.hh"
#include "lineedit.hh"

using namespace ghidra;
using std::cout;

class ElfLoader : public LoadImage {
public:
  const ElfImage &img;
  AddrSpace *space = nullptr;
  ElfLoader(const ElfImage &i) : LoadImage(i.path), img(i) {}
  void loadFill(uint1 *p, int4 n, const Address &addr) override {
    uint64_t a = addr.getOffset();
    if (!img.valid(a)) throw DataUnavailError("address outside the image");
    for (int4 i = 0; i < n; i++) p[i] = img.valid(a + i) ? img.mem[a + i - ElfImage::BASE] : 0;
  }
  string getArchType(void) const override { return img.arch; }
  void adjustVma(long) override {}
  void getReadonly(RangeList &list) const override {
    for (auto &r : img.ro) list.insertRange(space, r.first, r.second - 1);
  }
};

class ElfArch : public SleighArchitecture {
  const ElfImage &img;
  void buildLoader(DocumentStorage &) override {
    collectSpecFiles(*errorstream);
    loader = new ElfLoader(img);
  }
  void resolveArchitecture(void) override { archid = getTarget(); SleighArchitecture::resolveArchitecture(); }
  void postSpecFile(void) override {
    Architecture::postSpecFile();
    ((ElfLoader *)loader)->space = getDefaultCodeSpace();
  }
public:
  ElfArch(const ElfImage &i, ostream *err) : SleighArchitecture(i.path, i.arch, err), img(i) {}
};

static const char *NORETURN[] = {"abort", "exit", "_exit", "__stack_chk_fail", "__cxa_throw", "__cxa_rethrow",
  "__assert2", "__assert_fail", "__android_log_assert", "longjmp", "siglongjmp", "pthread_exit",
  "_ZSt9terminatev", "__cxa_bad_cast", "__cxa_pure_virtual", "_Unwind_Resume", "__cxa_end_cleanup",
  "__cxa_throw_bad_array_new_length", "__cxa_call_unexpected"};

// Prototypes for common imports, so string arguments show up in the output
static const char *PROTOS[] = {
  "int4 __android_log_print(int4 prio, char *tag, char *fmt, ...);",
  "SZ strlen(char *s);", "int4 strcmp(char *a, char *b);", "int4 strncmp(char *a, char *b, SZ n);",
  "char * strstr(char *h, char *n);", "char * strcpy(char *d, char *s);", "char * strdup(char *s);",
  "void * memcpy(void *d, void *s, SZ n);", "void * memset(void *d, int4 c, SZ n);",
  "int4 memcmp(void *a, void *b, SZ n);", "void * malloc(SZ n);", "void free(void *p);",
  "void * fopen(char *path, char *mode);", "int4 open(char *path, int4 flags, ...);",
  "int4 access(char *path, int4 mode);", "int4 system(char *cmd);", "char * getenv(char *name);",
  "void * dlopen(char *name, int4 flags);", "void * dlsym(void *handle, char *sym);",
  "int4 snprintf(char *s, SZ n, char *fmt, ...);", "int4 sprintf(char *s, char *fmt, ...);",
  "int4 printf(char *fmt, ...);", "int4 __system_property_get(char *name, char *value);"};

// JNI calls that take strings
static const char *JNI_PROTOS[] = {
  "void * FindClass(void *env, char *name);", "int4 ThrowNew(void *env, void *cls, char *msg);",
  "void * GetMethodID(void *env, void *cls, char *name, char *sig);",
  "void * GetStaticMethodID(void *env, void *cls, char *name, char *sig);",
  "void * GetFieldID(void *env, void *cls, char *name, char *sig);",
  "void * GetStaticFieldID(void *env, void *cls, char *name, char *sig);",
  "void * NewStringUTF(void *env, char *s);", "char * GetStringUTFChars(void *env, void *str, void *copy);"};

// JNINativeInterface slots, in table order, starting at index 4
static vector<string> jniNames() {
  vector<string> v(4, "reserved");
  auto add = [&](const string &list) { std::istringstream s(list); string w; while (s >> w) v.push_back(w); };
  const vector<string> prim = {"Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double"};
  vector<string> fields = {"Object"};
  fields.insert(fields.end(), prim.begin(), prim.end());
  vector<string> calls = fields;
  calls.push_back("Void");
  auto methods = [&](const string &pre) {
    for (auto &t : calls) for (const char *s : {"", "V", "A"}) v.push_back(pre + t + "Method" + s);
  };
  add("GetVersion DefineClass FindClass FromReflectedMethod FromReflectedField ToReflectedMethod GetSuperclass "
      "IsAssignableFrom ToReflectedField Throw ThrowNew ExceptionOccurred ExceptionDescribe ExceptionClear "
      "FatalError PushLocalFrame PopLocalFrame NewGlobalRef DeleteGlobalRef DeleteLocalRef IsSameObject "
      "NewLocalRef EnsureLocalCapacity AllocObject NewObject NewObjectV NewObjectA GetObjectClass IsInstanceOf GetMethodID");
  methods("Call");
  methods("CallNonvirtual");
  add("GetFieldID");
  for (auto &t : fields) v.push_back("Get" + t + "Field");
  for (auto &t : fields) v.push_back("Set" + t + "Field");
  add("GetStaticMethodID");
  methods("CallStatic");
  add("GetStaticFieldID");
  for (auto &t : fields) v.push_back("GetStatic" + t + "Field");
  for (auto &t : fields) v.push_back("SetStatic" + t + "Field");
  add("NewString GetStringLength GetStringChars ReleaseStringChars NewStringUTF GetStringUTFLength "
      "GetStringUTFChars ReleaseStringUTFChars GetArrayLength NewObjectArray GetObjectArrayElement SetObjectArrayElement");
  for (auto &t : prim) v.push_back("New" + t + "Array");
  for (auto &t : prim) v.push_back("Get" + t + "ArrayElements");
  for (auto &t : prim) v.push_back("Release" + t + "ArrayElements");
  for (auto &t : prim) v.push_back("Get" + t + "ArrayRegion");
  for (auto &t : prim) v.push_back("Set" + t + "ArrayRegion");
  add("RegisterNatives UnregisterNatives MonitorEnter MonitorExit GetJavaVM GetStringRegion GetStringUTFRegion "
      "GetPrimitiveArrayCritical ReleasePrimitiveArrayCritical GetStringCritical ReleaseStringCritical "
      "NewWeakGlobalRef DeleteWeakGlobalRef ExceptionCheck NewDirectByteBuffer GetDirectBufferAddress "
      "GetDirectBufferCapacity GetObjectRefType");
  return v;
}

struct Native { string name, sig; uint64_t fn; };
struct AsmText : public AssemblyEmit {
  string text;
  void dump(const Address &, const string &m, const string &b) override { text = m + " " + b; }
};

// Records addresses each instruction refers to, with simple constant propagation
struct RefScan : public PcodeEmit {
  ElfImage &img;
  std::map<uint64_t, std::set<uint64_t>> &refs;
  std::set<uint64_t> calls;
  std::map<std::pair<AddrSpace *, uint64_t>, uint64_t> known;
  uint64_t pc = 0;
  RefScan(ElfImage &i, std::map<uint64_t, std::set<uint64_t>> &r) : img(i), refs(r) {}
  void ref(uint64_t a) { if (img.valid(a)) refs[a].insert(pc); }
  bool value(const VarnodeData &v, uint64_t &out) {
    if (v.space->getType() == IPTR_CONSTANT) { out = v.offset; return true; }
    if (v.space->getName() == "ram") {  // e.g. ARM literal pools
      ref(v.offset);
      if (v.size > 8 || !(img.within(img.ro, v.offset) || img.within(img.code, v.offset))) return false;
      out = img.read(v.offset, v.size);
      return true;
    }
    auto it = known.find({v.space, v.offset});
    if (it == known.end()) return false;
    out = it->second;
    return true;
  }
  void dump(const Address &, OpCode op, VarnodeData *out, VarnodeData *in, int4 n) override {
    if (op == CPUI_CALL || op == CPUI_BRANCH || op == CPUI_CBRANCH) {
      if (in[0].space->getName() == "ram") { ref(in[0].offset); if (op == CPUI_CALL) calls.insert(in[0].offset); }
      return;
    }
    uint64_t a = 0, b = 0, r = 0;
    bool have = false;
    if (op == CPUI_LOAD) {
      if (value(in[1], a)) {
        ref(a);
        if (out && img.within(img.ro, a) | img.within(img.code, a)) { r = img.read(a, out->size); have = true; }
      }
    } else if (n == 1) {
      if (value(in[0], a) && (op == CPUI_COPY || op == CPUI_INT_ZEXT)) { r = a; have = true; }
    } else if (n == 2) {
      bool x = value(in[0], a), y = value(in[1], b);
      if (x && y) {
        have = true;
        if (op == CPUI_INT_ADD) r = a + b;
        else if (op == CPUI_INT_SUB) r = a - b;
        else if (op == CPUI_INT_OR) r = a | b;
        else if (op == CPUI_INT_AND) r = a & b;
        else if (op == CPUI_INT_LEFT && b < 64) r = a << b;
        else have = false;
      }
    } else for (int i = 0; i < n; i++) value(in[i], a);
    if (!out) return;
    if (out->space->getName() == "ram") ref(out->offset);
    if (have) {
      if (out->size < 8) r &= (1ULL << (8 * out->size)) - 1;
      known[{out->space, out->offset}] = r;
      if (out->space->getName() == "register") ref(r);
    } else known.erase({out->space, out->offset});
  }
};

class Session {
  ElfImage img;
  std::ostringstream errors;
  std::unique_ptr<ElfArch> arch;
  std::map<uint64_t, std::set<uint64_t>> refs;
  vector<Native> natives;
  Datatype *envType = nullptr, *vmType = nullptr;
  bool scanned = false;

  Address addr(uint64_t a) { return Address(arch->getDefaultCodeSpace(), a); }
  Scope *global() { return arch->symboltab->getGlobalScope(); }
  static string hex(uint64_t v) { std::ostringstream s; s << "0x" << std::hex << v; return s.str(); }

  Datatype *interfaceType(const string &name, const vector<string> &slots) {
    TypeStruct *st = arch->types->getTypeStruct(name);
    Datatype *fp = arch->types->getTypePointer(img.ptr, arch->types->getTypeCode(), 1);
    vector<TypeField> f;
    for (size_t i = 0; i < slots.size(); i++) {
      string n = slots[i] == "reserved" ? "reserved" + std::to_string(i) : slots[i];
      Datatype *t = fp;
      for (const char *d : JNI_PROTOS)
        if (string(d).find(" " + n + "(") != string::npos) {
          PrototypePieces pc;
          std::istringstream in(d);
          parse_protopieces(pc, in, arch.get());
          if (!pc.model) pc.model = arch->defaultfp;
          t = arch->types->getTypePointer(img.ptr, arch->types->getTypeCode(pc), 1);
        }
      f.emplace_back(i, -1, n, t);
    }
    vector<TypeBitField> bits;
    arch->types->assignRawFields(st, f, bits);
    Datatype *p = arch->types->getTypePointer(img.ptr, st, 1);
    return arch->types->getTypePointer(img.ptr, p, 1);
  }

  void setProto(Funcdata *fd, const string &decl) {
    PrototypePieces pieces;
    std::istringstream s(decl);
    parse_protopieces(pieces, s, arch.get());
    if (!pieces.model) pieces.model = arch->defaultfp;
    fd->getFuncProto().setPieces(pieces);
  }

  Funcdata *function(uint64_t a) {
    Funcdata *fd = global()->findFunction(addr(a));
    if (!fd) throw std::runtime_error("no function at " + hex(a));
    return fd;
  }

  void perform(Funcdata *fd) {
    arch->clearAnalysis(fd);
    Action *act = arch->allacts.getCurrent();
    act->reset(*fd);
    if (act->perform(*fd) < 0) throw std::runtime_error("decompiler stopped early");
  }

public:
  explicit Session(const string &path) {
    img.load(path);
    arch.reset(new ElfArch(img, &errors));
    DocumentStorage store;
    arch->init(store);
    arch->readonlypropagate = true;
    if (img.machine == 40) {
      std::map<uint64_t, bool> m = img.modes;
      for (auto &f : img.funcs) if (!m.count(f.first)) m[f.first] = f.second.thumb;
      arch->context->setVariableDefault("TMode", 1);
      for (auto &e : m) arch->context->setVariable("TMode", addr(e.first), e.second);
    }
    for (auto &f : img.funcs) addFunction(f.first, f.second);
    for (auto &o : img.objs) {
      try {
        Datatype *t = arch->types->getBase(1, TYPE_UNKNOWN);
        uint64_t n = o.second.size;
        if (n == 2 || n == 4 || n == 8) t = arch->types->getBase(n, TYPE_UNKNOWN);
        else if (n > 1 && n < (1 << 20)) t = arch->types->getTypeArray(n, t);
        global()->addSymbol(o.second.name, t, addr(o.first), Address());
      } catch (LowlevelError &) {}  // overlapping symbols: keep the first
    }
    envType = interfaceType("JNINativeInterface", jniNames());
    vmType = interfaceType("JNIInvokeInterface", {"reserved", "reserved", "reserved", "DestroyJavaVM",
      "AttachCurrentThread", "DetachCurrentThread", "GetEnv", "AttachCurrentThreadAsDaemon"});
    findNatives();
  }

  void addFunction(uint64_t a, const Func &f) {
    Funcdata *fd = global()->addFunction(addr(a), f.name)->getFunction();
    for (const char *n : NORETURN) if (f.raw == n) fd->getFuncProto().setNoReturn(true);
    if (!f.plt) return;
    for (const char *p : PROTOS) {
      string d = p;
      size_t at = d.find(" " + f.raw + "(");
      if (at == string::npos) continue;
      for (size_t i; (i = d.find("SZ")) != string::npos;) d.replace(i, 2, img.ptr == 8 ? "uint8" : "uint4");
      try { setProto(fd, d); } catch (LowlevelError &) {}
    }
  }

  // RegisterNatives tables: {name, signature, function pointer}
  void findNatives() {
    int p = img.ptr;
    for (auto &r : img.mapped)
      for (uint64_t a = (r.first + p - 1) & ~(uint64_t)(p - 1); a + 3 * p <= r.second; a += p) {
        uint64_t n = img.read(a, p), s = img.read(a + p, p), fn = img.read(a + 2 * p, p) & ~(uint64_t)(img.machine == 40);
        if (!img.valid(n) || !img.valid(s) || img.read(s, 1) != '(' || !img.within(img.code, fn)) continue;
        string name = img.cstr(n, 128), sig = img.cstr(s);
        if (name.empty() || sig.find(')') == string::npos) continue;
        natives.push_back({name, sig, fn});
        auto &f = img.funcs[fn];
        if (!f.named) {
          if (Funcdata *old = global()->findFunction(addr(fn))) global()->removeSymbol(old->getSymbol());
          f.name = f.raw = "native_" + name;
          f.named = true;
          if (img.machine == 40) {
            f.thumb = img.read(a + 2 * p, p) & 1;
            arch->context->setVariable("TMode", addr(fn), f.thumb);
          }
          addFunction(fn, f);
        }
      }
  }

  uint64_t resolve(const string &q) {
    if (q.empty()) throw std::runtime_error("give a function name or address");
    if (q.compare(0, 2, "0x") == 0) {
      uint64_t a = std::stoull(q, nullptr, 16);
      auto it = img.funcs.upper_bound(a);
      if (it != img.funcs.begin()) {
        --it;
        if (a == it->first || a < it->first + it->second.size) return it->first;
      }
      return a;
    }
    for (auto &n : natives) if (n.name == q) return n.fn;
    vector<uint64_t> part;
    for (int pass = 0; pass < 2; pass++)  // real functions first, then PLT stubs
      for (auto &f : img.funcs)
        if (f.second.plt == (pass == 1) && (f.second.name == q || f.second.raw == q)) return f.first;
    for (auto &f : img.funcs)
      if (!f.second.plt && f.second.name.find(q) != string::npos) part.push_back(f.first);
    if (part.size() == 1) return part[0];
    for (size_t i = 0; i < part.size() && i < 15; i++) cout << hex(part[i]) << "  " << img.funcs[part[i]].name << "\n";
    throw std::runtime_error(part.empty() ? "no function matches '" + q + "'" : "several functions match");
  }

  uint64_t sizeOf(uint64_t a) {
    auto it = img.funcs.find(a);
    if (it != img.funcs.end() && it->second.size) return it->second.size;
    auto nx = img.funcs.upper_bound(a);
    uint64_t n = nx == img.funcs.end() ? 256 : nx->first - a;
    return std::min<uint64_t>(n, 4096);
  }

  string decompile(uint64_t a) {
    if (!img.within(img.code, a)) throw std::runtime_error("not a code address (imports have no body)");
    if (!img.funcs.count(a)) {
      Func f;
      f.name = f.raw = "FUN_" + hex(a).substr(2);
      f.named = true;
      img.funcs[a] = f;
      addFunction(a, f);
    }
    Funcdata *fd = function(a);
    perform(fd);
    const string &raw = img.funcs[a].raw;
    bool jni = raw.compare(0, 5, "Java_") == 0;
    for (auto &n : natives) jni |= n.fn == a;
    FuncProto &fp = fd->getFuncProto();
    if (!fp.isInputLocked() && (jni || raw == "JNI_OnLoad" || raw == "JNI_OnUnload")) {
      PrototypePieces pc;
      pc.model = arch->defaultfp;
      pc.name = fd->getName();
      pc.outtype = fp.getOutputType();
      pc.firstVarArgSlot = -1;
      int have = fp.numParams();
      for (int i = 0; i < std::max(have, jni ? 2 : 1); i++) {
        Datatype *t = i < have ? fp.getParam(i)->getType() : arch->types->getBase(img.ptr, TYPE_UNKNOWN);
        string nm = "param_" + std::to_string(i + 1);
        if (i == 0) { t = jni ? envType : vmType; nm = jni ? "env" : "vm"; }
        if (i == 1 && jni) { nm = "thiz"; t = arch->types->getTypePointer(img.ptr, arch->types->getTypeVoid(), 1); }
        pc.intypes.push_back(t);
        pc.innames.push_back(nm);
      }
      fp.setPieces(pc);
      perform(fd);
    }
    std::ostringstream s;
    arch->print->setOutputStream(&s);
    arch->print->docFunction(fd);
    arch->clearAnalysis(fd);
    return s.str();
  }

  void disassemble(uint64_t a, int count) {
    uint64_t stop = count ? img.end() : a + sizeOf(a);
    for (int i = 0; a < stop && (!count || i < count) && img.valid(a); i++) {
      AsmText t;
      int len;
      try { len = arch->translate->printAssembly(t, addr(a)); }
      catch (LowlevelError &) { t.text = "??"; len = img.machine == 183 ? 4 : img.machine == 40 ? 2 : 1; }
      cout << std::hex << a << std::dec << "  " << t.text;
      uint64_t v;
      std::istringstream words(t.text);
      for (string w; words >> w;)
        if (w.compare(0, 2, "0x") == 0 && (v = strtoull(w.c_str(), nullptr, 16)) && img.funcs.count(v))
          cout << "  ; " << img.funcs[v].name;
      cout << "\n";
      a += len > 0 ? len : 1;
    }
  }

  void scan() {
    if (scanned) return;
    cout << "scanning code for references (first time only)...\n" << std::flush;
    RefScan rs(img, refs);
    for (auto &f : img.funcs) {
      if (f.second.plt || !img.within(img.code, f.first)) continue;
      rs.known.clear();
      for (uint64_t a = f.first, stop = a + sizeOf(a); a < stop && img.valid(a);) {
        rs.pc = a;
        for (auto it = rs.known.begin(); it != rs.known.end();)
          if (it->first.first->getName() == "unique") it = rs.known.erase(it); else ++it;
        int len;
        try { len = arch->translate->oneInstruction(rs, addr(a)); }
        catch (LowlevelError &) { len = img.machine == 183 ? 4 : img.machine == 40 ? 2 : 1; }
        a += len > 0 ? len : 1;
      }
    }
    for (uint64_t t : rs.calls)
      if (!img.funcs.count(t) && img.within(img.code, t)) {
        Func f;
        f.name = f.raw = "FUN_" + hex(t).substr(2);
        f.named = true;
        img.funcs[t] = f;
        addFunction(t, f);
      }
    scanned = true;
  }

  vector<std::pair<uint64_t, string>> strings(const string &filter) {
    vector<std::pair<uint64_t, string>> out;
    for (auto &r : img.ro) {
      if (img.within(img.code, r.first)) continue;
      string cur;
      for (uint64_t a = r.first; a < r.second && img.valid(a); a++) {
        unsigned char c = img.mem[a - ElfImage::BASE];
        if ((c >= 32 && c < 127) || c == '\t' || c == '\n') cur += c;
        else {
          if (!c && cur.size() >= 4 && cur.find(filter) != string::npos) out.push_back({a - cur.size(), cur});
          cur.clear();
        }
      }
    }
    return out;
  }

  static string escape(const string &s) {
    string o;
    for (char c : s) o += c == '\n' ? "\\n" : c == '\t' ? "\\t" : string(1, c);
    return o;
  }

  void xrefsTo(uint64_t target) {
    auto it = refs.find(target);
    if (it == refs.end()) { cout << "  no direct references found\n"; return; }
    for (uint64_t from : it->second) {
      auto f = img.funcs.upper_bound(from);
      cout << "  " << hex(from);
      if (f != img.funcs.begin()) { --f; cout << "  in " << f->second.name; }
      cout << "\n";
    }
  }

  vector<string> completions(const string &word) {
    vector<string> m;
    for (auto &f : img.funcs)
      if (!f.second.plt && f.second.name.compare(0, word.size(), word) == 0) m.push_back(f.second.name);
    return m;
  }

  void list(const string &filter, int kind) {  // 0 all, 1 exports
    size_t n = 0;
    for (auto &f : img.funcs) {
      if (f.second.plt || (kind == 1 && !f.second.exported)) continue;
      if (f.second.name.find(filter) == string::npos && f.second.raw.find(filter) == string::npos) continue;
      cout << hex(f.first) << "  " << f.second.name << "\n";
      n++;
    }
    cout << n << " functions\n";
  }

  void info() {
    size_t exp = 0, plt = 0;
    for (auto &f : img.funcs) { exp += f.second.exported; plt += f.second.plt; }
    cout << img.path << "\nABI " << img.abi << ", image base " << hex(ElfImage::BASE) << "\n"
         << img.funcs.size() - plt << " functions (" << exp << " exported), " << img.imports.size()
         << " imports, " << natives.size() << " registered natives\n";
  }

  void run(const string &cmd, const string &arg, const string &rest) {
    if (cmd == "info") info();
    else if (cmd == "funcs" || cmd == "f") list(arg, 0);
    else if (cmd == "exports") list(arg, 1);
    else if (cmd == "imports") { for (auto &s : img.imports) if (s.find(arg) != string::npos) cout << demangle(s) << "\n"; }
    else if (cmd == "sections") {
      for (auto &s : img.secs)
        if (s.flags & 2) cout << hex(ElfImage::BASE + s.addr) << "  " << hex(s.size) << "  " << s.name << "\n";
    } else if (cmd == "strings") {
      for (auto &s : strings(rest)) cout << hex(s.first) << "  \"" << escape(s.second) << "\"\n";
    } else if (cmd == "jni") {
      for (auto &f : img.funcs)
        if (!f.second.plt && (f.second.raw.compare(0, 5, "Java_") == 0 || f.second.raw.compare(0, 4, "JNI_") == 0))
          cout << hex(f.first) << "  " << f.second.raw << "\n";
      for (auto &n : natives) cout << hex(n.fn) << "  " << n.name << n.sig << "  [registered]\n";
    } else if (cmd == "d" || cmd == "decompile") cout << decompile(resolve(rest));
    else if (cmd == "s" || cmd == "disas") {
      std::istringstream in(rest);
      string what; int n = 0;
      in >> what >> n;
      disassemble(resolve(what), n);
    } else if (cmd == "xrefs") {
      scan();
      if (arg.compare(0, 4, "str:") == 0) {
        for (auto &s : strings(rest.substr(4))) {
          cout << hex(s.first) << " \"" << escape(s.second) << "\"\n";
          xrefsTo(s.first);
        }
      } else xrefsTo(arg.compare(0, 2, "0x") == 0 ? std::stoull(arg, nullptr, 16) : resolve(rest));
    } else if (cmd == "x") {
      std::istringstream in(rest);
      string at; int n = 64;
      in >> at >> n;
      uint64_t a = std::stoull(at, nullptr, 16);
      for (int i = 0; i < n && img.valid(a + i); i += 8) {
        string text;
        cout << std::hex << a + i << " ";
        for (int j = 0; j < 8 && i + j < n; j++) {
          unsigned char c = img.read(a + i + j, 1);
          cout << (c < 16 ? " 0" : " ") << (int)c;
          text += c >= 32 && c < 127 ? (char)c : '.';
        }
        cout << std::dec << "  " << text << "\n";
      }
    } else if (cmd == "rename") {
      std::istringstream in(rest);
      string from, to;
      in >> from >> to;
      if (to.empty()) throw std::runtime_error("usage: rename <func> <newname>");
      uint64_t a = resolve(from);
      global()->removeSymbol(function(a)->getSymbol());
      img.funcs[a].name = to;
      img.funcs[a].named = true;
      addFunction(a, img.funcs[a]);
    } else if (cmd == "proto") {
      size_t sp = rest.find(' ');
      if (sp == string::npos) throw std::runtime_error("usage: proto <func> int4 name(char *s);");
      setProto(function(resolve(arg)), rest.substr(sp + 1));
    } else if (cmd == "export") {
      std::ofstream out(rest);
      if (!out) throw std::runtime_error("cannot write " + rest);
      vector<uint64_t> todo;
      for (auto &f : img.funcs) if (!f.second.plt && img.within(img.code, f.first)) todo.push_back(f.first);
      size_t bad = 0, i = 0;
      for (uint64_t a : todo) {
        cout << "\r" << ++i << "/" << todo.size() << std::flush;
        try { out << "// " << hex(a) << decompile(a); }
        catch (std::exception &e) { out << "// " << hex(a) << " failed: " << e.what() << "\n"; bad++; }
        catch (LowlevelError &e) { out << "// " << hex(a) << " failed: " << e.explain << "\n"; bad++; }
      }
      cout << "\nwrote " << rest << " (" << bad << " failed)\n";
    } else cout << "unknown command, try: help\n";
  }
};

static const char *HELP =
  "info | sections | imports [text]\n"
  "funcs [text] | exports [text]\n"
  "jni                JNI exports and RegisterNatives\n"
  "d <func|0xaddr>    decompile to C\n"
  "s <func|0xaddr> [n]  disassemble\n"
  "strings [text]\n"
  "xrefs <func|0xaddr|str:text>\n"
  "x <0xaddr> [n]     hex dump\n"
  "rename <func> <new>\n"
  "proto <func> <C prototype;>\n"
  "export <file.c>    decompile everything\n"
  "open <file.so> | quit\n"
  "Add '> file' to save any output. Tab completes names.\n";

int main(int argc, char **argv) {
  if (argc < 2 || string(argv[1]) == "-h" || string(argv[1]) == "--help") {
    cout << "usage: ghidroid lib.so [-c \"command\"]...\n\n" << HELP;
    return argc < 2;
  }
  char self[PATH_MAX];
  ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
  string dir(self, len > 0 ? len : 0);
  dir = dir.substr(0, dir.rfind('/')) + "/processors/";
  if (const char *e = getenv("GHIDROID_PROCESSORS")) dir = string(e) + "/";
  startDecompilerLibrary(vector<string>{dir + "AARCH64", dir + "ARM", dir + "x86"});

  std::unique_ptr<Session> session;
  int status = 0;
  auto guard = [&](const std::function<void()> &fn) {
    try { fn(); return; }
    catch (LowlevelError &e) { cout << "error: " << e.explain << "\n"; }
    catch (DecoderError &e) { cout << "error: " << e.explain << "\n"; }
    catch (std::exception &e) { cout << "error: " << e.what() << "\n"; }
    status = 1;
  };
  guard([&]() { session.reset(new Session(argv[1])); });
  if (!session) return 1;

  auto execute = [&](string line) {
    std::ofstream redirect;
    std::streambuf *old = nullptr;
    size_t gt = line.rfind(" > ");
    if (gt != string::npos && line.compare(0, 6, "proto ")) {
      redirect.open(line.substr(gt + 3));
      if (!redirect) { cout << "error: cannot write that file\n"; status = 1; return true; }
      old = cout.rdbuf(redirect.rdbuf());
      line.resize(gt);
    }
    std::istringstream in(line);
    string cmd, arg, rest;
    in >> cmd >> std::ws;
    std::getline(in, rest);
    while (!rest.empty() && rest.back() == ' ') rest.pop_back();
    arg = rest.substr(0, rest.find(' '));
    bool go = !(cmd == "q" || cmd == "quit" || cmd == "exit");
    if (cmd == "help" || cmd == "?") cout << HELP;
    else if (cmd == "open") guard([&]() {
      std::unique_ptr<Session> next(new Session(rest));
      session = std::move(next);
      session->info();
    });
    else if (go && !cmd.empty()) guard([&]() { session->run(cmd, arg, rest); });
    if (old) cout.rdbuf(old);
    return go;
  };

  if (argc > 2) {
    for (int i = 2; i + 1 < argc; i += 2)
      if (string(argv[i]) == "-c") execute(argv[i + 1]);
    return status;
  }
  cout << "Ghidroid (Ghidra decompiler)\n";
  session->info();
  cout << "Type help for commands.\n";
  LineEditor ed;
  ed.complete = [&](const string &l, const string &w) {
    if (l.find(' ') != string::npos) return session->completions(w);
    vector<string> m;
    for (const char *c : {"info", "sections", "imports", "funcs", "exports", "jni", "decompile", "disas",
                          "strings", "xrefs", "rename", "proto", "export", "open", "quit", "help"})
      if (string(c).compare(0, w.size(), w) == 0) m.push_back(c);
    return m;
  };
  string line;
  while (ed.read("ghidroid> ", line) && execute(line)) {}
  return 0;
}
