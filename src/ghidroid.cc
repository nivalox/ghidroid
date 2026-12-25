// Ghidroid: interactive command-line front end to Ghidra's decompiler for Android .so files.
#include <dirent.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <cerrno>
#include <chrono>
#include <climits>
#include <memory>
#include <sstream>
#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "grammar.hh"
#include "override.hh"
#include "elfimage.hh"
#include "lineedit.hh"
#include "ui.hh"
#include "detail.hh"
#include <iomanip>

using namespace ghidra;
using std::cout;
using std::cerr;

static string secsText(double s) {
  char b[32];
  snprintf(b, sizeof b, "%.2fs", s);
  return b;
}
struct Timer {
  std::chrono::steady_clock::time_point t = std::chrono::steady_clock::now();
  double lap() {
    auto now = std::chrono::steady_clock::now();
    double s = std::chrono::duration<double>(now - t).count();
    t = now;
    return s;
  }
};
struct PcodeText : public PcodeEmit {
  const Translate *tr;
  vector<string> lines;
  PcodeText(const Translate *t) : tr(t) {}
  string var(const VarnodeData &v) {
    string space = v.space->getName();
    if (space == "register") {
      string r = tr->getRegisterName(v.space, v.offset, v.size);
      if (!r.empty()) return r;
    }
    return (space == "const" ? "" : space + ":") + hexs(v.offset) + ":" + std::to_string(v.size);
  }
  void dump(const Address &, OpCode op, VarnodeData *out, VarnodeData *in, int4 n) override {
    string s = out ? var(*out) + " = " : "";
    s += get_opname(op);
    for (int4 i = 0; i < n; i++)
      s += string(i ? ", " : " ") + (i == 0 && (op == CPUI_LOAD || op == CPUI_STORE) ? "[ram]" : var(in[i]));
    lines.push_back(s);
  }
};

static ui::Settings settings;
static int jobsFlag = 0;  // -j on the command line, this run only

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
  uint64_t pc = 0, jump = 0;  // jump: where this instruction branches unconditionally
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
    if (op == CPUI_BRANCHIND) { uint64_t t; if (value(in[0], t)) jump = t; return; }
    if (op == CPUI_CALL || op == CPUI_BRANCH || op == CPUI_CBRANCH) {
      if (in[0].space->getName() == "ram") {
        ref(in[0].offset);
        if (op == CPUI_CALL) calls.insert(in[0].offset);
        if (op == CPUI_BRANCH) jump = in[0].offset;
      }
      return;
    }
    uint64_t a = 0, b = 0, r = 0;
    bool have = false;
    if (op == CPUI_LOAD) {
      if (value(in[1], a)) {
        ref(a);
        if (out && out->size <= 8 && (img.within(img.ro, a) || img.within(img.code, a))) { r = img.read(a, out->size); have = true; }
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
    have = have && out->size <= 8;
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
  vector<std::pair<string, double>> stages;  // load timings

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
    ui::Bar bar("loading", 100);
    Timer timer;
    img.load(path);
    stages.push_back({"parse ELF", timer.lap()});
    bar.set(20);
    arch.reset(new ElfArch(img, &errors));
    DocumentStorage store;
    arch->init(store);
    arch->readonlypropagate = true;
    stages.push_back({"load processor", timer.lap()});
    bar.set(45);
    if (img.machine == 40) {
      std::map<uint64_t, bool> m = img.modes;
      for (auto &f : img.funcs) if (!m.count(f.first)) m[f.first] = f.second.thumb;
      arch->context->setVariableDefault("TMode", 1);
      for (auto &e : m) arch->context->setVariable("TMode", addr(e.first), e.second);
    }
    size_t done = 0;
    for (auto &f : img.funcs) {
      addFunction(f.first, f.second);
      bar.set(50 + 40 * ++done / img.funcs.size());
    }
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
    stages.push_back({"symbols, types, natives", timer.lap()});
  }

  void addFunction(uint64_t a, const Func &f) {
    Funcdata *fd = global()->addFunction(addr(a), f.name)->getFunction();
    bool stops = f.raw.find("__throw_") != string::npos;  // std::__throw_length_error etc.
    for (const char *n : NORETURN) stops |= f.raw == n;
    if (stops) fd->getFuncProto().setNoReturn(true);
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

  // A jump to another function's entry is a tail call, not part of this function
  void markTailCalls(Funcdata *fd, uint64_t a) {
    std::map<uint64_t, std::set<uint64_t>> unused;
    RefScan rs(img, unused);
    for (uint64_t p = a, stop = a + sizeOf(a); p < stop && img.valid(p);) {
      rs.pc = p;
      rs.jump = 0;
      int len;
      try { len = arch->translate->oneInstruction(rs, addr(p)); }
      catch (LowlevelError &) { len = img.machine == 183 ? 4 : img.machine == 40 ? 2 : 1; }
      if (rs.jump && (rs.jump < a || rs.jump >= stop) && img.funcs.count(rs.jump))
        fd->getOverride().insertFlowOverride(addr(p), "callreturn");
      p += len > 0 ? len : 1;
    }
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
    struct Release {  // free analysis memory even when decompiling fails
      ElfArch *arch;
      Funcdata *fd;
      ~Release() { arch->clearAnalysis(fd); }
    } release{arch.get(), fd};
    markTailCalls(fd, a);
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
    if (!ui::detail) return s.str();
    return describe(a) + s.str() + "\n// disassembly\n" + listing(a);
  }

  static bool sendAll(int fd, const void *data, size_t n) {
    const char *p = (const char *)data;
    while (n) {
      ssize_t w = ::write(fd, p, n);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) return false;
      p += w;
      n -= w;
    }
    return true;
  }

  // Child process: reads a range of todo from one pipe, sends each result up the other.
  // Ranges are fixed, so output does not depend on the worker count or on timing.
  [[noreturn]] void worker(const vector<uint64_t> &todo, int in, int out) {
    signal(SIGINT, SIG_IGN);  // the parent handles Ctrl-C
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    unsigned long long pages = 0;
    std::ifstream("/proc/self/statm") >> pages;
    unsigned long long cap = pages * sysconf(_SC_PAGESIZE) + (1ULL << 30);  // 1 GB of headroom
    if (pages && cap < (unsigned long long)RLIM_INFINITY) {
      rlimit lim{(rlim_t)cap, (rlim_t)cap};
      setrlimit(RLIMIT_AS, &lim);
    }
    uint32_t range[2];  // first, one past last
    if (::read(in, range, sizeof range) != (ssize_t)sizeof range) _exit(0);
    for (uint32_t i = range[0]; i < range[1]; i++) {
      string text;
      char ok = 0;
      bool spent = false;
      try { text = decompile(todo[i]); ok = 1; }
      catch (std::bad_alloc &) { text = "ran out of memory"; spent = true; }
      catch (std::exception &e) { text = e.what(); }
      catch (LowlevelError &e) { text = e.explain; }
      catch (DecoderError &e) { text = e.explain; }
      uint32_t len = text.size();
      string msg(1, ok);
      msg.append((const char *)&len, sizeof len);
      msg += text;
      if (!sendAll(out, msg.data(), msg.size())) _exit(1);
      if (spent) break;  // the rest goes to a fresh process
    }
    _exit(0);
  }

  struct Worker {
    pid_t pid = -1;
    int in = -1, out = -1;  // parent's ends: jobs go to in, results come from out
    long job = -1;          // index into todo being worked on, -1 when idle
    size_t end = 0;         // one past the last index of its range
    string buf;
    std::chrono::steady_clock::time_point start;
    double cpuStart = 0;
    // CPU seconds used by the child, or -1 if the system will not say
    double cpu() const {
      clockid_t id;
      timespec t;
      if (clock_getcpuclockid(pid, &id) || clock_gettime(id, &t)) return -1;
      return t.tv_sec + t.tv_nsec / 1e9;
    }
    // Closes the pipes and reaps the child; returns its wait status
    int stop(bool force) {
      int status = 0;
      if (pid < 0) return status;
      if (force) ::kill(pid, SIGKILL);
      ::close(in);
      ::close(out);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      pid = -1;
      job = -1;
      buf.clear();
      return status;
    }
    ~Worker() { stop(true); }
  };

  void spawn(Worker &w, const vector<Worker> &all, const vector<uint64_t> &todo) {
    int to[2], from[2];
    if (pipe(to)) throw std::runtime_error("cannot create a pipe");
    if (pipe(from)) {
      ::close(to[0]);
      ::close(to[1]);
      throw std::runtime_error("cannot create a pipe");
    }
    cout.flush();
    pid_t pid = fork();
    if (pid == 0) {
      for (auto &o : all)  // drop the other workers' pipes, or they never see end of file
        if (o.pid >= 0) { ::close(o.in); ::close(o.out); }
      ::close(to[1]);
      ::close(from[0]);
      worker(todo, to[0], from[1]);
    }
    ::close(to[0]);
    ::close(from[1]);
    if (pid < 0) {
      ::close(to[1]);
      ::close(from[0]);
      throw std::runtime_error("cannot start a worker process");
    }
    w.pid = pid;
    w.in = to[1];
    w.out = from[0];
  }

  // Runs the decompiler in up to `jobs` child processes, so a hang or crash costs one function,
  // not the session. Results are emitted in todo order. limit is seconds per function (0 = none).
  void isolated(const vector<uint64_t> &todo, int limit, int jobs,
                const std::function<void(size_t, bool, const string &, double)> &emit,
                const std::function<void(size_t, int)> &waiting) {
    using clock = std::chrono::steady_clock;
    struct Result { bool ok; string text; double secs; };
    struct IgnorePipe {  // a dead worker must not take the parent with it
      void (*old)(int) = signal(SIGPIPE, SIG_IGN);
      ~IgnorePipe() { signal(SIGPIPE, old); }
    } ignorePipe;
    vector<Worker> pool(std::max<size_t>(1, std::min<size_t>(jobs, todo.size())));
    std::map<size_t, Result> ready;  // finished, waiting for earlier functions
    std::map<size_t, size_t> queue;  // ranges still to do: first -> one past last
    // one process per 64 functions: forking a huge library for each one is slow
    for (size_t i = 0; i < todo.size(); i += 64) queue[i] = std::min(i + 64, todo.size());
    std::set<size_t> retried;
    size_t done = 0, width = pool.size();
    auto since = [](clock::time_point t) { return std::chrono::duration<double>(clock::now() - t).count(); };
    auto failed = [&](Worker &w, const string &why) { ready[w.job] = {false, why, since(w.start)}; };
    while (done < todo.size() && !ui::interrupted) {
      size_t busy = 0;
      for (auto &w : pool) busy += w.job >= 0;
      for (auto &w : pool) {
        if (busy >= width || queue.empty()) break;
        if (w.job >= 0) continue;
        spawn(w, pool, todo);
        uint32_t range[2] = {(uint32_t)queue.begin()->first, (uint32_t)queue.begin()->second};
        queue.erase(queue.begin());
        w.job = range[0];
        w.end = range[1];
        w.start = clock::now();
        w.cpuStart = w.cpu();
        sendAll(w.in, range, sizeof range);  // a failure shows up as end of file below
        busy++;
      }
      vector<pollfd> fds;
      for (auto &w : pool) fds.push_back({w.job >= 0 ? w.out : -1, POLLIN, 0});
      poll(fds.data(), fds.size(), 200);
      for (size_t k = 0; k < pool.size(); k++) {
        Worker &w = pool[k];
        if (w.job < 0) continue;
        if (fds[k].revents) {
          char chunk[65536];
          ssize_t n = ::read(w.out, chunk, sizeof chunk);
          if (n > 0) w.buf.append(chunk, n);
          uint32_t len;
          while (w.job >= 0 && w.buf.size() >= 1 + sizeof len) {
            memcpy(&len, &w.buf[1], sizeof len);
            if (w.buf.size() < 1 + sizeof len + len) break;
            ready[w.job] = {w.buf[0] != 0, w.buf.substr(1 + sizeof len, len), since(w.start)};
            w.buf.erase(0, 1 + sizeof len + len);
            w.start = clock::now();
            w.cpuStart = w.cpu();
            if (++w.job == (long)w.end) w.stop(false);
          }
          if (w.job < 0) continue;
          if (n == 0 || (n < 0 && errno != EINTR)) {  // worker ended early
            size_t i = w.job, end = w.end;
            string why = "the decompiler crashed";
            double secs = since(w.start);
            int status = w.stop(false);
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) queue[i] = end;  // out of memory
            // SIGKILL that we did not send is usually Android reclaiming memory: retry with fewer
            else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && retried.insert(i).second) {
              queue[i] = end;
              if (width > 1) width--;
            } else {
              ready[i] = {false, why, secs};
              if (i + 1 < end) queue[i + 1] = end;
            }
            continue;
          }
        }
        // the limit counts CPU time, so sharing or throttled cores do not cause skips
        double used = w.cpuStart < 0 ? -1 : w.cpu() - w.cpuStart;
        if (limit && (used < 0 ? since(w.start) >= limit : used >= limit || since(w.start) >= limit * 10.0)) {
          failed(w, "took longer than " + std::to_string(limit) + " s");
          if (w.job + 1 < (long)w.end) queue[w.job + 1] = w.end;
          w.stop(true);
        }
      }
      for (auto it = ready.find(done); it != ready.end(); it = ready.find(done)) {
        emit(done++, it->second.ok, it->second.text, it->second.secs);
        ready.erase(it);
      }
      for (auto &w : pool)
        if (w.job == (long)done) waiting(done, (int)since(w.start));
    }
    // after Ctrl-C, keep whatever finished out of order
    for (auto &r : ready) emit(r.first, r.second.ok, r.second.text, r.second.secs);
  }

  // Worker count: the setting, or one per core as far as free memory allows
  static int jobCount() {
    if (jobsFlag > 0) return jobsFlag;
    if (settings.jobs > 0) return settings.jobs;
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    std::ifstream in("/proc/meminfo");
    string key, unit;
    unsigned long long kb = 0;
    while (in >> key >> kb) {
      if (key == "MemAvailable:") {
        cores = std::min<long>(cores, kb / (256 * 1024));
        break;
      }
      std::getline(in, unit);
    }
    return (int)std::max<long>(1, std::min<long>(cores, 32));
  }

  string decompileOne(uint64_t a) {
    string text;
    bool ok = false, noted = false;
    isolated({a}, 0, 1, [&](size_t, bool good, const string &t, double) { ok = good; text = t; },
             [&](size_t, int secs) {
               if (secs < 2 || !isatty(2)) return;
               fprintf(stderr, "\r\x1b[Kdecompiling %ds (Ctrl-C cancels)", secs);
               noted = true;
             });
    if (noted) fprintf(stderr, "\r\x1b[K");
    if (ui::interrupted) throw std::runtime_error("cancelled");
    if (!ok) throw std::runtime_error(text);
    return text;
  }

  string funcName(uint64_t a) const {
    auto it = img.funcs.find(a);
    return it != img.funcs.end() ? it->second.name : "FUN_" + hex(a).substr(2);
  }

  // Disassembly as C comments, for functions that could not be decompiled
  string listing(uint64_t a) {
    std::ostringstream s;
    std::streambuf *old = cout.rdbuf(s.rdbuf());
    bool was = ui::redirecting;
    ui::redirecting = true;
    disassemble(a, 0);
    cout.rdbuf(old);
    ui::redirecting = was;
    std::istringstream in(s.str());
    string out;
    for (string line; std::getline(in, line);) out += "// " + line + "\n";
    return out;
  }

  void disassemble(uint64_t a, int count, bool pcode = false) {
    uint64_t stop = count ? img.end() : a + sizeOf(a);
    for (int i = 0; a < stop && (!count || i < count) && img.valid(a); i++) {
      AsmText t;
      int len;
      try { len = arch->translate->printAssembly(t, addr(a)); }
      catch (LowlevelError &) { t.text = "??"; len = img.machine == 183 ? 4 : img.machine == 40 ? 2 : 1; }
      string mnem = t.text.substr(0, t.text.find(' '));
      cout << addrText(a) << "  ";
      if (ui::detail) {
        string bytes;
        for (int j = 0; j < len && j < 16; j++) {
          char b[3];
          snprintf(b, sizeof b, "%02x", (unsigned)img.read(a + j, 1));
          bytes += b;
        }
        if (bytes.size() < 8) bytes.resize(8, ' ');
        cout << ui::paint(ui::DIM, bytes) << "  ";
      }
      cout << ui::paint(ui::KEY, mnem) << t.text.substr(mnem.size());
      uint64_t v;
      std::istringstream words(t.text);
      for (string w; words >> w;)
        if (w.compare(0, 2, "0x") == 0 && (v = strtoull(w.c_str(), nullptr, 16)) && img.funcs.count(v))
          cout << "  " << ui::paint(ui::NAME, "; " + img.funcs[v].name);
      cout << "\n";
      if (pcode) {
        PcodeText p(arch->translate);
        try { arch->translate->oneInstruction(p, addr(a)); }
        catch (LowlevelError &) { p.lines.push_back("(no p-code)"); }
        for (auto &l : p.lines) cout << ui::paint(ui::DIM, "      " + l) << "\n";
      }
      a += len > 0 ? len : 1;
    }
  }

  // Runs the reference scanner over one function; returns the instruction count
  size_t walk(RefScan &rs, uint64_t a) {
    size_t count = 0;
    for (uint64_t p = a, stop = a + sizeOf(a); p < stop && img.valid(p); count++) {
      rs.pc = p;
      rs.jump = 0;
      for (auto it = rs.known.begin(); it != rs.known.end();)
        if (it->first.first->getName() == "unique") it = rs.known.erase(it); else ++it;
      int len;
      try { len = arch->translate->oneInstruction(rs, addr(p)); }
      catch (LowlevelError &) { len = img.machine == 183 ? 4 : img.machine == 40 ? 2 : 1; }
      if (rs.jump && (rs.jump < a || rs.jump >= stop) && img.funcs.count(rs.jump)) rs.calls.insert(rs.jump);
      p += len > 0 ? len : 1;
    }
    return count;
  }

  // Places that use a function, including calls made through its PLT stub
  std::set<uint64_t> sitesOf(uint64_t a) {
    std::set<uint64_t> sites = refs.count(a) ? refs[a] : std::set<uint64_t>();
    auto f = img.funcs.find(a);
    if (f != img.funcs.end() && !f->second.plt && !f->second.raw.empty())
      for (auto &g : img.funcs)
        if (g.second.plt && g.second.raw == f->second.raw && refs.count(g.first))
          sites.insert(refs[g.first].begin(), refs[g.first].end());
    return sites;
  }

  // Comment block with everything known about a function
  string describe(uint64_t a) {
    std::map<uint64_t, std::set<uint64_t>> local;
    RefScan rs(img, local);
    size_t insns = walk(rs, a);
    std::ostringstream o;
    const string rule = "// " + string(48, '-') + "\n";
    auto row = [&](const string &k, const string &v) { o << "// " << std::left << std::setw(9) << k << ": " << v << "\n"; };
    Func f;
    if (img.funcs.count(a)) f = img.funcs[a];
    o << "\n" << rule;
    row("name", funcName(a));
    if (!f.raw.empty() && f.raw != f.name) row("symbol", f.raw);
    if (!javaName(f.raw).empty()) row("java", javaName(f.raw));
    row("address", hex(a) + " (file vaddr " + hex(a - ElfImage::BASE) + ")");
    row("size", std::to_string(sizeOf(a)) + " bytes, " + std::to_string(insns) + " instructions");
    row("section", sectionAt(img, a));
    string flags = f.exported ? "exported" : "local";
    if (img.machine == 40) flags += f.thumb ? ", thumb" : ", arm";
    row("flags", flags);
    std::set<uint64_t> sites = sitesOf(a);
    row("used at", std::to_string(sites.size()) + " places");
    for (uint64_t s : sites) {
      auto it = img.funcs.upper_bound(s);
      o << "//   " << hex(s) << (it == img.funcs.begin() ? "" : "  in " + std::prev(it)->second.name) << "\n";
    }
    row("calls", std::to_string(rs.calls.size()));
    for (uint64_t c : rs.calls) o << "//   " << hex(c) << "  " << funcName(c) << "\n";
    vector<string> found;
    for (auto &r : local) {
      uint64_t t = r.first;
      if (!img.within(img.ro, t) || img.within(img.code, t) || img.read(t - 1, 1)) continue;
      auto next = local.upper_bound(t);  // skip arm64 page addresses (adrp)
      if (img.machine == 183 && !(t & 0xfff) && next != local.end() && next->first < t + 0x1000) continue;
      string s = img.cstr(t, 200);
      bool text = s.size() >= 4;
      for (unsigned char c : s) text &= (c >= 32 && c < 127) || c == '\n' || c == '\t';
      if (text) found.push_back(hex(t) + "  \"" + escape(s) + "\"");
    }
    row("strings", std::to_string(found.size()));
    for (auto &s : found) o << "//   " << s << "\n";
    o << rule;
    return o.str();
  }

  void scan() {
    if (scanned) return;
    ui::Bar bar("scanning refs", img.funcs.size());
    size_t done = 0;
    refs.clear();
    RefScan rs(img, refs);
    for (auto &f : img.funcs) {
      bar.set(++done);
      if (ui::interrupted) throw std::runtime_error("cancelled");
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

  static string addrText(uint64_t a) { return ui::paint(ui::ADDR, hex(a)); }

  void xrefsTo(uint64_t target) {
    std::set<uint64_t> sites = sitesOf(target);
    if (sites.empty()) { cout << ui::paint(ui::DIM, "  no direct references found") << "\n"; return; }
    for (uint64_t from : sites) {
      auto f = img.funcs.upper_bound(from);
      cout << "  " << addrText(from);
      if (f != img.funcs.begin()) { --f; cout << "  in " << ui::paint(ui::NAME, f->second.name); }
      cout << "\n";
      if (ui::detail) { cout << "    "; disassemble(from, 1); }
    }
  }

  vector<string> completions(const string &word) {
    vector<string> m;
    for (auto &f : img.funcs)
      if (!f.second.plt && f.second.name.compare(0, word.size(), word) == 0) m.push_back(f.second.name);
    return m;
  }

  void list(const string &filter, bool exportsOnly) {
    size_t n = 0;
    for (auto &f : img.funcs) {
      if ((f.second.plt && !ui::detail) || (exportsOnly && !f.second.exported)) continue;
      if (f.second.name.find(filter) == string::npos && f.second.raw.find(filter) == string::npos) continue;
      cout << addrText(f.first) << "  ";
      if (ui::detail) {
        string flags = string(f.second.exported ? "E" : "-") + (f.second.plt ? "P" : "-") + (f.second.thumb ? "T" : "-");
        cout << ui::paint(ui::NUM, std::to_string(sizeOf(f.first))) << "B  " << ui::paint(ui::TYPE, flags) << "  "
             << sectionAt(img, f.first) << "  ";
      }
      cout << ui::paint(ui::NAME, f.second.name) << "\n";
      if (ui::detail && f.second.raw != f.second.name) cout << ui::paint(ui::DIM, "    " + f.second.raw) << "\n";
      n++;
    }
    cout << ui::paint(ui::OK, std::to_string(n) + " functions") << "\n";
  }

  void info() {
    size_t exp = 0, plt = 0;
    for (auto &f : img.funcs) { exp += f.second.exported; plt += f.second.plt; }
    auto row = [](const string &k, const string &v) { cout << ui::paint(ui::TYPE, k) << v << "\n"; };
    row("file     ", img.path);
    row("abi      ", img.abi + "  (base " + hex(ElfImage::BASE) + ")");
    row("funcs    ", std::to_string(img.funcs.size() - plt) + " (" + std::to_string(exp) + " exported)");
    row("imports  ", std::to_string(img.imports.size()));
    row("natives  ", std::to_string(natives.size()) + " registered");
    row("output   ", libDir(false));
    if (!ui::detail) return;
    auto fact = [&](const string &k, const string &v) {
      row(k + string(k.size() < 9 ? 9 - k.size() : 1, ' '), v);
    };
    fact("size", sizeText(img.file.size()) + " (" + std::to_string(img.file.size()) + " bytes)");
    char crc[16];
    snprintf(crc, sizeof crc, "%08lx", (unsigned long)::crc32(0, img.file.data(), img.file.size()));
    fact("crc32", crc);
    for (auto &f : elfFacts(img)) fact(f.first, f.second);
    size_t unnamed = 0, local = 0;
    for (auto &f : img.funcs) {
      if (f.second.name.compare(0, 4, "FUN_") == 0) unnamed++;
      else if (!f.second.plt && !f.second.exported) local++;
    }
    fact("plt stubs", std::to_string(plt));
    fact("local", std::to_string(local) + " named, " + std::to_string(unnamed) + " unnamed");
    fact("data", std::to_string(img.objs.size()) + " named objects");
    fact("language", img.arch);
    for (auto &s : stages) fact("time", secsText(s.second) + "  " + s.first);
    if (!errors.str().empty()) fact("warnings", errors.str());
  }

  string libName() const {
    string n = img.path.substr(img.path.rfind('/') + 1);
    if (n.size() > 3 && n.compare(n.size() - 3, 3, ".so") == 0) n.resize(n.size() - 3);
    return ui::safeName(n);
  }

  // <outdir>/<library name>, created on demand
  string libDir(bool create = true) const {
    string d = ui::expand(settings.outdir) + "/" + libName();
    if (create && !ui::makeDirs(d)) throw std::runtime_error("cannot create folder " + d);
    return d;
  }

  // Bare names go in the library's folder; paths containing '/' are used as given
  string outPath(const string &p) const {
    return p.find('/') == string::npos ? libDir() + "/" + p : ui::expand(p);
  }

  void exportAll(bool txt, bool zip, const string &path) {
    string txtPath = outPath(path.empty() || !txt ? libName() + ".txt" : path);
    string zipPath = outPath(path.empty() || txt ? libName() + ".zip" : path);
    std::ofstream out;
    ui::Zip z;
    if (txt) { out.open(txtPath); if (!out) throw std::runtime_error("cannot write " + txtPath); }
    if (zip && !z.open(zipPath)) throw std::runtime_error("cannot write " + zipPath);
    vector<uint64_t> todo;
    for (auto &f : img.funcs) if (!f.second.plt && img.within(img.code, f.first)) todo.push_back(f.first);
    size_t bad = 0, done = 0, group = todo.size() / 60000 + 1;  // zip holds at most 65535 files
    string pending, pendingName, skipped;
    bool zipOk = true;
    Timer total;
    int jobs = jobCount();
    vector<std::pair<double, uint64_t>> slow;
    uint64_t codeBytes = 0;
    if (ui::detail) {
      scan();
      cout << "exporting " << todo.size() << " functions, " << jobs << " workers, limit " << settings.timeout << "s each\n";
    }
    {
      std::unique_ptr<ui::Bar> bar;  // detail mode prints a line per function instead
      if (!ui::detail) bar.reset(new ui::Bar("exporting x" + std::to_string(jobs), todo.size(), true));
      isolated(todo, settings.timeout, jobs, [&](size_t i, bool ok, const string &text, double t) {
        uint64_t a = todo[i];
        string code = "// " + hex(a) + text;
        if (!ok) {
          string what = hex(a) + " " + funcName(a) + ": " + text;
          code = "// " + what + "\n" + listing(a);
          skipped += what + "\n";
          bad++;
        }
        if (txt) { out << code << "\n"; if (!ok || done % 100 == 0) out.flush(); }
        codeBytes += code.size();
        size_t before = z.count();
        if (zip) {
          if (pending.empty()) pendingName = "functions/" + hex(a) + "_" + ui::safeName(img.funcs[a].name) + ".c";
          pending += code;
          if (done % group == group - 1) { zipOk &= z.add(pendingName, pending); pending.clear(); }
        }
        ++done;
        if (bar) bar->set(done);
        if (ui::detail) {
          slow.push_back({t, a});
          if (isatty(2)) fprintf(stderr, "\r\x1b[K");
          cout << ui::paint(ui::DIM, "[" + std::to_string(done) + "/" + std::to_string(todo.size()) + "] ")
               << addrText(a) << "  " << ui::paint(ui::NAME, funcName(a)) << "\n    "
               << ui::paint(ok ? ui::OK : ui::ERR, ok ? "ok" : text) << "  " << secsText(t) << "  "
               << sizeText(code.size());
          if (z.count() > before) cout << "  zip " << sizeText(z.last().second);
          cout << "\n";
        }
      }, [&](size_t i, int secs) {
        if (secs < 3) return;
        if (bar) bar->note(funcName(todo[i]).substr(0, 14) + " " + std::to_string(secs) + "s");
        else if (isatty(2)) fprintf(stderr, "\r\x1b[K... %.30s %ds", funcName(todo[i]).c_str(), secs);
      });
      if (ui::detail && isatty(2)) fprintf(stderr, "\r\x1b[K");
    }
    if (zip) {
      if (!pending.empty()) zipOk &= z.add(pendingName, pending);
      string fl, im, st;
      for (auto &f : img.funcs) if (!f.second.plt) fl += hex(f.first) + "  " + f.second.name + "\n";
      for (auto &i : img.imports) im += demangle(i) + "\n";
      for (auto &s : strings("")) st += hex(s.first) + "  " + escape(s.second) + "\n";
      auto addFile = [&](const string &name, const string &data) {
        zipOk &= z.add(name, data);
        if (ui::detail)
          cout << "zip + " << name << "  " << sizeText(z.last().first) << " -> " << sizeText(z.last().second) << "\n";
      };
      if (!skipped.empty()) addFile("skipped.txt", skipped);
      addFile("functions.txt", fl);
      addFile("imports.txt", im);
      addFile("strings.txt", st);
      if (ui::detail) cout << "zip entries: " << z.count() << "\n";
      zipOk &= z.close();
    }
    if (txt) { out.close(); if (out.fail()) throw std::runtime_error("writing " + txtPath + " failed (storage full?)"); }
    if (!zipOk) throw std::runtime_error("writing " + zipPath + " failed (storage full?)");
    cout << ui::paint(ui::interrupted ? ui::ERR : ui::OK,
                      (ui::interrupted ? "cancelled after " : "exported ") + std::to_string(done) + "/" +
                          std::to_string(todo.size()) + " functions, " + std::to_string(bad) + " skipped") << "\n";
    std::istringstream sk(skipped);
    string line;
    for (size_t i = 0; (i < 5 || ui::detail) && std::getline(sk, line); i++) cout << ui::paint(ui::DIM, "  skipped " + line) << "\n";
    if (bad > 5 && !ui::detail) cout << ui::paint(ui::DIM, "  ... all are marked in the output") << "\n";
    if (txt) cout << "  " << ui::paint(ui::STR, txtPath) << "\n";
    if (zip) cout << "  " << ui::paint(ui::STR, zipPath) << "\n";
    if (!ui::detail) return;
    auto onDisk = [](const string &p) {
      struct stat st;
      return stat(p.c_str(), &st) ? string("?") : sizeText(st.st_size);
    };
    if (txt) cout << "txt size  " << onDisk(txtPath) << "\n";
    if (zip) cout << "zip size  " << onDisk(zipPath) << "\n";
    cout << "code      " << sizeText(codeBytes) << "\ntime      " << secsText(total.lap()) << "\nslowest:\n";
    std::sort(slow.rbegin(), slow.rend());
    for (size_t i = 0; i < slow.size() && i < 10; i++)
      cout << "  " << secsText(slow[i].first) << "  " << addrText(slow[i].second) << "  " << funcName(slow[i].second) << "\n";
  }

  void run(const string &cmd, const string &arg, const string &rest) {
    if (cmd == "info") info();
    else if (cmd == "funcs" || cmd == "f") list(rest, false);
    else if (cmd == "exports") list(rest, true);
    else if (cmd == "imports") {
      for (auto &s : img.imports)
        if (s.find(rest) != string::npos) {
          cout << ui::paint(ui::NAME, demangle(s)) << "\n";
          if (!ui::detail) continue;
          cout << ui::paint(ui::DIM, "    symbol " + s) << "\n";
          for (auto &f : img.funcs)
            if (f.second.plt && f.second.raw == s)
              cout << "    stub " << addrText(f.first) << "  " << sectionAt(img, f.first) << "\n";
        }
    } else if (cmd == "sections") {
      for (auto &s : img.secs)
        if (s.flags & 2)
        {
          cout << addrText(ElfImage::BASE + s.addr) << "  " << ui::paint(ui::NUM, hex(s.size)) << "  " << s.name << "\n";
          if (ui::detail)
            cout << ui::paint(ui::DIM, string("    ") + (s.flags & 1 ? "W" : "-") + "A" + (s.flags & 4 ? "X" : "-") +
                                           "  type " + hex(s.type) + "  file off " + hex(s.off) + "  " + sizeText(s.size))
                 << "\n";
        }
    } else if (cmd == "strings") {
      for (auto &s : strings(rest)) {
        cout << addrText(s.first) << "  " << ui::paint(ui::STR, "\"" + escape(s.second) + "\"") << "\n";
        if (ui::detail)
          cout << ui::paint(ui::DIM, "    " + sectionAt(img, s.first) + ", length " + std::to_string(s.second.size())) << "\n";
      }
    } else if (cmd == "jni") {
      size_t n = 0;
      for (auto &f : img.funcs)
        if (!f.second.plt && (f.second.raw.compare(0, 5, "Java_") == 0 || f.second.raw.compare(0, 4, "JNI_") == 0))
        {
          cout << addrText(f.first) << "  " << ui::paint(ui::NAME, f.second.raw) << "\n";
          n++;
          if (ui::detail) {
            if (!javaName(f.second.raw).empty()) cout << "    java " << javaName(f.second.raw) << "\n";
            cout << ui::paint(ui::DIM, "    " + std::to_string(sizeOf(f.first)) + " bytes in " + sectionAt(img, f.first)) << "\n";
          }
        }
      for (auto &v : natives)
        cout << addrText(v.fn) << "  " << ui::paint(ui::NAME, v.name) << ui::paint(ui::TYPE, v.sig) << "  [registered]\n", n++;
      if (!n) cout << ui::paint(ui::DIM, "no JNI functions in this library") << "\n";
    } else if (cmd == "d" || cmd == "decompile") {
      uint64_t a = resolve(rest);
      if (ui::detail) scan();
      cout << ui::highlight(decompileOne(a));
    }
    else if (cmd == "s" || cmd == "disas") {
      std::istringstream in(rest);
      string what; int n = 0;
      in >> what >> n;
      disassemble(resolve(what), n, ui::detail);
    } else if (cmd == "xrefs") {
      scan();
      if (arg.compare(0, 4, "str:") == 0) {
        for (auto &s : strings(rest.substr(4))) {
          cout << addrText(s.first) << " " << ui::paint(ui::STR, "\"" + escape(s.second) + "\"") << "\n";
          xrefsTo(s.first);
        }
      } else xrefsTo(arg.compare(0, 2, "0x") == 0 ? std::stoull(arg, nullptr, 16) : resolve(rest));
    } else if (cmd == "x") {
      std::istringstream in(rest);
      string at; int n = 64;
      in >> at >> n;
      uint64_t a = std::stoull(at, nullptr, 16);
      for (int i = 0; i < n && img.valid(a + i) && !ui::interrupted; i += 8) {
        string bytes, text;
        for (int j = 0; j < 8 && i + j < n; j++) {
          unsigned char c = img.read(a + i + j, 1);
          const char *d = "0123456789abcdef";
          bytes += string(" ") + d[c >> 4] + d[c & 15];
          text += c >= 32 && c < 127 ? (char)c : '.';
        }
        cout << addrText(a + i) << ui::paint(ui::NUM, bytes) << "  " << ui::paint(ui::STR, text) << "\n";
      }
    } else if (cmd == "rename") {
      std::istringstream in(rest);
      string from, to;
      in >> from >> to;
      if (to.empty()) throw std::runtime_error("usage: rename <func> <newname>");
      uint64_t a = resolve(from);
      global()->removeSymbol(function(a)->getSymbol());
      if (ui::detail) cout << addrText(a) << "  " << img.funcs[a].name << " -> " << to << "\n";
      img.funcs[a].name = to;
      img.funcs[a].named = true;
      addFunction(a, img.funcs[a]);
      cout << ui::paint(ui::OK, "renamed to " + to) << "\n";
    } else if (cmd == "proto") {
      size_t sp = rest.find(' ');
      if (sp == string::npos) throw std::runtime_error("usage: proto <func> int4 name(char *s);");
      setProto(function(resolve(arg)), rest.substr(sp + 1));
      cout << ui::paint(ui::OK, "prototype set") << "\n";
      if (ui::detail) {
        uint64_t a = resolve(arg);
        cout << addrText(a) << "  " << funcName(a) << "\n  " << rest.substr(sp + 1) << "\n";
      }
    } else if (cmd == "save") {
      if (rest.empty()) throw std::runtime_error("usage: save <func|0xaddr>");
      uint64_t a = resolve(rest);
      if (ui::detail) scan();
      string code = decompileOne(a);
      string path = libDir() + "/" + ui::safeName(funcName(a)) + "_" + hex(a) + ".c";
      std::ofstream out(path);
      if (!(out << "// " << hex(a) << code).flush()) throw std::runtime_error("cannot write " + path);
      cout << ui::paint(ui::OK, "saved ") << ui::paint(ui::STR, path) << "\n";
      if (ui::detail)
        cout << "  " << sizeText(code.size()) << ", " << std::count(code.begin(), code.end(), '\n') << " lines\n";
    } else if (cmd == "export") {
      string path = rest.size() > arg.size() ? rest.substr(arg.size() + 1) : "";
      if (arg.empty() || arg == "all" || arg == "both") exportAll(true, true, "");
      else if (arg == "txt") exportAll(true, false, path);
      else if (arg == "zip") exportAll(false, true, path);
      else {
        bool zip = rest.size() > 4 && rest.compare(rest.size() - 4, 4, ".zip") == 0;
        exportAll(!zip, zip, rest);
      }
    } else cout << ui::paint(ui::ERR, "unknown command") << ", try: help or menu\n";
  }
};

static void help() {
  static const char *H[][2] = {
    {"menu", "show the menu"}, {"open <file.so>", "load a library"}, {"info", "summary"},
    {"sections", ""}, {"imports [text]", ""}, {"funcs [text]", ""}, {"exports [text]", ""},
    {"jni", "JNI functions"}, {"d <func|0xaddr>", "decompile"}, {"s <func> [n]", "disassemble"},
    {"strings [text]", ""}, {"xrefs <func|str:text>", "who uses it"}, {"x <0xaddr> [n]", "hex dump"},
    {"rename <func> <new>", ""}, {"proto <func> <C;>", "set prototype"}, {"save <func>", "save one function"},
    {"export", "all code as txt + zip"}, {"export txt|zip [file]", ""}, {"set", "show settings"},
    {"set outdir <folder>", "where files go"}, {"set color on|off", ""}, {"set timeout <secs>", "export limit"}, {"set jobs <n|auto>", "export workers"}, {"set detail on|off", ""},
    {"detail", "toggle detail mode"}, {"<cmd> --detail", "everything, once"}, {"quit", ""}};
  for (auto &h : H) {
    string c = h[0];
    cout << ui::paint(ui::TYPE, c) << (*h[1] ? string(c.size() < 22 ? 22 - c.size() : 1, ' ') : "")
         << ui::paint(ui::DIM, h[1]) << "\n";
  }
  cout << ui::paint(ui::DIM, "Add '> name' to save any output. Tab completes.") << "\n";
}

struct Item { const char *key, *label, *cmd, *ask; };
static const Item MENU[] = {
  {"1", "Open library", "open", "path to .so: "}, {"2", "Info", "info", nullptr},
  {"3", "Functions", "funcs", "filter (empty = all): "}, {"4", "Exports", "exports", "filter (empty = all): "},
  {"5", "JNI", "jni", nullptr}, {"6", "Decompile", "d", "function or 0xaddr: "},
  {"7", "Disassemble", "s", "function or 0xaddr: "}, {"8", "Strings", "strings", "filter (empty = all): "},
  {"9", "Xrefs", "xrefs", "function or str:text: "}, {"10", "Export txt+zip", "export", nullptr},
  {"11", "Save function", "save", "function or 0xaddr: "}, {"12", "Output folder", "set outdir", "folder: "},
  {"13", "Detail on/off", "detail", nullptr},
  {"h", "Help", "help", nullptr}, {"q", "Quit", "quit", nullptr}};

static void menu() {
  ui::banner();
  const size_t n = sizeof MENU / sizeof *MENU;
  for (size_t i = 0; i < n; i++) {
    string key = MENU[i].key, label = MENU[i].label;
    cout << "  " << string(2 - key.size(), ' ') << ui::paint(ui::NUM, key) << "  " << label;
    if (i % 2 == 0 && i + 1 < n) cout << string(16 - label.size(), ' ');
    else cout << "\n";
  }
  cout << "\n" << ui::paint(ui::DIM, "Pick a number or type a command.") << "\n";
}

static vector<string> pathCompletions(const string &word) {
  vector<string> m;
  size_t slash = word.rfind('/');
  string dir = slash == string::npos ? "" : word.substr(0, slash + 1);
  string base = word.substr(dir.size());
  DIR *d = opendir(dir.empty() ? "." : ui::expand(dir).c_str());
  if (!d) return m;
  while (dirent *e = readdir(d)) {
    string name = e->d_name;
    if (name == "." || name == ".." || name.compare(0, base.size(), base)) continue;
    struct stat st;
    bool isDir = stat(ui::expand(dir + name).c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    m.push_back(dir + name + (isDir ? "/" : ""));
  }
  closedir(d);
  return m;
}

static void onInterrupt(int) {
  if (ui::interrupted) _exit(130);  // second Ctrl-C quits
  ui::interrupted = 1;
}

int main(int argc, char **argv) {
  settings.load();
  if (getenv("NO_COLOR")) ui::color = false;
  string lib;
  vector<string> commands;
  bool detailFlag = false;
  for (int i = 1; i < argc; i++) {
    string a = argv[i];
    if (a == "-h" || a == "--help") {
      cout << "usage: ghidroid [lib.so] [-j workers] [--detail] [--no-color] [-c \"command\"]...\n\n";
      help();
      return 0;
    } else if (a == "--no-color") ui::color = false;
    else if (a == "--detail") detailFlag = true;
    else if ((a == "-j" || a == "--jobs") && i + 1 < argc) {
      jobsFlag = atoi(argv[++i]);
      if (jobsFlag < 1 || jobsFlag > 32) { cerr << "-j takes 1 to 32\n"; return 1; }
    }
    else if (a == "-c" && i + 1 < argc) commands.push_back(argv[++i]);
    else lib = a;
  }
  signal(SIGINT, onInterrupt);
  ui::detail = detailFlag || settings.detail;
  char self[PATH_MAX];
  ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
  string dir(self, len > 0 ? len : 0);
  dir = dir.substr(0, dir.rfind('/')) + "/processors/";
  if (const char *e = getenv("GHIDROID_PROCESSORS")) dir = string(e) + "/";
  startDecompilerLibrary(vector<string>{dir + "AARCH64", dir + "ARM", dir + "x86"});

  std::unique_ptr<Session> session;
  int status = 0;
  auto fail = [&](const string &what) {
    cout << ui::paint(ui::ERR, "error: ") << what << "\n";
    status = 1;
  };
  auto guard = [&](const std::function<void()> &fn) {
    try { fn(); }
    catch (LowlevelError &e) { fail(e.explain); }
    catch (DecoderError &e) { fail(e.explain); }
    catch (std::exception &e) { fail(e.what()); }
  };
  auto open = [&](const string &path) {
    guard([&]() {
      std::unique_ptr<Session> next(new Session(ui::expand(path)));
      session = std::move(next);
    });
  };

  auto execute = [&](string line) {
    ui::interrupted = 0;
    bool session_detail = ui::detail, once = false;
    for (size_t at = 0; (at = line.find("--detail", at)) != string::npos;) {
      bool word = (at == 0 || line[at - 1] == ' ') && (at + 8 == line.size() || line[at + 8] == ' ');
      if (!word) { at += 8; continue; }
      line.erase(at ? at - 1 : 0, at ? 9 : 8);
      once = ui::detail = true;
      at = 0;
    }
    Timer timer;
    std::ofstream redirect;
    std::streambuf *old = nullptr;
    size_t gt = line.rfind(" > ");
    if (gt != string::npos && line.compare(0, 6, "proto ")) {
      string target = line.substr(gt + 3);
      guard([&]() {
        string path = session ? session->outPath(target) : ui::expand(target);
        redirect.open(path);
        if (!redirect) throw std::runtime_error("cannot write " + path);
      });
      if (!redirect.is_open()) return true;
      old = cout.rdbuf(redirect.rdbuf());
      ui::redirecting = true;
      line.resize(gt);
    }
    std::istringstream in(line);
    string cmd, arg, rest;
    in >> cmd >> std::ws;
    std::getline(in, rest);
    while (!rest.empty() && rest.back() == ' ') rest.pop_back();
    arg = rest.substr(0, rest.find(' '));
    bool go = !(cmd == "q" || cmd == "quit" || cmd == "exit");
    if (!go || cmd.empty()) {}
    else if (cmd == "help" || cmd == "?" || cmd == "h") help();
    else if (cmd == "menu" || cmd == "m") menu();
    else if (cmd == "detail") {
      settings.detail = !session_detail;
      session_detail = ui::detail = settings.detail;
      if (!settings.save()) fail("cannot save settings");
      else cout << ui::paint(ui::OK, string("detail mode ") + (ui::detail ? "on" : "off")) << "\n";
      once = false;
    }
    else if (cmd == "open") {
      Session *before = session.get();
      open(rest);
      if (session.get() != before) session->info();
    } else if (cmd == "set") {
      string value = rest.size() > arg.size() ? rest.substr(arg.size() + 1) : "";
      if (arg == "outdir" && !value.empty()) {
        if (value[0] != '/' && value[0] != '~') {
          char cwd[PATH_MAX];
          if (getcwd(cwd, sizeof cwd)) value = string(cwd) + "/" + value;
        }
        if (!ui::makeDirs(ui::expand(value))) fail("cannot create that folder");
        else {
          settings.outdir = value;
          if (!settings.save()) fail("cannot save settings");
          else cout << ui::paint(ui::OK, "output folder: ") << value << "\n";
        }
      } else if (arg == "color" && (value == "on" || value == "off")) {
        ui::color = value == "on";
        if (!settings.save()) fail("cannot save settings");
        else cout << ui::paint(ui::OK, "color " + value) << "\n";
      } else if (arg == "detail" && (value == "on" || value == "off")) {
        settings.detail = session_detail = ui::detail = value == "on";
        once = false;
        if (!settings.save()) fail("cannot save settings");
        else cout << ui::paint(ui::OK, "detail mode " + value) << "\n";
      } else if (arg == "timeout" && atoi(value.c_str()) > 0) {
        settings.timeout = atoi(value.c_str());
        if (!settings.save()) fail("cannot save settings");
        else cout << ui::paint(ui::OK, "timeout " + std::to_string(settings.timeout) + "s") << "\n";
      } else if (arg == "jobs" && (value == "auto" || (atoi(value.c_str()) > 0 && atoi(value.c_str()) <= 32))) {
        settings.jobs = value == "auto" ? 0 : atoi(value.c_str());
        jobsFlag = 0;
        if (!settings.save()) fail("cannot save settings");
        else cout << ui::paint(ui::OK, "jobs " + value) << "\n";
      } else if (arg.empty()) {
        cout << ui::paint(ui::TYPE, "outdir  ") << settings.outdir << "\n"
             << ui::paint(ui::TYPE, "color   ") << (ui::color ? "on" : "off") << "\n"
             << ui::paint(ui::TYPE, "timeout ") << settings.timeout << "s\n"
             << ui::paint(ui::TYPE, "detail  ") << (ui::detail ? "on" : "off") << "\n"
             << ui::paint(ui::TYPE, "jobs    ") << (settings.jobs ? std::to_string(settings.jobs) : "auto") << "\n";
        if (ui::detail)
          cout << ui::paint(ui::TYPE, "config  ") << ui::Settings::dir() << "/config\n";
      } else fail("usage: set outdir <folder> | set color on|off | set timeout <secs> | set jobs <n|auto> | set detail on|off");
    } else if (!session) fail("open a library first: open <file.so> (or menu option 1)");
    else guard([&]() { session->run(cmd, arg, rest); });
    if (old) {
      cout.rdbuf(old);
      ui::redirecting = false;
    }
    if (ui::detail && go && !cmd.empty()) cerr << ui::paint(ui::DIM, "(" + secsText(timer.lap()) + ")") << "\n";
    if (once) ui::detail = session_detail;
    return go;
  };

  if (!lib.empty()) open(lib);
  if (!commands.empty()) {
    if (!session && !lib.empty()) return 1;
    if (session && ui::detail) session->info();
    for (auto &c : commands) execute(c);
    return status;
  }
  menu();
  if (session) session->info();

  LineEditor ed;
  bool wantPath = false;
  ed.complete = [&](const string &l, const string &w) {
    string first = l.substr(0, l.find(' '));
    if (wantPath || first == "open" || l.compare(0, 11, "set outdir ") == 0) return pathCompletions(w);
    if (l.find(' ') != string::npos) return session ? session->completions(w) : vector<string>();
    vector<string> m;
    for (const char *c : {"menu", "open", "info", "sections", "imports", "funcs", "exports", "jni", "decompile",
                          "disas", "strings", "xrefs", "rename", "proto", "save", "export", "set", "help", "quit"})
      if (string(c).compare(0, w.size(), w) == 0) m.push_back(c);
    if (session) for (auto &f : session->completions(w)) if (!w.empty()) m.push_back(f);
    return m;
  };
  string prompt = ui::colored() ? "\x1b[1;36mghidroid\x1b[0m> " : "ghidroid> ";
  string line;
  while (ed.read(prompt, line)) {
    for (const Item &it : MENU) {
      if (line != it.key) continue;
      line = it.cmd;
      if (!it.ask) break;
      string answer;
      wantPath = line == "open" || line == "set outdir";
      bool ok = ed.read(it.ask, answer, false);
      wantPath = false;
      if (!ok || (answer.empty() && string(it.ask).find("empty") == string::npos)) line.clear();
      else if (!answer.empty()) line += " " + answer;
      break;
    }
    if (!execute(line)) break;
  }
  return 0;
}
