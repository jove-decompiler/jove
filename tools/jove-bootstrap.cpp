#if (defined(__x86_64__)  && defined(TARGET_X86_64))  || \
    (defined(__x86_64__)  && defined(TARGET_I386))  || \
    (defined(__i386__)    && defined(TARGET_I386))    || \
    (defined(__aarch64__) && defined(TARGET_AARCH64)) || \
    (defined(__mips64)    && defined(TARGET_MIPS64))  || \
    (defined(__mips64)    && defined(TARGET_MIPS32))  || \
    (defined(__mips__)    && defined(TARGET_MIPS32))
#include "bootstrap.h"
#include "tcg.h"
#include "disas.h"
#include "explore.h"
#include "crypto.h"
#include "util.h"
#include "signals.h"
#include "vdso.h"
#include "symbolizer.h"
#include "serialize.h"
#include "warn.h"
#include "ansi.h"
#include "ptrace.h"
#include "robust.h"
#include "fork.h"
#include "pidfd.h"
#include "autoreap.h"
#include "fallthru.h"
#include "wine.h"
#include "brkpt.h"
#include "mt.h"
#include "align.h"

#define NO_JOVE_ASSERT
#include "jove/assert.h"

#include <boost/preprocessor/cat.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/dynamic_bitset.hpp>
#include <boost/filesystem.hpp>
#include <boost/format.hpp>
#include <boost/preprocessor/cat.hpp>
#include <boost/preprocessor/repetition/repeat.hpp>
#include <boost/preprocessor/repetition/repeat_from_to.hpp>
#include <boost/lockfree/queue.hpp>
#include <boost/interprocess/managed_shared_memory.hpp>
#include <boost/interprocess/anonymous_shared_memory.hpp>
#include <boost/range/adaptor/reversed.hpp>

#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/MC/MCDisassembler/MCDisassembler.h>
#include <llvm/MC/MCInst.h>
#include <llvm/MC/MCInstPrinter.h>
#include <llvm/MC/MCInstrInfo.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/Support/DataTypes.h>
#include <llvm/Support/Debug.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/FormatVariadic.h>
#include <llvm/Support/ScopedPrinter.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/WithColor.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <bit>
#include <array>
#include <cinttypes>
#include <mutex>
#include <condition_variable>
#include <optional>
#include <thread>

#include <linux/fs.h>
#include <asm/auxvec.h>
#include <asm/unistd.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <linux/kcmp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#undef NO_JOVE_ASSERT
#include "jove/assert.h"

#define GET_INSTRINFO_ENUM
#include "LLVMGenInstrInfo.hpp"

#define GET_REGINFO_ENUM
#include "LLVMGenRegisterInfo.hpp"

#ifdef JOVE_BOOTSTRAP_EAGER_INVALIDATION
#define eager_invalidate_block(__the_bbprop, __the_binary)                     \
  do {                                                                         \
    bbprop_t &___the_bbprop = __the_bbprop;                                    \
    binary_t &___the_binary = __the_binary;                                    \
                                                                               \
    this->invalidate_block(___the_bbprop, ___the_binary);                      \
  } while (false)
#else
#define eager_invalidate_block(...) do {} while (false)
#endif

namespace fs = boost::filesystem;
namespace obj = llvm::object;
namespace cl = llvm::cl;

using llvm::WithColor;

namespace jove {

#if defined(__x86_64__)
#define SYSCALLS_INC_H "arch/x86_64/syscalls.inc.h"
#define COMPAT_SYSCALLS_INC_H "arch/i386/syscalls.inc.h"
#elif defined(__i386__)
#define SYSCALLS_INC_H "arch/i386/syscalls.inc.h"
#elif defined(__aarch64__)
#define SYSCALLS_INC_H "arch/aarch64/syscalls.inc.h"
#elif defined(__mips64)
#define SYSCALLS_INC_H "arch/mips64/syscalls.inc.h"
#define COMPAT_SYSCALLS_INC_H "arch/mips32/syscalls.inc.h"
#elif defined(__mips__)
#define SYSCALLS_INC_H "arch/mips32/syscalls.inc.h"
#else
#error
#endif

namespace NR {
#define ___SYSCALL(nr, nm) static constexpr unsigned nm = nr;
#include SYSCALLS_INC_H
}
static const char *the_syscall_names[] = {
#define ___SYSCALL(nr, nm) [nr] = #nm,
#include SYSCALLS_INC_H
};
#undef SYSCALLS_INC_H

#ifdef COMPAT_SYSCALLS_INC_H
namespace compat {
namespace NR {
#define ___SYSCALL(nr, nm) static constexpr unsigned nm = nr;
#include COMPAT_SYSCALLS_INC_H
}
}
static const char *the_compat_syscall_names[] = {
#define ___SYSCALL(nr, nm) [nr] = #nm,
#include COMPAT_SYSCALLS_INC_H
};
#endif

struct notrap_exception {
  taddr_t pc;
};

JOVE_REGISTER_TOOL("bootstrap", BootstrapTool);

typedef boost::format fmt;

static inline void print_command(const char **argv) {
  for (const char **argp = argv; *argp; ++argp) {
    llvm::errs() << *argp;

    if (*(argp + 1))
      llvm::errs() << ' ';
  }

  llvm::errs() << '\n';
}

static std::string ProcMapsForPid(pid_t);

static BootstrapTool *the_pTool = nullptr;
static void SignalHandler(int no);

BootstrapTool::~BootstrapTool() {}

scoped_fd &BootstrapTool::maps_for_child(void) {
  auto &fdmap = children.maps_fdmap;

  auto it = fdmap.find(_child);
  if (it == fdmap.end()) {
    std::string path_to_mem = "/proc/" + std::to_string(_child) + "/maps";
    int fd = sys::retry_eintr(::open, path_to_mem.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0)
      throw std::runtime_error("failed to open " + path_to_mem + ": " +
                               strerror(errno));

    return (*fdmap.emplace(_child, fd).first).second;
  }
  return (*it).second;
}

scoped_fd &BootstrapTool::mem_for_child(void) {
  auto &fdmap = children.mem_fdmap;

  auto it = fdmap.find(_child);
  if (it == fdmap.end()) {
    std::string path_to_mem = "/proc/" + std::to_string(_child) + "/mem";
    int fd = sys::retry_eintr(::open, path_to_mem.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0)
      throw std::runtime_error("failed to open " + path_to_mem + ": " +
                               strerror(errno));

    return (*fdmap.emplace(_child, fd).first).second;
  }
  return (*it).second;
}

template <bool Throw>
ssize_t BootstrapTool::peek(const taddr_t src,
                            uint8_t *const dst,
                            const size_t len) {
  auto peek_using_proc_mem = [&](void) -> bool {
    scoped_fd &fd = mem_for_child();
    aassert(fd);

    size_t n = 0;
    while (n != len) {
      size_t left = len - n;
      ssize_t ret =
          sys::retry_eintr(::pread64, fd.get<false>(), &dst[n], left, src + n);

      if (likely(ret > 0)) {
        n += static_cast<size_t>(ret);
        continue;
      }

      if constexpr (Throw) {
        aassert(ret != 0);
      } else {
        if (ret == 0)
          return false;
      }

      const int err = errno;
      aassert(ret < 0);

      if (err == EINTR)
        continue;

      if constexpr (Throw)
        throw std::runtime_error(std::string("peek failed: ") + strerror(err));
      else
        return false;
    }

    return n == len;
  };

  auto peek_using_process_vm = [&](void) -> bool {
    return ptrace::vm_read<Throw>(_child, src, dst, len) == len;
  };

  auto peek_using_peekdata = [&](void) -> bool {
    return ptrace::vm_peek<Throw>(_child, src, dst, len) == len;
  };

  if (likely(peek_using_proc_mem()) ||
      peek_using_process_vm() ||
      peek_using_peekdata())
    return len;

  abort();
}

template <bool Throw>
ssize_t BootstrapTool::poke(const taddr_t dst,
                            const uint8_t *src,
                            const size_t len) {
  auto poke_using_proc_mem = [&](void) -> bool {
    scoped_fd &fd = mem_for_child();
    if (unlikely(!fd))
      return false;

    size_t n = 0;
    while (n != len) {
      size_t left  = len - n;
      ssize_t ret =
          sys::retry_eintr(::pwrite64, fd.get<false>(), &src[n], left, dst + n);

      if (likely(ret > 0)) {
        n += static_cast<size_t>(ret);
        continue;
      }

      if (ret == 0) {
        abort(); /* should never happen */
      }

      aassert(ret < 0);
      const int err = errno;

      if (err == EINTR)
        continue;

      if constexpr (Throw) {
        throw ptrace::tracer_exception(err, dst);
      }

      return -err;
    }

    return n == len;
  };

  auto poke_using_process_vm = [&](void) -> bool {
    return ptrace::vm_write<Throw>(_child, dst, src, len) == len;
  };

  auto poke_using_pokedata = [&](void) -> bool {
    return ptrace::vm_poke<Throw>(_child, dst, src, len) == len;
  };

  if (likely(poke_using_proc_mem()) ||
      poke_using_process_vm() ||
      poke_using_pokedata())
    return len;

  if constexpr (Throw)
    throw ptrace::tracer_exception(EIO, dst);

  abort();
}

int BootstrapTool::Run(void) {
  long ret = -1L;
  the_pTool = this;

  for_each_binary(/* maybe_par_unseq, */ jv, [&](binary_t &b) {
    binary_state_t &x = state.for_binary<BootstrapTool>(b);

    B::_elf(x.Bin().get(), [&](ELFO &O) {
      auto &MaybeSOName = x._elf.MaybeSOName;
      if (MaybeSOName) {
        auto &SOName = *MaybeSOName;
        soname_map.emplace(SOName, index_of_binary(b, jv));

        vvmsg(((std::string(__ANSI_BOLD_MAGENTA "soname for ") + b.Name.c_str()) + " is ") + std::string(SOName) + (__ANSI_NORMAL_COLOR "\n"));
      }
    });

    for (const std::string &name : opts.SkipBins) {
      if (b.Name.find(name) != ip_string::npos) {
        if (IsVerbose())
          WithColor::warning()
              << llvm::formatv("skipping {0}\n", b.Name.c_str());

        x.Skip = true;
        break;
      }
    }
  });

  if (opts.ShowMe.size() == 1)
    ShowMe(opts.ShowMe.front());

  {
    auto e_lck = SafeDoNotShow.exclusive_access();
    auto &_ = SafeDoNotShow.x;

    _.resize(jv.Binaries.size());
    for (const unsigned idx : opts.NoShow)
      _.set(idx);
  }

  if (!fs::exists(opts.Prog)) {
    houts() << "program does not exist\n";
    return 1;
  }

#define INSTALL_SIG(sig)                                                       \
  do {                                                                         \
    struct sigaction sa;                                                       \
                                                                               \
    sigemptyset(&sa.sa_mask);                                                  \
    sa.sa_flags = SA_RESTART;                                                  \
    sa.sa_handler = SignalHandler;                                             \
                                                                               \
    if (::sigaction(sig, &sa, nullptr) < 0) {                                  \
      int err = errno;                                                         \
      houts() << llvm::formatv("sigaction failed: {0}\n", strerror(err)).str(); \
    }                                                                          \
  } while (0)

  INSTALL_SIG(SIGUSR1);
  INSTALL_SIG(SIGUSR2);
  if (ShouldSleepOnCrash()) {
    INSTALL_SIG(SIGSEGV);
    INSTALL_SIG(SIGABRT);
  }

#if 0
  aassert(SetAutomaticReaping(true));
#else
//aassert(!IsAutomaticReaping());
#endif

  if (IsCOFF)
    _coff.path_to_debug_log = temporary_dir() + "/stderr";

  //
  // bootstrap has two modes of execution.
  //
  // (1) attach to existing process (--attach pid)
  // (2) create new process (PROG -- ARG_1 ARG_2 ... ARG_N)
  //
  if (pid_t child = opts.PID) {
    saved_child = child;

    //
    // mode 1: attach
    //
    ret = _jove_sys_ptrace(PTRACE_ATTACH, child, 0UL, 0UL);
    if (unlikely(ret < 0)) {
      msg(llvm::formatv("PTRACE_ATTACH failed ({0})\n", strerror(-ret)).str());
      return 1;
    }

    //
    // since PTRACE_ATTACH succeeded, we know the tracee was sent a SIGSTOP.
    // wait on it.
    //
    if (IsVerbose())
      houts() << "waiting for SIGSTOP...\n";

    {
      int status;
      do
        ::waitpid(-1, &status, __WALL);
      while (!WIFSTOPPED(status));
    }

    if (IsVerbose())
      houts() << "waited on SIGSTOP.\n";

    {
      int tmp_options = PTRACE_O_TRACESYSGOOD |
                     /* PTRACE_O_EXITKILL   | */
                        PTRACE_O_TRACEEXIT  |
                     /* PTRACE_O_TRACEEXEC  | */
                        PTRACE_O_TRACEFORK  |
                        PTRACE_O_TRACEVFORK |
                        PTRACE_O_TRACECLONE;

      ret = _jove_sys_ptrace(PTRACE_SETOPTIONS, child, 0UL, tmp_options);
      if (unlikely(ret < 0)) {
        msg(llvm::formatv("{0}: PTRACE_SETOPTIONS failed ({1})\n", __func__,
                          strerror(-ret)).str());
      }
    }

    return TracerLoop(child);
  }

  //
  // mode 2: create new process
  //
  const pid_t child = saved_child = ({
    std::string path_to_exe;
    try {
      path_to_exe = fs::canonical(opts.Prog).string();
    } catch (...) {
      WithColor::error() << llvm::formatv(
          "failed to canonicalize given path (\"{0}\")\n", opts.Prog);
      return 1;
    }

    if (!fs::exists(path_to_exe)) {
      WithColor::error() << llvm::formatv(
          "no executable at given path (\"{0}\")\n", path_to_exe);
      return 1;
    }

    if (!fs::equivalent(path_to_exe, jv.Binaries.at(0).path_str())) {
      WithColor::error() << llvm::formatv("unexpected executable \"{0}\"\n",
                                          jv.Binaries.at(0).Name.c_str());
      return 1;
    }

#ifdef JOVE_HAVE_MEMFD
    scoped_fd memfd;
    if (!IsCOFF) {
      std::string name = "jove/bootstrap" + jv.Binaries.at(0).path_str();
      memfd = ::memfd_create(name.c_str(), 0);
      assert(memfd);

      const unsigned N = jv.Binaries.at(0).Data.size();
      if (robust::write(memfd.get(), &jv.Binaries.at(0).Data[0], N) == N)
        path_to_exe = "/proc/self/fd/" + std::to_string(memfd.get());
    }
#endif

    if (IsVerbose())
      msg(llvm::formatv("parent: running {0}\n", path_to_exe).str());

    struct {
      std::string path_to_wine;
      std::string path_to_exe;
    } _coff;

    if (IsCOFF) {
      _coff.path_to_wine = locator().wine(IsTarget32);
      _coff.path_to_exe = path_to_exe;
    }

    if (::chmod(temporary_dir().c_str(), 0777) < 0)
      throw std::runtime_error(
          "failed to change permissions of temporary directory: " +
          std::string(strerror(errno)));

    RunExecutable(
        IsCOFF ? locator().wine(IsTarget32) : path_to_exe,
        [&](auto Arg) {
          if (IsCOFF) {
            Arg(std::move(_coff.path_to_wine));
            Arg(std::move(_coff.path_to_exe));
          } else {
            Arg(std::move(opts.Prog));
          }
          for (auto &x : opts.Args)
            Arg(std::move(x));
        },
        [&](auto Env) {
          for (char **env = ::environ; *env; ++env)
            Env(*env);
          SetupEnvironForRun(Env);
          for (auto &y : opts.Envs)
            Env(std::move(y));

          if (fs::exists("/firmadyne/libnvram.so"))
            Env("LD_PRELOAD=/firmadyne/libnvram.so");

#if 0
          std::string wine_stderr_path = temporary_dir() + "/wine.stderr";
          if (IsVerbose())
            WithColor::note()
                << llvm::formatv("WINEDEBUGLOG={0}\n", wine_stderr_path);

          // FIXME look for preexisting WINEDEBUG?
          Env("WINEDEBUG=+module,+loaddll,+err,+process,+seh");
          Env("WINEDEBUGLOG=" + wine_stderr_path);
#endif
        },
        "", "",
        [&](const char **argv, const char **envp) {
          if (IsVerbose())
            print_command(argv);

          //
          // the request
          //
          _jove_sys_ptrace(PTRACE_TRACEME, 0UL, 0UL, 0UL);
          //
          // turns the calling thread into a tracee.  the thread continues to
          // run (doesn't enter ptrace-stop).  a common practice is to follow
          // the PTRACE_TRACEME with raise(SIGSTOP), but if we did that here
          // the parent would wait forever for the exec to (never) happen.
          //
          // we'll rely on the SIGTRAP being sent following a successful execve.
          //

          DropPrivileges();
        });
  });

  //
  // observe the (initial) stop
  //
  if (IsVerbose())
    houts() << "parent: waiting for initial stop of child " << child
               << "...\n";

  {
    int status;
    do
      ::waitpid(child, &status, 0);
    while (!WIFSTOPPED(status));
  }

  if (IsVerbose())
    houts() << "parent: initial stop observed\n";

  //
  // initialize objects required for exploration.
  //
  disas = std::make_unique<disas_t>();
  tcg = std::make_unique<tcg_t<>>();
  if (opts.Symbolize) {
  symbolizer = std::make_unique<symbolizer_t>(jv, locator(), opts.Addr2Line);
  }
  E = std::make_unique<explorer_t<IsToolMT, IsToolMinSize>>(
      jv_file, jv, *disas, 0);
//E->SetVerbosityLevel(0); /* STFU */
//libbpf_set_memlock_rlim(0);
  emulator = std::make_unique<ptrace_emulator_t>(*this, *disas);
  emulator->SetVerbosityLevel(GetVerbosityLevel());
  E->set_newbb_proc(std::bind(&BootstrapTool::on_new_basic_block, this,
                              std::placeholders::_1,
                              std::placeholders::_2,
                              std::placeholders::_3));
  E->set_newfn_proc(std::bind(&BootstrapTool::on_new_function, this,
                              std::placeholders::_1,
                              std::placeholders::_2));

  //
  // look around, what do we see?
  //
  _child.store(child, std::memory_order_relaxed);
  Engaged = true;

//llvm::errs() << ProcMapsForPid(_child);

  if (!has_ProcMapQuery)
    ScanAddressSpace(child);

  if (has_ProcMapQuery || IsVerbose()) {
    //
    // we should be at the entry point of the dynamic linker
    //
    ptrace::target_tracee_state_t tracee_state;
    tracee_state.get(child);

    const auto pc = tracee_state.program_counter();

    auto BBPair = block_at_program_counter(pc);

    if (unlikely(!is_basic_block_index_valid(BBPair.second)))
      msg(llvm::formatv(
              "failed to translate block at first ptrace-stop @ {0}\n",
              description_of_program_counter(pc, true)).str());

    if (IsVerbose())
      msg(llvm::formatv("first ptrace-stop @ {0}\n",
                        description_of_program_counter(pc, true)).str());
  }

  //
  // establish options
  //
  ret = _jove_sys_ptrace(PTRACE_SETOPTIONS, child, 0UL, ptrace_options);
  if (unlikely(ret < 0)) {
    msg(llvm::formatv("{0}: PTRACE_SETOPTIONS failed ({1})\n", __func__,
                      strerror(-ret)).str());
  }

  if (opts.BpfBreakpoints)
    CreateRingbufferAndConsumer();

  //
  // go
  //
  aassert(_jove_sys_ptrace((opts.Syscalls || opts.BpfBreakpoints)
                               ? PTRACE_SYSCALL
                               : PTRACE_CONT,
                           child, 0UL, 0UL) == 0);

  return TracerLoop(child);
}

void BootstrapTool::Reset(void) {
  Engaged = true;

  //
  // forget what we think we know
  //
  {
  auto e_lck = safe_trapmap.exclusive_access();
  safe_trapmap.m.clear();
  }
  Loaded.clear();
  {
    auto e_lck = SafeProcMaps.exclusive_access();

    SafeProcMaps.Cached.clear();
    SafeProcMaps.Map.clear();
  }
  {
    auto e_lck = SafeAddressSpace.exclusive_access();
    SafeAddressSpace.m.clear();
  }
#if 0
  children.set.clear();
#endif
  children.mem_fdmap.clear();
  children.maps_fdmap.clear();
  children.is_target_map.clear();
  children_syscall_state_map.clear();

  this->_r_debug.Reset();

  emulator->ExecutableRegionAddress = 0x0;

#if defined(TARGET_I386)
  emulator->fs_base = ~0ul;
  emulator->fs_base = ~0ul;
#endif

  /* TODO for each in Loaded */
  for_each_binary(jv, [&](binary_t &b) { state.for_binary<BootstrapTool>(b).Reset(); });
  for_each_binary(initial_jv0, [&](auto &b) { initial_state.for_binary<BootstrapTool>(b).Reset(); });

  const pid_t consumer_pid = this->_producer.consumer_pid;
  if (opts.BpfBreakpoints && consumer_pid) {
    //
    // we are the producer.
    //
    aassert(pidfd_send_signal(this->_producer.consumer_pidfd.get(), SIGRTMIN, nullptr, 0) == 0);

    const int fd = _producer.fd.get();
    uint32_t N = UINT32_MAX;
    robust::write(fd, &N, sizeof(N));
  }
}

taddr_t BootstrapTool::pc_of_offset(taddr_t off, const binary_t &b) {
  const auto &x = state.for_binary<BootstrapTool>(b);
  aassert(x.HasLoadAddr());

  // TODO? we can use the cached proc maps to get this faster
  return pc_of_va(B::cached::va_of_offset(x.cb, off), b);
}

taddr_t BootstrapTool::pc_of_va(taddr_t addr, const binary_t &b) {
  const auto &x = state.for_binary<BootstrapTool>(b);
  aassert(x.HasLoadAddr());

  return x.LoadAddr + addr;
}

taddr_t BootstrapTool::va_of_pc(taddr_t pc, const binary_t &b) {
  auto &x = state.for_binary<BootstrapTool>(b);
  aassert(x.HasLoadAddr());

  return pc - x.LoadAddr;
}

static struct ring_buffer *the_prb = nullptr;

int BootstrapTool::TracerLoop(pid_t child) {
  siginfo_t si;
  long sig = 0;
  unsigned long syscall_or_cont = opts.Syscalls ? PTRACE_SYSCALL : PTRACE_CONT;
  const unsigned SavedGeneration = jv.generation.load(boost::memory_order_relaxed);
  const unsigned SavedNumBinaries = jv.NumBinaries();

  std::conditional_t<std::is_void_v<ptrace::compat_tracee_state_t>,
                     std::monostate,
                     ptrace::compat_tracee_state_t>
      compat_tracee_state;

  ptrace::tracee_state_t
      tracee_state;

  auto target_tracee_state = [&]() -> ptrace::target_tracee_state_t & {
    return [&]<typename Native, typename Compat>(Native &native, Compat &compat) -> ptrace::target_tracee_state_t & {
          if constexpr (ptrace::is_target_compat &&
                        !std::is_same_v<Compat, std::monostate>)
            return compat;
          else
            return native;
    }(tracee_state, compat_tracee_state);
  };

  ptrace::target_tracee_state_t &the_target_tracee_state = target_tracee_state();

  BOOST_SCOPE_DEFER [&] {
    const pid_t consumer_pid = this->_producer.consumer_pid;

    if (opts.BpfBreakpoints && consumer_pid) {
      struct pollfd pfd = {.fd = this->_producer.consumer_pidfd.get(), .events = POLLIN};
      int poll_ret = sys::retry_eintr(::poll, &pfd, 1, 0 /* timeout */);
      if (poll_ret == 0) {
        //
        // consumer process hasn't exited. why?
        //
        WithColor::error() << "consumer hasn't exited!\n";
      }
#if 0
      _jove_sys_kill(consumer_pid, SIGUSR2);

      vvmsg(__ANSI_MAGENTA "waiting for consumer to exit..." __ANSI_NORMAL_COLOR);
      WaitForProcessToExit(consumer_pid);
      vvmsg(__ANSI_MAGENTA "consumer exited." __ANSI_NORMAL_COLOR);
#endif
    }
  };

#ifndef JOVE_BOOTSTRAP_EAGER_INVALIDATION
  BOOST_SCOPE_DEFER [&] {
    bool Changed = false;

    Changed = Changed || (SavedNumBinaries != jv.NumBinaries());
    Changed = Changed || (jv.generation.load(boost::memory_order_relaxed) != SavedGeneration);

    if (Changed)
      jv.InvalidateAllFunctionAnalyses();
  };
#endif

#if 0
  std::unique_ptr<std::thread> up_consumer_thd;
          up_consumer_thd = std::make_unique<std::thread>(
              [&](struct ring_buffer &rb) -> void {
                for (;;) {
                  int ret = ring_buffer__poll(&rb, -1);
                  if (ret == -EINTR) {
                    if (HasExited.test(std::memory_order_relaxed))
                      break;
                    continue;
                  }

                  if (ret <= 0)
                    break;
                }
              },
              std::ref(*this->prb));

  BOOST_SCOPE_DEFER [&] {
    std::thread *p_consumer_thd = up_consumer_thd.get();
    if (p_consumer_thd) {
      std::thread &consumer_thd = *p_consumer_thd;
      if (HasExited.test(std::memory_order_relaxed)) {
        pthread_kill(consumer_thd.native_handle(), SIGUSR1);
      }
      consumer_thd.join();
    }
  };
#endif

  if (opts.BpfBreakpoints)
    syscall_or_cont = PTRACE_SYSCALL;

  {
    for (;; (void)({
           if (!(child < 0)) {

             if (sig) {
//             aassert(child == si.si_pid);

#if 0
               const bool suppress =
                   (sig == SIGCHLD && (ignore_sigchld.erase(child) > 0)) ||
                   (sig == SIGSTOP && (ignore_sigstop.erase(child) > 0));
#else
               const bool suppress = false;
#endif
               if (suppress) {
                 if (IsVeryVerbose())
                   msg(llvm::formatv("suppressing signal {0} to {1}!", sig,
                                     child).str());

                 sig = 0;
               } else {
                 if (opts.Signals)
                   msg(llvm::formatv("delivering signal {0} <{1}> to {2}", sig,
                                     strsignal(sig), child).str());
               }
             }

             long ret = _jove_sys_ptrace(syscall_or_cont, child, 0UL, sig);
             if (unlikely(ret < 0))
               msg(llvm::formatv("failed to resume tracee {0}: {1}\n", child,
                                 strerror(-ret)).str());
           }

           sig = 0;

           0;
         })) {

      //
      // wait for a child process to stop or terminate
      //
      int status;
      child = _jove_sys_wait4(-1, &status, __WALL, NULL);
      _child.store(child, std::memory_order_relaxed);
      if (unlikely(child < 0)) {
        const int err = -child;
        assert(err != EINTR);

        if (IsVerbose())
          msg(llvm::formatv("exiting... ({0})\n", strerror(err)).str());

        break;
      }

#if 0
      children.set.insert(child);
#endif

      if (likely(WIFSTOPPED(status))) {
        const bool target = std::is_void_v<ptrace::compat_tracee_state_t> ||
                            is_child_target(child);

        const bool compat = is_child_compat_of_target(target);

        const int stopsig = WSTOPSIG(status);
        if (stopsig == (SIGTRAP | 0x80)) {
          //
          // (1) Syscall-enter-stop and syscall-exit-stop are observed by the
          // tracer as waitpid(2) returning with WIFSTOPPED(status) true, and-
          // if the PTRACE_O_TRACESYSGOOD option was set by the tracer- then
          // WSTOPSIG(status) will give the value (SIGTRAP | 0x80).
          //
          [&]<typename Compat>(Compat &the_compat_tracee_state) {
            if constexpr (std::is_same_v<Compat, std::monostate>) {
              assert(target);
              on_syscall_enter_or_exit<false>(tracee_state);
            } else {
              if (compat) {
                the_compat_tracee_state.get(child);
                on_syscall_enter_or_exit<true>(the_compat_tracee_state);
              } else {
                on_syscall_enter_or_exit<false>(tracee_state);
              }
            }
          }(compat_tracee_state);

          continue;
        }

        //
        // this is an opportunity to examine the state of the tracee
        //
        {
          auto it = this->forked.find(child);
          if (it != this->forked.end()) {
            pid_t parent = (*it).second;
            this->forked.erase(it);

            this->fork(parent, child);
            child = -1;
            continue;
          }
        }
#if 0
again:
#endif
        if (target) {

          if (unlikely(rendezvous_with_dynamic_linker())) {
            if (opts.BpfBreakpoints && !opts.Syscalls) {
              syscall_or_cont = PTRACE_CONT;
            }

#if 0
            if (opts.BpfBreakpoints) {
            aassert(!up_consumer_thd.get());
            }
#endif
          }

          //
          // optimistically assume we're at a software-breakpoint
          //
          the_target_tracee_state.get(child);

#if defined(__mips64) || defined(__mips__)
          //
          // recognize the 'jr $zero' hack. This trickery is to avoid emulating
          // the delay slot instruction of a return instruction.
          //
          if (the_target_tracee_state.cp0_epc == 0) {
            //
            // from here on out we are assuming a 'jr $ra' was replaced with
            // 'jr $zero', so we simply set the program counter to the return
            // address register.
            //
            taddr_t RetAddr = the_target_tracee_state.regs[31 /* ra */];

            the_target_tracee_state.cp0_epc = RetAddr;
            the_target_tracee_state.set(child);

            sig = 0; /* suppress */

            on_return(child, invalid_binary_index, 0 /* XXX */, RetAddr);
            continue;
          }
#endif

          if (unlikely(this->_r_debug.brk_pc == the_target_tracee_state.program_counter())) {
            vvmsg(__ANSI_BOLD_MAGENTA "_r_debug.brk_pc!" __ANSI_NORMAL_COLOR);
            aassert(UpdateVM(child));

//          houts() << ProcMapsForPid(child);
//          dump_link_map();
//          synchronize_ring_buffer();
//          sleep(1);

            const taddr_t rdbg_va = this->_r_debug.va;
            assert(rdbg_va);

            struct r_debug rdbg;
            if (likely(rdbg_va &&
                !catch_exception([&] { peek(rdbg_va, (uint8_t *)(&rdbg), sizeof(rdbg)); }))) {
              const int state_last = _r_debug.last_state;
              const int state_now = rdbg.r_state;
              aassert(state_now >= 0 && state_now <= 2);

#if 0
              if (!(state_last == -1 && state_now == r_debug::RT_ADD))
#endif
                _r_debug.last_state = state_now;

              std::vector<ConsumerLoaded_t> loadedv;

              BOOST_SCOPE_DEFER [&] {
                const pid_t consumer_pid = this->_producer.consumer_pid;
                if (opts.BpfBreakpoints && consumer_pid) {
                  const int fd = _producer.fd.get();
                  uint32_t N = loadedv.size();
                  if (N) {
                    //
                    // signal consumer
                    //
                    struct pollfd pfd = {.fd = this->_producer.consumer_pidfd.get(), .events = POLLIN};
                    int poll_ret = sys::retry_eintr(::poll, &pfd, 1, 0 /* timeout */);
                    if (poll_ret != 0) {
                      //
                      // consumer process has exited. why?
                      //
                      WithColor::error()
                          << (__ANSI_BOLD_RED
                              "consumer is down!" __ANSI_NORMAL_COLOR "\n");
                    }

                    vvmsg("signaling consumer...");
                    aassert(pidfd_send_signal(this->_producer.consumer_pidfd.get(), SIGRTMIN, nullptr, 0) == 0);

                    //
                    // inform the consumer what was loaded/unloaded.
                    //
                    vvmsg((__ANSI_MAGENTA "writing N=") + std::to_string(N) + __ANSI_NORMAL_COLOR);
                    robust::write(fd, &N, sizeof(N));
                    robust::write(fd, loadedv.data(),
                                  loadedv.size() * sizeof(ConsumerLoaded_t));

                    if (~this->pshared->SignaledPosition.load(std::memory_order_relaxed) == 0) {
                      struct ring_buffer *const prb = the_prb;
                      assert(prb);
                      struct ring_buffer &rb = *prb;
                      struct ring *const pr = ring_buffer__ring(prb, 0);
                      struct ring &r = *pr;

                      this->pshared->SignaledPosition.store(ring__producer_pos(&r));
                    }
                  }
                }
              };

              const bool FirstTime = state_last == -1;
              if (FirstTime) {
                aassert(state_now == r_debug::RT_ADD);
                vvmsg(__ANSI_MAGENTA "RT_ADD (first time)" __ANSI_NORMAL_COLOR);
                  dump_link_map();

                //
                // inform the consumer of all load addresses
                //
                while_each_link_entry(rdbg, [&](const char *name, taddr_t LoadAddr) -> bool {
                  if (unlikely(!name))
                    return false;

                  auto its_the_index_of_binary = [&](binary_index_t BIdx) -> void {
                    aassert(is_binary_index_valid(BIdx));

#if 1
                    if (BIdx == exe_BIdx)
                      return; /* still being loaded */
#endif

                    const auto &b = jv.Binaries.at(BIdx);
                    auto &x = state.for_binary<BootstrapTool>(b);
                    if (x.Loaded()) {
                      aassert(x.LoadAddr == LoadAddr);
                    } else {
                      x.LoadAddr = LoadAddr;
                      this->found_binary(b, x);
                      aassert(x.Loaded());
                    }

                    loadedv.emplace_back(index_of_binary(b), LoadAddr);
                  };

                  if (name[0] == '/') {
                    its_the_index_of_binary(this->BinaryFromPath<true>(name));
                  } else {
                    auto it = soname_map.find(name);
                    if (it != soname_map.end())
                      its_the_index_of_binary((*it).second);
                  }

                  return true;
                });
              } else {
#if 0
                if (state_now == r_debug::RT_DELETE) {
                  //
                  // something is being unloaded. if we allow the consumer to keep
                  // going, it may eventually encounter old code.
                  //
                  if (opts.BpfBreakpoints && consumer_pid) {
                    vvmsg("signaling consumer...");
                    _jove_sys_kill(consumer_pid, SIGRTMIN);
                  }
                }
#endif

                if (state_now == r_debug::RT_CONSISTENT) {
#if 0
                  if (state_last != r_debug::RT_DELETE) {
                    if (opts.BpfBreakpoints && consumer_pid) {
                      vvmsg("signaling consumer...");
                      _jove_sys_kill(consumer_pid, SIGRTMIN);
                    }
                  }
#endif

                    vvmsg((__ANSI_MAGENTA "RT_CONSISTENT (") + std::string(description_of_rstate(state_last)) + (")" __ANSI_NORMAL_COLOR));

                    switch (state_last) {
                    case r_debug::RT_ADD:
                      //
                      // dlopen() finished. figure out which binary it is, and
                      // inform the consumer that b was loaded.
                      //
                      while_each_link_entry(rdbg, [&](const char *name, taddr_t LoadAddr) -> bool {
                        if (unlikely(!name))
                          return false;

                        auto its_the_index_of_binary = [&](binary_index_t BIdx) -> void {
                          if (unlikely(!is_binary_index_valid(BIdx)))
                            return;

                          binary_t &b = jv.Binaries.at(BIdx);

                          auto &x = state.for_binary<BootstrapTool>(b);
                          if (!this->Loaded.contains(BIdx)) {
                            x.LoadAddr = LoadAddr;
                            assert(!x.Loaded());
                            this->found_binary(b, x);
                            assert(x.Loaded());

                            loadedv.emplace_back(BIdx, LoadAddr);
                            return;
                          }

                          aassert(x.Loaded());
                          aassert(x.LoadAddr == LoadAddr);
                          return;
                        };

                        if (name[0] == '/') {
                          its_the_index_of_binary(this->BinaryFromPath<true>(name));
                        } else {
                          auto it = soname_map.find(name);
                          if (it == soname_map.end()) {
                            vvmsg(std::string("unknown binary ") + name);
                          } else {
                            its_the_index_of_binary((*it).second);
                          }
                        }

                        return true;
                      });
                      break;

                    case r_debug::RT_DELETE:
                      //
                      // dlclose() finished. figure out which binary it is, and
                      // inform the consumer that b was unloaded.
                      //
                      unordered_set<binary_index_t> LoadedLast = this->Loaded;
                      while_each_link_entry(rdbg, [&](const char *name, taddr_t LoadAddr) -> bool {
                        if (unlikely(!name))
                          return false;

                        auto its_the_index_of_binary = [&](binary_index_t BIdx) -> void {
                          if (unlikely(!is_binary_index_valid(BIdx)))
                            return;

                          LoadedLast.erase(BIdx);
                        };

                        if (name[0] == '/') {
                          its_the_index_of_binary(this->BinaryFromPath<true>(name));
                        } else {
                          auto it = soname_map.find(name);
                          if (it != soname_map.end()) {
                            its_the_index_of_binary((*it).second);
                          }
                        }

                        return true;
                      });
                      aassert(LoadedLast.size() == 1);
                      binary_index_t TheBIdx = (*LoadedLast.begin());
                      aassert(is_binary_index_valid(TheBIdx));
                      binary_t &b = jv.Binaries.at(TheBIdx);
                      auto &x = state.for_binary<BootstrapTool>(b);
                      x.Reset();

                      loadedv.emplace_back(TheBIdx, std::numeric_limits<taddr_t>::max());
                      break;
                    }
                } else {
                  vvmsg(__ANSI_MAGENTA +
                        std::string(description_of_rstate(state_now)) +
                        (__ANSI_NORMAL_COLOR " (continuing)"));
                  dump_link_map();
                }
              }
            }
          }

          if (likely(handle_breakpoint<false>(the_target_tracee_state))) {
#if 0
            long ret = _jove_sys_ptrace(syscall_or_cont, child, 0UL, 0);
            if (unlikely(ret != 0)) {
              if (IsVerbose())
                WithColor::warning() << (fmt("failed to resume tracee: %s\n") % strerror(-ret)).str();
            }
            _child = child = _jove_sys_wait4(-1, &status, __WALL, NULL);
            if (likely(WIFSTOPPED(status)))
              goto again;
#else
            continue;
#endif
          }
        }

        auto program_counter = [&](void) -> auto {
          if (!target)
            the_target_tracee_state.get(child);

          return the_target_tracee_state.program_counter();
        };

        //
        // the following kinds of ptrace-stops exist:
        //
        //   (1) syscall-stops
        //   (2) PTRACE_EVENT stops
        //   (3) group-stops
        //   (4) signal-delivery-stops
        //
        // they all are reported by waitpid(2) with WIFSTOPPED(status) true.
        // They may be differentiated by examining the value status>>8, and if
        // there is ambiguity in that value, by querying PTRACE_GETSIGINFO.
        // (Note: the WSTOPSIG(status) macro can't be used to perform this
        // examination, because it returns the value (status>>8) & 0xff.)
        //
        if (likely(stopsig == SIGTRAP)) {
          const unsigned int event = (unsigned int)status >> 16;

          //
          // PTRACE_EVENT stops (2) are observed by the tracer as waitpid(2)
          // returning with WIFSTOPPED(status), and WSTOPSIG(status) returns
          // SIGTRAP.
          //
          if (unlikely(event)) {
            switch (event) {
            default:
              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("unknown ptrace event {0}\n", event).str());
              break;

            case PTRACE_EVENT_VFORK:
            case PTRACE_EVENT_FORK: {
              unsigned long new_child;
              if (_jove_sys_ptrace(PTRACE_GETEVENTMSG, child, 0UL,
                                   reinterpret_cast<uintptr_t>(&new_child)) < 0) {
                die("PTRACE_GETEVENTMSG on fork()/vfork()");
              }

              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("<PTRACE_EVENT_{0}FORK> {1} => {2}",
                                  event == PTRACE_EVENT_VFORK ? "V" : "", child,
                                  new_child).str());

//            sig = SIGSTOP;
              this->forked.emplace(new_child, child);
              break;
            }
            case PTRACE_EVENT_CLONE: {
              unsigned long new_child;
              _jove_sys_ptrace(PTRACE_GETEVENTMSG, child, 0UL,
                               reinterpret_cast<uintptr_t>(&new_child));

              if (opts.PrintPtraceEvents)
                msg(llvm::formatv(
                    "ptrace event (PTRACE_EVENT_CLONE) -> {0} [{1}]",
                    new_child, child).str());

              this->forked.emplace(new_child, child);
              break;
            }
            case PTRACE_EVENT_VFORK_DONE:
              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("ptrace event (PTRACE_EVENT_VFORK_DONE) [{0}]", child).str());
              break;
            case PTRACE_EVENT_EXEC: {
              unsigned long new_pid;
              long ret =
                  _jove_sys_ptrace(PTRACE_GETEVENTMSG, child, 0UL,
                                   reinterpret_cast<uintptr_t>(&new_pid));
              if (unlikely(ret < 0)) {
                WithColor::warning() << llvm::formatv(
                    "PTRACE_GETEVENTMSG failed: {0} (PTRACE_EVENT_EXEC)\n",
                    strerror(-ret));

                new_pid = child;
              }

              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("<PTRACE_EVENT_EXEC> [{0}]\n", new_pid).str());

              exe_path_.resize(2 * PATH_MAX);

              {
                ssize_t len = ({
                  char buff[PATH_MAX];
                  snprintf(buff, sizeof(buff), "/proc/%lu/exe", new_pid);

                  ::readlink(buff, &exe_path_[0], exe_path_.size() - 1);
                });

                aassert(len != exe_path_.size());
#if 0
                if (len < 0) {
                  len = 0;

                  int err = errno;
                  WithColor::warning() << llvm::formatv(
                      "readlink() of {0} failed: {1} (PTRACE_EVENT_EXEC)\n",
                      buff, strerror(err));
                }
#endif
                exe_path_.resize(len);
              }

              std::vector<std::string> args;

              {
                std::string argv;
                {
                  char buff[PATH_MAX];
                  snprintf(buff, sizeof(buff), "/proc/%lu/cmdline", new_pid);
                  argv = read_file_into_string(buff);
                }

                const char *p = argv.data();
                const char *end = p + argv.size();

                while (p < end) {
                  const char *q =
                      static_cast<const char *>(memchr(p, '\0', end - p));

                  if (!q) {
                    break; // malformed, but be defensive
                  }

                  if (q > p) { // skip empty final NUL
                    args.emplace_back(p, q);
                  }

                  p = q + 1;
                }

              }

              this->exe_path = exe_path_.c_str();
              if (IsVerbose())
                msg(llvm::formatv("tracee {0} exec'd {1}\n", new_pid, exe_path_).str());

              this->exe_BIdx = this->BinaryFromPath<true>(this->exe_path);

              if (opts.BpfBreakpoints)
                syscall_or_cont = PTRACE_SYSCALL;

              //
              // the address space has been reset, so we need
              // to clear our breakpoint tables and anything else that is
              // dependent on the tracee's state.
              //
              this->Reset(); /* right arch is assumed */
              const pid_t consumer_pid = this->_producer.consumer_pid;
              if (opts.BpfBreakpoints && consumer_pid) {
                int ret = _jove_sys_ptrace(PTRACE_BPF_SET_RINGBUF, _child.load(std::memory_order_relaxed), this->bpf_ringbuffer_fd.get(), 0);
                aassert_msg(ret == 0, [&](void) -> std::string { return strerror(-ret); });
              }

              ConsumerLoaded_t LoadedFirst(0, std::numeric_limits<taddr_t>::max());

              BOOST_SCOPE_DEFER [&] {
                if (opts.BpfBreakpoints && consumer_pid) {
                  uint32_t One = 1;

                  vvmsg(__ANSI_MAGENTA "writing N=1" __ANSI_NORMAL_COLOR);

                  const int fd = _producer.fd.get();
                  robust::write(fd, &One, sizeof(One));
                  robust::write(fd, &LoadedFirst, sizeof(LoadedFirst));
                }
              };

              auto DetachFromChild = [&](void) -> void {
                if (IsVerbose())
                  msg(llvm::formatv("detaching from {0}!\n", child).str());

                if (_jove_sys_ptrace(PTRACE_DETACH, child, 0UL, 0UL) < 0) {
                  int err = errno;
                  die("PTRACE_DETACH on exec of wineserver: " + std::string(strerror(err)));
                }

                ::kill(child, SIGCONT);

#if 0
                child = -1;
#endif
              };

              bool ShouldDetach = false;

              if (!is_child_target(child))
                Engaged = false;

              try {

              const std::string path_to_wine_server = locator().wine_server(IsTarget32);
              const std::string path_to_wine_preloader = locator().wine_preloader(IsTarget32);

              if (fs::equivalent(path_to_wine_server, exe_path_)) {
                ShouldDetach = true;
              } else if (fs::equivalent(path_to_wine_preloader, exe_path_)) {
                aassert(args.size() >= 3);

                if (!fs::equivalent(args.at(2), jv.Binaries.at(0).path_str())) {
                  ShouldDetach = true;

#if 0
                houts() << "preloader!\n";
                for (const auto &arg : args)
                  houts() << "arg=" << arg << '\n';
#endif
                }
              }

              } catch (const std::exception &) {}

              if (ShouldDetach) {
                Engaged = false;
                DetachFromChild();
              } else if (Engaged) {
                if (has_ProcMapQuery) {
                  aassert(UpdateVM(child));

                  ptrace::tracee_state_t tracee_state;
                  tracee_state.get(child);
                  const auto pc = tracee_state.program_counter();
                  const binary_index_t BIdx = binary_at_program_counter(pc);
                  aassert(is_binary_index_valid(BIdx));

                  if (IsVerbose())
                    msg(llvm::formatv("exec'd program at {0}", description_of_program_counter(pc)).str());

                  const pid_t consumer_pid = this->_producer.consumer_pid;
                  if (opts.BpfBreakpoints && consumer_pid) {
                    binary_t &b = jv.Binaries.at(BIdx);
                    auto &x = state.for_binary<BootstrapTool>(b);
                    aassert(x.HasLoadAddr());

                    LoadedFirst = ConsumerLoaded_t(BIdx, x.LoadAddr);
                  }
                } else {
                  ScanAddressSpace(child, true);
                }

                if (opts.ShowMeOnExec.size() == 1)
                  ShowMe(opts.ShowMeOnExec.front());
              }

              break;
            }

            case PTRACE_EVENT_EXIT:
              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("ptrace event (PTRACE_EVENT_EXIT) [{0}]", child).str());

              if (child == saved_child) {
#if 0
                if (opts.BpfBreakpoints) {
                  const pid_t consumer_pid = this->_producer.consumer_pid;
                  _jove_sys_kill(consumer_pid, SIGUSR2);
                }
#endif

                if (IsVerbose())
                  msg("Child (" + std::string(this->exe_path) + ") has exited.");

                const pid_t consumer_pid = this->_producer.consumer_pid;
                if (opts.BpfBreakpoints && consumer_pid) {
                  struct pollfd pfd = {.fd = this->_producer.consumer_pidfd.get(), .events = POLLIN};
                  int poll_ret = sys::retry_eintr(::poll, &pfd, 1, 0 /* timeout */);
                  if (poll_ret == 0) {
                    vvmsg("telling consumer to exit");
#if 0
                    _jove_sys_kill(consumer_pid, SIGUSR2);
#else
                    if (pidfd_send_signal(this->_producer.consumer_pidfd.get(), SIGUSR2, nullptr, 0) < 0) {
                      int err = errno;

                      if (err != ESRCH) {
                        if (IsVerbose())
                          WithColor::error() << llvm::formatv("pidfd_send_signal to consumer failed: {0}\n",
                                                              strerror(err));
                      }
                    }
#endif
                  } else {
                    vvmsg("consumer has already exited!");
                  }
                }
              }
              break;
            case PTRACE_EVENT_STOP: {
              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("ptrace event (PTRACE_EVENT_STOP) [{0}]", child).str());

              auto it = interrupted.find(child);
              if (it != interrupted.end()) {
                const auto &the_pair = (*it).second;
                if (opts.BpfBreakpoints) {
                  //
                  // if address spaces are not the same, immediately fork to create the consumer */
                  //
                  if (the_pair.second) {
                    this->saved_child = child;
                    this->CreateRingbufferAndConsumer();
                  }
                }

                ptrace::tracee_state_t state;
                state.get(child);
                state.program_counter() = the_pair.first;
                state.set(child);

                interrupted.erase(it);
              }
              break;
            }
            case PTRACE_EVENT_SECCOMP:
              if (opts.PrintPtraceEvents)
                msg(llvm::formatv("ptrace event (PTRACE_EVENT_SECCOMP) [{0}]",
                                  child)
                        .str());
              break;
            }
          } else {
            if (target) {
              if (unlikely(!handle_breakpoint<false>(the_target_tracee_state))) {
                if (opts.PrintPtraceEvents)
                  msg("mysterious ptrace event");
              }
            }
          }
        } else if (is_stopping_signal(stopsig) &&
                   _jove_sys_ptrace(PTRACE_GETSIGINFO, child, 0UL,
                                    reinterpret_cast<uintptr_t>(&si)) < 0) {
          //
          // (3) group-stop
          //

          if (opts.PrintPtraceEvents)
            msg(llvm::formatv("ptrace group-stop [{0}]", child).str());

          // When restarting a tracee from a ptrace-stop other than
          // signal-delivery-stop, recommended practice is to always pass 0 in
          // sig.
          sig = 0;
        } else {
          //
          // (4) signal-delivery-stop
          //

          // deliver it
          sig = stopsig;

          if (stopsig == SIGSEGV) {
            if (IsVerbose()) {
              msg(llvm::formatv("sigsegv @ {0}", description_of_program_counter(program_counter(), true)).str());
            }
          } else if (stopsig == SIGSTOP) {
          }
        }
      } else {
        int the_status = -1;
        if (WIFEXITED(status)) {
          the_status = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
          the_status = 128 + WTERMSIG(status);
        } else {
          die("?");
        }

        //
        // the child terminated
        //
        if (IsVerbose())
          msg(llvm::formatv("child {0} terminated ({1})", child, the_status).str());

        child = -1;
      }
    }
  }

  IgnoreCtrlC(); /* user probably doesn't want to interrupt the following */

  {
    //
    // fix ambiguous indirect jumps. why do we do this here? because this
    // process involves removing edges from the graph, which can be messy.
    //
    std::atomic<unsigned> NumChanged = 0;

    for_each_binary(maybe_par_unseq, jv, [&](binary_t &b) {
      auto &ICFG = b.Analysis.ICFG;

      for (;;) {
        taddr_t TermAddr = 0;

        bb_t bb;
        {
          auto s_lck = b.BBMap.shared_access();

          auto vi_pair = ICFG.vertices();
          for (auto vi = vi_pair.first; vi != vi_pair.second; ++vi) {
            bb = *vi;

            if (ICFG[bb].Term.Type != TERMINATOR::INDIRECT_JUMP)
              continue;

            if (IsAmbiguousIndirectJump(ICFG, bb)) {
              TermAddr = ICFG[bb].Term.Addr;
              break;
            }
          }
        }

        if (!TermAddr)
          break;

        if (E->fix_ambiguous_indirect_jump(b, state.for_binary<BootstrapTool>(b).cb, TermAddr)) {
          eager_invalidate_block(ICFG[bb], b);
          ++NumChanged;
        }
      }
    });

    if (IsVerbose())
      if (unsigned c = NumChanged.load())
        msg(llvm::formatv("fixed {0} ambiguous indirect jump{1}", c,
                          c > 1 ? "s" : "").str());
  }

  return 0;
}

BootstrapTool::ConsumerArg_t::ConsumerArg_t(BootstrapTool *ptool, pid_t pid)
    : ptool(ptool), pid(pid),
      explorer(std::make_unique<explorer_t<IsToolMT, IsToolMinSize>>(
          ptool->jv_file, ptool->jv, *ptool->disas, 0)) {}

struct ring_buffer &BootstrapTool::create_ringbuffer(void) {
  ring_buffer_sample_fn fn = [](void *ctx, void *data, size_t size) -> int {
//  assert(size == sizeof(bootstrap_bpf_event));

    ConsumerArg_t &arg = *((ConsumerArg_t *)ctx);
    auto &e = *reinterpret_cast<bootstrap_bpf_event *>(data);
    BootstrapTool &tool = *arg.ptool;

    if (tool._consumer.Signaled.load(std::memory_order_relaxed))
      return -ECANCELED;

#if 0
    arg.ptool->on_control_flow(arg.pid, e.src, e.dst, *arg.explorer);
#endif

    auto &SafeAddressSpace = tool.SafeAddressSpace;

#define ____on_program_point____(name)                                         \
  std::string BOOST_PP_CAT(name,_desc);                                        \
  binary_index_t BOOST_PP_CAT(name,_BIdx) = invalid_binary_index;              \
  (void)({                                                                     \
    auto it = intvl_map_find(SafeAddressSpace.m, e.name);                      \
    if (unlikely(it == SafeAddressSpace.m.end())) {                            \
      /* XXX this should *only* happen for glibc's __libc_early_init */        \
      BOOST_PP_CAT(name,_BIdx) = tool.binary_at_program_counter(e.name);       \
    } else {                                                                   \
      BOOST_PP_CAT(name,_BIdx) = (*it).second;                                 \
    }                                                                          \
    const auto &b = tool.initial_jv0.Binaries.at(BOOST_PP_CAT(name,_BIdx));    \
    const auto &x = tool.initial_state.for_binary<BootstrapTool>(b);           \
    if (x.HasLoadAddr()) {                                                     \
      const taddr_t Addr = e.name - x.LoadAddr;                                \
      BOOST_PP_CAT(name,_desc) = b.Name.c_str();                               \
      BOOST_PP_CAT(name,_desc).push_back(':');                                 \
      BOOST_PP_CAT(name,_desc).append(taddr2str(Addr));                        \
    }                                                                          \
    0;                                                                         \
  })

    ____on_program_point____(src);
    ____on_program_point____(dst);

    tool.touts() << (unlikely(src_desc.empty()) ? tool.description_of_program_counter(e.src, false, true) : src_desc)
                 << ' '
                 << (unlikely(dst_desc.empty()) ? tool.description_of_program_counter(e.dst, false, true) : dst_desc)
                 << '\n';

    if (unsigned long To = tool._consumer.To.load(std::memory_order_relaxed)) {
      struct ring_buffer *const prb = the_prb;
      assert(prb);
      struct ring_buffer &rb = *prb;
      struct ring *const pr = ring_buffer__ring(prb, 0);
      struct ring &r = *pr;

      if ((ring__consumer_pos(&r)+1) >= To)
        return -ECANCELED;
    }

    return 0;
  };

  int bpf_rb_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF,
                              "jove_ringbuf",
                              0,       /* key_size */
                              0,       /* value_size */
                              1 << 18, /* max_entries (in bytes) */
                              NULL     /* opts */);

  auto consumer_arg = std::make_unique<ConsumerArg_t>(this, saved_child);
  auto *const prb = ring_buffer__new(bpf_rb_fd, fn, consumer_arg.get(), NULL);
  aassert(prb);
  consumer_arg.release();

  int ret = _jove_sys_ptrace(PTRACE_BPF_SET_RINGBUF, _child.load(std::memory_order_relaxed), bpf_rb_fd, 0);
  aassert_msg(ret == 0, [&](void) -> std::string { return strerror(-ret); });

  this->bpf_ringbuffer_fd = bpf_rb_fd;
  return *prb;
}

void BootstrapTool::consume_ringbuffer(struct ring_buffer &rb) {
  vvmsg("consume_ringbuffer");
  {
  struct ring *pr = ring_buffer__ring(&rb, 0);
  struct ring &r = *pr;

  for (;;) {
    if (this->_consumer.Exited.test(std::memory_order_relaxed)) {
      vvmsg(__ANSI_MAGENTA "consumer: exiting..." __ANSI_NORMAL_COLOR);
      break;
    }
    if (this->_consumer.Signaled.load(std::memory_order_relaxed)) {
      break;
    }

//    vvmsg(__ANSI_RED "ring_buffer__poll..." __ANSI_NORMAL_COLOR);
    int ret = ring_buffer__poll(&rb, -1);
//    vvmsg(__ANSI_RED "ring_buffer__polled." __ANSI_NORMAL_COLOR);

    if (this->_consumer.Exited.test(std::memory_order_relaxed)) {
      vvmsg(__ANSI_MAGENTA "consumer: exiting..." __ANSI_NORMAL_COLOR);
      break;
    }
    if (this->_consumer.Signaled.load(std::memory_order_relaxed)) {
      break;
    }
    if (ret == -EINTR) {
      continue;
    }

    if (ret == 0) {
//    vvmsg(__ANSI_MAGENTA "consumer: end" __ANSI_NORMAL_COLOR);
      continue;
    }
    if (ret < 0) {
      vvmsg(__ANSI_MAGENTA "consumer: exiting (" + std::string(strerror(-ret)) + (")" __ANSI_NORMAL_COLOR));
      break;
    }
  }

  //
  // signaled or exited. consume everything left...
  //
  {
    unsigned long To = this->pshared->SignaledPosition.exchange(
        std::numeric_limits<unsigned long>::max(), std::memory_order_relaxed);
    const unsigned SignaledSaved = this->_consumer.Signaled.exchange(0, std::memory_order_relaxed);

    if (To == std::numeric_limits<unsigned long>::max())
      To = ring__producer_pos(&r); /* consume the rest */

    this->_consumer.To.store(To, std::memory_order_relaxed);

    vvmsg(__ANSI_RED "consumer! consuming to position " + std::to_string(To) + ("..." __ANSI_NORMAL_COLOR "\n"));

//  robust::write();

    while (ring__consumer_pos(&r) < To) {
//    vvmsg(__ANSI_RED "ring_buffer__poll..." __ANSI_NORMAL_COLOR);
      int ret = ring_buffer__poll(&rb, -1);
//    vvmsg(__ANSI_RED "ring_buffer__polled." __ANSI_NORMAL_COLOR);
      if (ret == -ECANCELED)
        break;
    }

    this->_consumer.To.store(0, std::memory_order_relaxed);
    aassert(~this->pshared->SignaledPosition.load(std::memory_order_relaxed) == 0);
    aassert(!this->_consumer.Signaled.load(std::memory_order_relaxed));

    this->_consumer.Signaled.store(SignaledSaved, std::memory_order_relaxed);
  }
  vvmsg(__ANSI_RED "consumed." __ANSI_NORMAL_COLOR "\n");

  if (this->_consumer.Exited.test(std::memory_order_relaxed)) {
    vvmsg(__ANSI_MAGENTA "consumer: exiting!" __ANSI_NORMAL_COLOR);
    return;
  }

  do {

  const int fd = _consumer.fd.get();

  uint32_t N;
  aassert(robust::read(fd, &N, sizeof(N)) == sizeof(N));

  if (N == UINT32_MAX) {
    vvmsg(__ANSI_MAGENTA "resetting load addresses..." __ANSI_NORMAL_COLOR);
    this->Reset();

    aassert(robust::read(fd, &N, sizeof(N)) == sizeof(N));
  }

  vvmsg(__ANSI_MAGENTA "got N=" + std::to_string(N) + __ANSI_NORMAL_COLOR);

  std::vector<ConsumerLoaded_t> loadedv;
  loadedv.resize(N);
  aassert(robust::read(fd, &loadedv[0], N*sizeof(ConsumerLoaded_t)) == N*sizeof(ConsumerLoaded_t));

  for (const auto &[BIdx, LoadAddr] : loadedv) {
    auto &b = initial_jv0.Binaries.at(BIdx);
    auto &x = initial_state.for_binary<BootstrapTool>(b);
    if (x.Loaded()) {
      vvmsg("already loaded: " + std::string(b.Name.c_str()));
      aassert_msg(x.LoadAddr == LoadAddr, [&](void) -> std::string {
        return "x.LoadAddr=" + taddr2str(x.LoadAddr) +
               ", LoadAddr=" + taddr2str(LoadAddr) +
               " for " + std::string(b.Name.c_str());
      });
      continue;
    }

    vvmsg("load address for " + std::string(b.Name.c_str()) + " is " +
          taddr2str(LoadAddr));

    x.LoadAddr = LoadAddr;
    if (x.HasLoadAddr()) {
      //
      // update AddressSpace
      //
      assert(has_ProcMapQuery);

      std::atomic<unsigned> &NumSectionsLoaded = x.NumSectionsLoaded;
      NumSectionsLoaded.store(0, std::memory_order_relaxed);

      const binary_index_t BIdx = index_of_binary(b, initial_jv0);

      auto &svec = x.cb.second.svec;
      auto sorted_sr = x.cb.second.sorted_by_addr();
      aassert(maybe_par_unseq_for_each(
          sorted_sr.begin(),
          sorted_sr.end(),
                  [&](auto &section, std::ostream &out) {
                    const taddr_t pc = x.LoadAddr + section.addr();

                    if (section.extra.Loaded) {
                      NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);

                      assert(({
                        auto s_lck = SafeAddressSpace.shared_access();
                        intvl_map_find(SafeAddressSpace.m, pc) != SafeAddressSpace.m.end();
                      }));

                      return;
                    }

#if 0
                    if (IsVerbose())
                      out << (fmt("testing for section at %#lx (%s)\n") % pc % b.Name.c_str()).str();
#endif

                    char name[PATH_MAX];
                    name[0] = '\0';

                    struct procmap_query q;
                    q.size = sizeof(q);
                    q.query_flags = PROCMAP_QUERY_VMA_READABLE;
                    q.query_addr = pc;
                    (void)q.vma_start;
                    (void)q.vma_end;
                    (void)q.vma_flags;
                    (void)q.vma_page_size;
                    (void)q.vma_offset;
                    (void)q.inode;
                    (void)q.dev_major;
                    (void)q.dev_minor;
                    q.vma_name_size = sizeof(name);   /* in/out */
                    q.vma_name_addr = reinterpret_cast<uintptr_t>(&name[0]);
                    q.build_id_size = 0;   /* in/out */
                    q.build_id_addr = 0;

                    scoped_fd &fd = maps_for_child();
                    aassert(fd);
                    int ret = ProcMapQuery::get(fd.get(), q);
                    if (likely(ret == 0)) {
                      if (IsVerbose())
                        out << (fmt(/*just*/ "found section %s mapping [%#lx, %#lx) for %s\n")
                                       % section.Name.str()
                                       % q.vma_start
                                       % q.vma_end
                                       % name).str();

                      {
                        auto e_lck = SafeAddressSpace.exclusive_access();
                        intvl_map_add<false>(
                            SafeAddressSpace.m,
                            right_open_addr_intvl(q.vma_start, q.vma_end), BIdx);
                      }

                      const unsigned idx = &section - svec.data();

                      NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);
                      on_section_loaded(section);
                    } else {
#if 0
                      if (IsVeryVerbose())
                        out << llvm::formatv("ProcMapQuery::get() failed: {0}\n{1}\n", strerror(-ret), ProcMapsForPid(_child)).str();
#endif
                      aassert(false);
                    }
                  }));

      aassert(x.Loaded()); /* should already be fully loaded */
    }
  }

  } while (this->_consumer.Signaled.fetch_sub(1u, std::memory_order_relaxed) != 1);

  }

  __attribute__((musttail)) return this->consume_ringbuffer(rb); /* restart */
}

void BootstrapTool::synchronize_ring_buffer(void) {
  struct ring_buffer *const prb = this->prb;
  assert(prb);

  struct ring_buffer &rb = *prb;
  struct ring *pr = ring_buffer__ring(prb, 0);
  struct ring &r = *pr;

#if 1
  while (ring__consumer_pos(&r) < ring__producer_pos(&r))
    std::this_thread::yield();
#else
  const auto target = ring__producer_pos(&r);
  while (ring__consumer_pos(&r) < target)
    std::this_thread::yield();
#endif
}

static void ConsumerSIGRTMINHandler(int sig) {
  BootstrapTool *const pTool = the_pTool;
//assert(pTool);
  BootstrapTool &tool = *pTool;

  tool._consumer.Signaled.fetch_add(1u, std::memory_order_relaxed);

  robust::write(STDERR_FILENO, __ANSI_MAGENTA "ConsumerSIGRTMINHandler" __ANSI_NORMAL_COLOR "\n",
                        sizeof(__ANSI_MAGENTA "ConsumerSIGRTMINHandler" __ANSI_NORMAL_COLOR "\n"));
}

static void ConsumerSIGUSR2Handler(int sig) {
  BootstrapTool *const pTool = the_pTool;
  BootstrapTool &tool = *pTool;

#if 0
  tool.vvmsg(__ANSI_MAGENTA "ConsumerSIGUSR2Handler" __ANSI_NORMAL_COLOR);
#endif
  tool._consumer.Exited.test_and_set(std::memory_order_relaxed);
}

void BootstrapTool::CreateRingbufferAndConsumer(void) {
  assert(opts.BpfBreakpoints);

  //
  // create ring buffer & associate it with tracee
  //
  int pipefd[2];
  aassert(::pipe(pipefd) == 0);

  vvmsg("creating ring buffer...");
  struct ring_buffer &rb = create_ringbuffer();
  the_prb = &rb;

  vvmsg("creating consumer...");
  for (const binary_index_t BIdx : this->Loaded) {
    const auto &b = jv.Binaries.at(BIdx);
    const auto &x = state.for_binary<BootstrapTool>(b);

    auto &b_ = initial_jv0.Binaries.at(BIdx);
    auto &x_ = initial_state.for_binary<BootstrapTool>(b_);

    x_.LoadAddr = x.LoadAddr;
    x_.NumSectionsLoaded.store(x.NumSectionsLoaded.load(std::memory_order_relaxed), std::memory_order_relaxed);
  }

  //
  // fresh shared memory
  //
  this->up_shared_mem = std::make_unique<boost::interprocess::mapped_region>(
      boost::interprocess::anonymous_shared_memory(shared_region_size));
  this->up_shared_buff =
      std::make_unique<boost::interprocess::managed_external_buffer>(
          boost::interprocess::create_only, this->up_shared_mem->get_address(),
          shared_region_size);
  this->pshared = this->up_shared_buff->construct<shared_t>(
      boost::interprocess::anonymous_instance)();

  // SetAutomaticReaping(false);
  pid_t consumer_pid = ::fork();
  this->_producer.consumer_pid = consumer_pid;
  if (!consumer_pid) {
    ::close(pipefd[1]);
    _consumer.fd = pipefd[0];

    this->_consumer.Signaled.store(0, std::memory_order_relaxed);

    {
      struct sigaction sa;

      sigemptyset(&sa.sa_mask);

      sa.sa_handler = ConsumerSIGRTMINHandler;
      aassert(::sigaction(SIGRTMIN, &sa, nullptr) == 0);

      sa.sa_handler = ConsumerSIGUSR2Handler;
      aassert(::sigaction(SIGUSR2, &sa, nullptr) == 0);
    }

    consume_ringbuffer(rb);

    vvmsg("consumer: exiting...");
#if 0
    throw end_of_tool_exception();
#else
//  _exit(0);
    exit(0);
#endif
  }

  this->_producer.consumer_pidfd = _jove_sys_pidfd_open(consumer_pid, 0);

  ::close(pipefd[0]);
  _producer.fd = pipefd[1];
}

void BootstrapTool::fork(pid_t parent_tracee, pid_t tracee) {
  long ret = _jove_sys_kcmp(parent_tracee, tracee, KCMP_VM, 0, 0);
  aassert(ret >= 0);
  bool NewAddressSpace = ret != 0;

  ptrace::tracee_state_t state;

  state.get(tracee);
  const auto saved_pc = state.program_counter();
  vvmsg("parking... (" + description_of_program_counter(saved_pc, true) + ")");
  state.program_counter() = emulator->ExecutableRegionAddress;
  state.set(tracee);

  aassert(_jove_sys_ptrace(PTRACE_DETACH, tracee, 0UL, 0UL) == 0);

  scoped_fd our_pfd(pidfd_open(::getpid(), 0));
  if (jove::fork()) {
#if 0
    ignore_sigchld.insert(/* tracee */ saved_child);
#endif
    return;
  }

  this->saved_child = tracee;

  vvmsg("hi!");

#if 0
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
    int err = errno;
    if (IsVerbose())
      WithColor::warning()
          << llvm::formatv("prctl failed: {0}\n", strerror(err));
  }
#endif

  if (our_pfd) {
    const int poll_ret = ({
      struct pollfd pfd = {.fd = our_pfd.get(), .events = POLLIN};
      sys::retry_eintr(::poll, &pfd, 1, 0);
    });

    aassert(poll_ret >= 0);

    our_pfd.close();
    if (poll_ret != 0)
      aassert(false); // parent is already gone.
  }

  vvmsg("seizing...");
  aassert(_jove_sys_ptrace(PTRACE_SEIZE, tracee, 0UL, ptrace_options) == 0);

  vvmsg("interrupting...");
  aassert(_jove_sys_ptrace(PTRACE_INTERRUPT, tracee, 0UL, 0UL) == 0);

  bool inserted = interrupted.emplace(tracee, std::pair<taddr_t, bool>(saved_pc, NewAddressSpace)).second;
  assert(inserted);
}

bool BootstrapTool::is_child_target(pid_t child) {
  auto it = children.is_target_map.find(child);
  if (it == children.is_target_map.end()) {
    std::string exe_path;
    exe_path.resize(2 * PATH_MAX);

    //
    // check that the executable architecture matches our target.
    //
    // even if one provides a 64-bit windows program for WINE to run,
    // it still may exec a 32-bit windows program (i.e. the preloader)
    // as part of the startup sequence.
    //
    {
      ssize_t len = ({
        char buff[PATH_MAX];
        snprintf(buff, sizeof(buff), "/proc/%u/exe",
                 static_cast<unsigned>(child));

        ::readlink(buff, &exe_path[0], exe_path.size() - 1);
      });

      aassert(len != exe_path.size());
      exe_path.resize(len);
    }

    bool is_target = true;

    std::vector<std::byte> BinBytes;
    B::unique_ptr Bin;
    const bool Ex = ignore_exception([&] {
      if (boost::algorithm::starts_with(exe_path, "/memfd:jove/bootstrap"))
        Bin = B::Create(jv.Binaries.at(0).data());
      else
        Bin = B::CreateFromFile(exe_path.c_str(), BinBytes);
    });

    if (Ex || (!B::is_elf(Bin.get()) && !B::is_coff(Bin.get())))
      is_target = false;

    children.is_target_map.emplace(child, is_target);

    return is_target;
  }

  return (*it).second; /* already computed */
}

bool BootstrapTool::is_child_compat(pid_t child) {
  const bool target = is_child_target(child);

  return (ptrace::is_target_compat && target) ||
         (!ptrace::is_target_compat && !target);
}

bool BootstrapTool::is_child_compat_of_target(bool target) {
  return (ptrace::is_target_compat && target) ||
         (!ptrace::is_target_compat && !target);
}

template <bool Compat>
enum PTraceStop BootstrapTool::on_syscall_enter_or_exit(
      std::add_lvalue_reference_t<
          std::conditional_t<Compat,
              ptrace::compat_tracee_state_t,
              ptrace::tracee_state_t>> tracee_state) {
  PTraceStop Res = PTraceStop::Unknown;

  using the_tracee_state_t =
      std::conditional_t<Compat,
                         ptrace::compat_tracee_state_t,
                         ptrace::tracee_state_t>;
  static constexpr bool is64 = the_tracee_state_t::is64;
  using word_t = std::conditional_t<is64, uint64_t, uint32_t>;

  const pid_t child = _child;
  child_syscall_state_t &syscall_state = children_syscall_state_map[child];

  word_t pc = tracee_state.program_counter();
  word_t &syscall_pc = [&]() -> word_t & {
    if constexpr (is64)
      return syscall_state._64.pc;
    else
      return syscall_state._32.pc;
  }();

  //
  // determine whether this syscall is entering or has exited
  //
  unsigned dir = syscall_state.dir;

  if (syscall_pc != pc)
    dir = 0; /* we must see the same pc twice */

  if (dir == 0 /* enter */) {
    Res = PTraceStop::SyscallEnter;

    //
    // syscall # and arguments
    //
    const unsigned no = tracee_state.syscall_number();
    const word_t a0 = tracee_state.syscall_argument(0);
    const word_t a1 = tracee_state.syscall_argument(1);
    const word_t a2 = tracee_state.syscall_argument(2);
    const word_t a3 = tracee_state.syscall_argument(3);
    const word_t a4 = tracee_state.syscall_argument(4);
    const word_t a5 = tracee_state.syscall_argument(5);

    syscall_state.no = no;
    if (is64) {
      syscall_state._64.args[0] = a0;
      syscall_state._64.args[1] = a1;
      syscall_state._64.args[2] = a2;
      syscall_state._64.args[3] = a3;
      syscall_state._64.args[4] = a4;
      syscall_state._64.args[5] = a5;
    } else {
      syscall_state._32.args[0] = a0;
      syscall_state._32.args[1] = a1;
      syscall_state._32.args[2] = a2;
      syscall_state._32.args[3] = a3;
      syscall_state._32.args[4] = a4;
      syscall_state._32.args[5] = a5;
    }

    auto on_syscall_enter = [&](void) -> void {
      switch (no) {
      case __NR_exit:
      case __NR_exit_group:
        if (IsVerbose())
          msg("Observed program exit.");
        break;

      default:
        break;
      }
    };

    try {
      on_syscall_enter();
    } catch (const std::exception &e) {
      ;
    }
  } else { /* exit */
    Res = PTraceStop::SyscallExit;

    const word_t ret = tracee_state.syscall_return();

    const unsigned no = syscall_state.no;
    word_t a0, a1, a2, a3, a4, a5;
    if constexpr (sizeof(word_t) == 8) {
      a0 = syscall_state._64.args[0];
      a1 = syscall_state._64.args[1];
      a2 = syscall_state._64.args[2];
      a3 = syscall_state._64.args[3];
      a4 = syscall_state._64.args[4];
      a5 = syscall_state._64.args[5];
    } else {
      a0 = syscall_state._32.args[0];
      a1 = syscall_state._32.args[1];
      a2 = syscall_state._32.args[2];
      a3 = syscall_state._32.args[3];
      a4 = syscall_state._32.args[4];
      a5 = syscall_state._32.args[5];
    }

    auto on_syscall_exit = [&](void) -> void {
      if (!Compat) {
        if (opts.PrintSyscalls)
          llvm::errs() << (no < ARRAY_SIZE(the_syscall_names)
                               ? std::string(the_syscall_names[no])
                               : ("unknown syscall " + std::to_string(no)))
                       << '\n';
      }

      if (unlikely(ret < 0 && ret > -4096))
        return; /* system call probably failed */

      const char **syscall_names = nullptr;
      unsigned num_syscall_names = 0;

#ifdef COMPAT_SYSCALLS_INC_H
      if (Compat) {
        syscall_names = the_compat_syscall_names;
        num_syscall_names = ARRAY_SIZE(the_compat_syscall_names);
      } else {
        syscall_names = the_syscall_names;
        num_syscall_names = ARRAY_SIZE(the_syscall_names);
      }
#else
      static_assert(std::is_void_v<ptrace::compat_tracee_state_t>);

      aassert(!Compat);
      syscall_names = the_syscall_names;
      num_syscall_names = ARRAY_SIZE(the_syscall_names);
#endif

#define VERY_UNIQUE_BASE 0xffffffULL
#define VERY_UNIQUE_NUM() (VERY_UNIQUE_BASE + __COUNTER__)

      static constexpr unsigned NR_set_thread_area =
#if defined(__x86_64__)
          Compat ? compat::NR::set_thread_area : VERY_UNIQUE_NUM()
#elif defined(__i386__)
          NR::set_thread_area
#else
          VERY_UNIQUE_NUM()
#endif
          ;

      static constexpr unsigned NR_modify_ldt =
#if defined(__x86_64__)
          Compat ? compat::NR::modify_ldt : VERY_UNIQUE_NUM()
#elif defined(__i386__)
          NR::modify_ldt
#else
          VERY_UNIQUE_NUM()
#endif
          ;

      static constexpr unsigned NR_arch_prctl =
#if defined(__x86_64__)
          Compat ? compat::NR::arch_prctl : VERY_UNIQUE_NUM()
#elif defined(__i386__)
          NR::arch_prctl
#else
          VERY_UNIQUE_NUM()
#endif
          ;

      static constexpr unsigned NR_clone =
#if defined(__x86_64__)
          Compat ? compat::NR::clone : VERY_UNIQUE_NUM()
#elif defined(__i386__)
          NR::clone
#else
          VERY_UNIQUE_NUM()
#endif
          ;

      static constexpr unsigned NR_clone3 =
#if defined(__x86_64__)
          Compat ? compat::NR::clone3 : VERY_UNIQUE_NUM()
#elif defined(__i386__)
          NR::clone3
#else
          VERY_UNIQUE_NUM()
#endif
          ;

      switch (no & 0xfffffful) {
#ifdef __NR_rt_sigaction
#if 0
      case __NR_rt_sigaction: {
        if (IsVeryVerbose())
          houts() << llvm::formatv(
              "rt_sigaction({0}, {1:x}, {2:x}, {3})\n", a0, a1, a2, a3);

        taddr_t act = a2;
        if (act) {
          constexpr unsigned handler_offset =
#if defined(__mips__)
              4
#else
              0
#endif
            ;
          taddr_t handler = ptrace::peekdata(child, act + handler_offset);

          if (IsVeryVerbose() && handler)
            houts() << llvm::formatv(
                "on rt_sigaction(): handler={0:x}\n", handler);

          if (handler && (void *)handler != SIG_IGN) {
#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
            handler &= ~1UL;
#endif

            binary_index_t BIdx;
            function_index_t FIdx;
            std::tie(BIdx, FIdx) = function_at_program_counter(child, handler);
            if (likely(is_function_index_valid(FIdx))) {
              function_t &f = jv.Binaries.at(BIdx).Analysis.Functions.at(FIdx);
              f.IsSignalHandler = true;
              f.IsABI = true;
            } else {
              houts() << llvm::formatv(
                  "on rt_sigaction(): failed to translate handler {0}\n",
                  description_of_program_counter(handler), true);
            }
          }
        }

        break;
      }
#endif
#endif

#if defined(TARGET_I386)
      case NR_set_thread_area:
      case NR_modify_ldt:
      case NR_arch_prctl:
      case NR_clone:
      case NR_clone3:
        emulator->ss_base = ~0u;
        emulator->cs_base = ~0u;
        emulator->ds_base = ~0u;
        emulator->es_base = ~0u;
        emulator->fs_base = ~0u;
        emulator->gs_base = ~0u;
        break;
#endif

      default:
        break;
      }
    };

    try {
      on_syscall_exit();
    } catch (const std::exception &e) {
      ;
    }
  }

  dir ^= 1;

  syscall_pc = pc;
  syscall_state.dir = dir;

#if 0
  if (unlikely(opts.PrintLinkMap) && ((Compat && ptrace::is_target_compat) ||
                                      (!Compat && !ptrace::is_target_compat)))
    scan_rtld_link_map(child);

  if (unlikely(!AllLoaded()))
    ScanAddressSpace(child);
#endif

  return Res;
}

template <bool GTFOEarly>
bool BootstrapTool::handle_breakpoint(ptrace::target_tracee_state_t &tracee_state) {
  if (unlikely(on_breakpoint(_child, tracee_state))) {
    if constexpr (GTFOEarly)
      return false;
  } else {
    if (catch_exception([&](void) -> void { tracee_state.set(_child); }) &&
        IsVerbose())
      WithColor::warning() << "failed to set tracee_state!\n";
    return true;
  }

  //
  // if we get here, it means trapmap doesn't contain an entry for the current
  // program counter.
  //
  // We may hit a breakpoint that was placed by another thread. Detection
  // involves checking the opcode of the instruction at the program counter.
  //
  const auto pc = tracee_state.program_counter();
  const taddr_t SavedPC = pc - IsX86Target;

  std::array<uint8_t, TargetBrkptLen> TargetMem;
  if (unlikely(catch_exception([&](void) -> void {
        this->peek(SavedPC, &TargetMem[0], TargetBrkptLen);
      })))
    return false;

  //
  // This is trickier if we have .text relocations, because we need the
  // instruction that exists *after* the relocation, for correct emulation.
  //
  // FIXME
  // jv_shared_state_t. <-- lazy
  // shared_state.for_basic_block().insn;
  //
  if (memcmp(&TargetMem[0], &TargetBrkpt[0], TargetBrkptLen) != 0)
    return false;

  binary_index_t BIdx;
  basic_block_index_t BBIdx;
  std::tie(BIdx, BBIdx) = existing_block_at_program_counter(SavedPC);

  if (unlikely(!is_basic_block_index_valid(BBIdx))) {
    if (has_ProcMapQuery)
      (void)binary_at_program_counter(pc); /* FIXME use result */
    else
      ScanAddressSpace(_child);

    std::tie(BIdx, BBIdx) = existing_block_at_program_counter(SavedPC);
    if (!is_basic_block_index_valid(BBIdx))
      return false;
  }

  binary_t &b = jv.Binaries.at(BIdx);
  auto &ICFG = b.Analysis.ICFG;
  fallthru<void>(
      b, BBIdx,
      [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) {
        aassert(ShouldTrapTerminator(bbprop.Term.Type));
        place_breakpoint_in_block<false>(b, ICFG[ICFG.vertex<false>(TheBBIdx)], TheBBIdx);
      });

  if (on_breakpoint(_child, tracee_state)) {
    vvmsg("!on_breakpoint()");
    return false; /* failure */
  }

  tracee_state.set(_child);
  return true;
}

void BootstrapTool::on_new_basic_block(binary_t &b,
                                       bbprop_t &bbprop,
                                       basic_block_index_t BBIdx) { /* called with bb's lock held */
  if (!ShouldTrapTerminator(bbprop.Term.Type))
    return; /* N/A */

  place_breakpoint_in_block<true>(b, bbprop, BBIdx);
}

void BootstrapTool::on_new_function(binary_t &b, function_t &f) {}

template <bool Write>
void BootstrapTool::place_breakpoint_in_block(binary_t &b,
                                              bbprop_t &bbprop,
                                              basic_block_index_t BBIdx) {
  auto &x = state.for_binary<BootstrapTool>(b);
  auto &ICFG = b.Analysis.ICFG;

  assert(!x.Skip);

  const binary_index_t BIdx = index_of_binary(b, jv);

  assert(x.HasLoadAddr());

  const auto TermType = bbprop.Term.Type;
  assert(ShouldTrapTerminator(TermType));

  const taddr_t TermAddr = bbprop.Term.Addr;
  const taddr_t termpc = pc_of_va(TermAddr, b);

#if 0
  {
    auto it = trapmap.find(termpc);
    if (it != trapmap.end())
      return {(*it).second, false};
  }
#endif

  const bool IC = IsTerminatorCall(TermType);
  const bool Lj = bbprop.Analysis.Lj();
  const bool NonZeroOutDegree = ICFG.template out_degree<false>(basic_block_of_index(BBIdx, b)) != 0;
  const bool HasDynTarget = bbprop.hasDynTarget();

  {
    auto e_lck = safe_trapmap.exclusive_access();
    auto trapped_pair = safe_trapmap.m.try_emplace(
        termpc, *emulator, BIdx, termpc, TermAddr, x.Bin().get(), Write && opts.BpfBreakpoints);
    aassert(trapped_pair.second);

    trapped_t::essential_t &essential = (*trapped_pair.first).second.essential;

    essential.BBIdx = BBIdx;
    essential.BIdx = BIdx;
    essential.TT = static_cast<unsigned>(TermType);
    essential.IC = static_cast<unsigned>(IC);
    essential.LJ = static_cast<unsigned>(Lj);
    essential.OD = static_cast<unsigned>(NonZeroOutDegree);
    essential.DT = static_cast<unsigned>(HasDynTarget);
  };

  if constexpr (Write) {
#if 0
  if (TermType == TERMINATOR::RETURN)
    place_breakpoint_at_return(_child, termpc, trapped);
  else
    place_breakpoint_at_indirect_branch(_child, termpc, trapped);
#else
  /* FIXME (mips32/mips64, since we do differently for returns) */
  scoped_fd &mem_fd = mem_for_child();
  aassert(robust::pwrite(mem_fd.get(), TheTargetBrkpt(), TargetBrkptLen, termpc) == TargetBrkptLen);
#endif
  }
}

static void arch_put_breakpoint(void *code);

void BootstrapTool::place_breakpoint_at_indirect_branch(pid_t child,
                                                        taddr_t pc,
                                                        indirect_branch_t &indbr) {
#if 0
  if (IsVeryVerbose())
    llvm::errs() << llvm::formatv("indjmp @ {0}\n",
                                  description_of_program_counter(pc));
#endif

  auto wrote = this->poke(pc, TargetBrkpt, TargetBrkptLen);
  aassert(wrote == TargetBrkptLen);
}

void BootstrapTool::place_breakpoint_at_return(pid_t child, taddr_t pc,
                                               return_t &r) {
#if 0
  if (IsVeryVerbose())
    llvm::errs() << llvm::formatv("return @ {0}\n", description_of_program_counter(pc));
#endif

  const uint8_t *src = nullptr;
  unsigned N = 0;

#if defined(__mips64) || defined(__mips__)
  //
  // by overwriting the return instruction with 'jr $zero' rather than the
  // conventional trap, we can get by without having to emulate the delay slot
  // instruction. hooray! the downside with this trick is that one piece of
  // information is lost: the program counter. for returns instructions, this
  // doesn't really matter.
  //
  const uint32_t insn = encoding_of_jump_to_reg(llvm::Mips::ZERO);

  src = reinterpret_cast<const uint8_t *>(&insn);
  N = sizeof(insn);
#else
  src = TargetBrkpt;
  N = TargetBrkptLen;
#endif

  auto wrote = this->poke(pc, src, N);
  aassert(wrote == N);
}

bool BootstrapTool::on_breakpoint(pid_t child,
                                  ptrace::target_tracee_state_t &tracee_state) {
  auto &pc = tracee_state.program_counter();
  const taddr_t SavedPC = pc - IsX86Target;

  trapped_t::essential_t essential;
  {
#if 1
    auto s_lck = safe_trapmap.shared_access();
#endif

    auto it = safe_trapmap.m.find(SavedPC);
    if (unlikely(it == safe_trapmap.m.end()))
      return true;
    essential = (*it).second.essential;
  }

  const taddr_t TargetPC = ({
    pc = SavedPC;
    const auto NewPC =
        essential.single_step_proc(tracee_state, essential, *emulator);

#if !(defined(TARGET_MIPS64) || defined(TARGET_MIPS32))
    pc = NewPC;
#endif

    NewPC;
  });

#ifndef NDEBUG
#if 0
  if (IsVeryVerbose())
    houts() << StringOfMCInst(trapped.Inst) << '\n';
#endif
#endif

  return on_control_flow<false>(SavedPC, TargetPC, &essential);
}

template <bool Consumer>
bool BootstrapTool::on_control_flow(
    taddr_t src,
    taddr_t dst,
    trapped_t::essential_t *ptr_to_the_essential) {
  trapped_t::essential_t essential_copy;

  trapped_t::essential_t *ptr_to_essential = nullptr;
  if constexpr (Consumer) {
#if 0
    auto s_lck = safe_trapmap.shared_access();
#endif

    auto it = safe_trapmap.m.find(src);
    if (unlikely(it == safe_trapmap.m.end()))
      return true;
    essential_copy = (*it).second.essential;
    ptr_to_essential = &essential_copy;
  } else {
    ptr_to_essential = ptr_to_the_essential;
  }

  assert(ptr_to_essential);
  trapped_t::essential_t &essential = *ptr_to_essential;

  //////////////////////////////////////////////////////////////////////////////
  ///
  const binary_index_t BIdx       = essential.BIdx;
  const basic_block_index_t BBIdx = essential.BBIdx;
  const TERMINATOR TermType       = static_cast<TERMINATOR>(essential.TT);
  const taddr_t TermAddr          = essential.TermAddr;
  const bool IsCall               = static_cast<bool>(essential.IC);
  const bool IsLj                 = static_cast<bool>(essential.LJ);
  const unsigned OutDeg           = essential.OD;
  const unsigned HasDynTarget     = essential.DT;

  binary_t &b = jv.Binaries.at(BIdx);
  auto &ICFG = b.Analysis.ICFG;

  struct {
    bool isNew = false;
    binary_index_t BIdx = invalid_binary_index;
  } Target;

  BOOST_SCOPE_DEFER [&] {
    if (Target.isNew)
      jv.generation.fetch_add(1, boost::memory_order_relaxed);
  };

  Target.BIdx = ({
//  auto s_lck = SafeAddressSpace.shared_access();

    auto it = intvl_map_find(SafeAddressSpace.m, dst);
    likely(it != SafeAddressSpace.m.end()) ? (*it).second : invalid_binary_index;
  });

  struct {
    bool IsGoto = false;
  } ControlFlow;

  auto do_print_thing =
      [&](const char *termdesc,
          std::optional<std::pair<binary_t &, bb_t>> MaybeTargetPair = std::nullopt) -> void {
    basic_block_state_t &src_bbstate = state.for_basic_block(b, basic_block_of_index(BBIdx, ICFG));

    const auto SrcRepresentativeAddress = src_bbstate.RepresentativeAddress;

    std::string &src_desc = src_bbstate.desc;
    if (src_desc.empty())
      src_desc = enhanced_description_of_program_counter(src, SrcRepresentativeAddress);

    taddr_t TargetRepresentativeAddr = invalid_taddr;
    std::string target_desc_;
    std::string *ptarget_desc = &target_desc_;
    if (MaybeTargetPair) {
      std::pair<binary_t &, bb_t> &TargetPair = *MaybeTargetPair;
      basic_block_state_t &target_bbstate = state.for_basic_block(TargetPair.first, TargetPair.second);
      TargetRepresentativeAddr = target_bbstate.RepresentativeAddress;
      ptarget_desc = &target_bbstate.desc;
    }

    std::string &target_desc = *ptarget_desc;
    if (target_desc.empty())
      target_desc = is_taddr_valid(TargetRepresentativeAddr)
                        ? enhanced_description_of_program_counter(dst, TargetRepresentativeAddr)
                        : description_of_program_counter(dst);

    touts() << llvm::formatv("{3}[{4}] ({0}) {1} -> {2}" __ANSI_NORMAL_COLOR "\n",
                                termdesc,
                                src_desc,
                                target_desc,
                                ControlFlow.IsGoto ? (IsLj ? __ANSI_MAGENTA : __ANSI_GREEN) : __ANSI_CYAN,
                                _child).str();
  };

  auto print_thing = [&](auto &&...xs) -> void {
    {
      auto s_lck = SafeDoNotShow.shared_access();
      auto &_ = SafeDoNotShow.x;
      if (Target.BIdx < _.size() && _.test(Target.BIdx))
        return; /* gtfo */
    }

    const bool ShowA = __atomic_load_n(&ShowMeA, __ATOMIC_RELAXED);

    if (unlikely(!opts.Quiet && !ShowMeN && (ShowA || (ShowMeS && Target.isNew))))
      do_print_thing(std::forward<decltype(xs)>(xs)...);
  };

  if (unlikely(!is_binary_index_valid(Target.BIdx))) {
    if (has_ProcMapQuery)
      Target.BIdx = binary_at_program_counter(dst);
    else
      ScanAddressSpace(_child);

    if (!is_binary_index_valid(Target.BIdx)) {
      UpdateVM(_child);

      const bool anon = ({
//      auto s_lck = SafeProcMaps.shared_access();

        auto &pmm = SafeProcMaps.Map;
        auto pm_it = intvl_map_find(pmm, dst);
        aassert(pm_it != pmm.end());
        SafeProcMaps.Cached.at((*pm_it).second).nm.empty();
      }); /* FIXME */

      if (anon) {
        //
        // anonymous memory. should we save it?
        //
      } else {
        if (IsVeryVerbose())
          do_print_thing("unknown");
      }
      return false;
    }
  }

  auto &TargetBinary = jv.Binaries.at(Target.BIdx);
  auto &TargetICFG = TargetBinary.Analysis.ICFG;

  auto &x = state.for_binary<BootstrapTool>(TargetBinary);
  aassert_msg(x.Loaded(), [&](void) -> std::string { return TargetBinary.Name.c_str(); }); /* XXX this is important */
//aassert_msg(x.HasLoadAddr(), [&](void) -> std::string { return TargetBinary.Name.c_str(); }); /* XXX this is important */

  try {
    if (TermType == TERMINATOR::RETURN) {
      const taddr_t PCOfRet = src;
      const taddr_t RetPC = dst;

      on_return(BIdx, PCOfRet, RetPC);
    } else if (TermType == TERMINATOR::INDIRECT_CALL) {
      function_index_t FIdx = this->E->explore_function(
          TargetBinary, x.cb, va_of_pc(dst, TargetBinary));

      assert(is_function_index_valid(FIdx));

      function_t &TargetFunction = TargetBinary.Analysis.Functions.at(FIdx);
      basic_block_index_t TargetEntry = TargetFunction.EntryIdx;
      bb_t TargetEntryBB = basic_block_of_index(TargetEntry, TargetICFG);

      print_thing("call", std::pair<binary_t &, bb_t>(TargetBinary, TargetEntryBB));

      /* FIXME is new? */
      eager_invalidate_block(
          TargetICFG[basic_block_of_index(TargetBinary.Analysis.Functions.at(FIdx).Entry, TargetICFG)],
          TargetBinary);

      Target.isNew = fallthru<bool>(
          b, BBIdx, [&](bbprop_t &bbprop, basic_block_index_t) -> bool {
            assert(bbprop.Term.Type == TERMINATOR::INDIRECT_CALL);

            bool res = bbprop.insertDynTarget(BIdx, {Target.BIdx, FIdx}, jv);
            if (res)
              eager_invalidate_block(bbprop, jv.Binaries.at(BIdx));

            return res;
          });

      {
        auto s_lck = safe_trapmap.shared_access();
        safe_trapmap.m.at(src).essential.DT = 1;
      }
    } else if (TermType == TERMINATOR::INDIRECT_JUMP) {
      if (unlikely(IsLj)) {
        //
        // non-local goto (aka "long jump")
        //
        const basic_block_index_t BBIdx = this->E->explore_basic_block(
            TargetBinary, x.cb, va_of_pc(dst, TargetBinary));

        assert(is_basic_block_index_valid(BBIdx));

        ControlFlow.IsGoto = true;
        Target.isNew = opts.Longjmps;

        eager_invalidate_block(
            TargetICFG[basic_block_of_index(BBIdx, TargetICFG)], TargetBinary);
      } else {
        // on an indirect jump, we must determine one of two possibilities.
        //
        // (1) transfers control to a label (i.e. a goto or switch-case statement)
        //
        // or
        //
        // (2) transfers control to a function (i.e. calling a function pointer)
        //
        bool isTailCall =
            HasDynTarget /* IsDefinitelyTailCall(TargetICFG, bb) */ ||
            BIdx != Target.BIdx ||
            (OutDeg == 0 &&
             exists_function_at_address(TargetBinary, va_of_pc(dst, TargetBinary))) ||
            (/* src and dst are in distinct functions */false);

        if (isTailCall) {
          function_index_t FIdx = this->E->explore_function(
              TargetBinary, x.cb, va_of_pc(dst, TargetBinary));

          assert(is_function_index_valid(FIdx));
          function_t &TargetFunction = TargetBinary.Analysis.Functions.at(FIdx);
          basic_block_index_t TargetEntry = TargetFunction.EntryIdx;
          bb_t TargetEntryBB = basic_block_of_index(TargetEntry, TargetICFG);

          /* FIXME is new? */
          eager_invalidate_block(TargetICFG[TargetEntryBB], TargetBinary);

          Target.isNew = fallthru<bool>(
              b, BBIdx,
              [&](bbprop_t &bbprop, basic_block_index_t) -> bool {
                assert(bbprop.Term.Type == TERMINATOR::INDIRECT_JUMP);

                bool res = bbprop.insertDynTarget(BIdx, {Target.BIdx, FIdx}, jv);
                if (res)
                  eager_invalidate_block(bbprop, jv.Binaries.at(BIdx));

                return res;
              });

          {
            auto s_lck = safe_trapmap.shared_access();
            safe_trapmap.m.at(src).essential.DT = 1;
          }

          print_thing("tailcall", std::pair<binary_t &, bb_t>(TargetBinary, TargetEntryBB));
        } else {
          const basic_block_index_t TargetBBIdx = this->E->explore_basic_block(
              TargetBinary, x.cb, va_of_pc(dst, TargetBinary));

          assert(is_basic_block_index_valid(TargetBBIdx));
          assert(BIdx == Target.BIdx);

          bb_t TargetBB = basic_block_of_index(TargetBBIdx, TargetICFG);

          Target.isNew = add_edge_fallthru(
              b, BBIdx, TargetBBIdx,
              [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) -> void {
                assert(bbprop.Term.Type == TERMINATOR::INDIRECT_JUMP);

                eager_invalidate_block(bbprop, b);
              });

          ControlFlow.IsGoto = true;

          print_thing("goto", std::pair<binary_t &, bb_t>(TargetBinary, TargetBB));
        }
      }
    } else {
      assert(TermType == TERMINATOR::CALL);

      assert(BIdx == Target.BIdx);

      const function_index_t FIdx = fallthru<function_index_t>(
          b, BBIdx,
          [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) -> auto {
            assert(bbprop.Term.Type == TERMINATOR::CALL);
            return bbprop.Term._call.Target;
          });
      assert(is_function_index_valid(FIdx));

      const function_t &TargetFunction = b.Analysis.Functions.at(FIdx);
      const basic_block_index_t TargetEntry = TargetFunction.EntryIdx;
      assert(is_basic_block_index_valid(TargetEntry));

      bb_t TargetEntryBB = basic_block_of_index(TargetEntry, b.Analysis.ICFG);
      print_thing("callimm", std::pair<binary_t &, bb_t>(b, TargetEntryBB));
    }
  } catch (const invalid_control_flow_exception &invalid_cf) {
    const std::string what = "invalid control-flow to " +
                             taddr2str(invalid_cf.pc, false) + " in \"" +
                             invalid_cf.name_of_binary + "\"";

    houts() << llvm::formatv(
        "on_breakpoint failed: {0} [target: {1}+{2:x} ({3:x}) b.LoadAddr: {4:x}]\n",
        what, fs::path(TargetBinary.Name.c_str()).filename().string(),
        va_of_pc(dst, TargetBinary), dst,
        x.LoadAddr).str();

    if (IsVerbose())
      houts() << ProcMapsForPid(_child);
  }

  return false;
}

static bool load_proc_maps(pid_t child, std::vector<struct proc_map_t> &out,
                           std::string &maps);

bool BootstrapTool::UpdateVM(pid_t child, std::string *pmaps) {
  auto e_lck = SafeProcMaps.exclusive_access();

  std::string maps;
  if (!pmaps)
    pmaps = &maps;
  if (unlikely(!load_proc_maps(child, SafeProcMaps.Cached, *pmaps)))
    return false;

  auto &pmm = SafeProcMaps.Map;
  auto &cached = SafeProcMaps.Cached;

  pmm.clear();
  for (unsigned i = 0; i < cached.size(); ++i) {
    const proc_map_t &pm = cached[i];

    intvl_map_add(pmm, right_open_addr_intvl(pm.beg, pm.end), i);
  }

  return true;
}

std::pair<int, int> extract_fd_and_off(std::string_view s) {
  auto first = s.find(':');
  auto second = s.find(':', first + 1);
  auto end = s.find(']', second + 1);

  aassert(first != std::string::npos);
  aassert(second != std::string::npos);
  aassert(end != std::string::npos);

  int a = std::stoi(std::string(s.substr(first + 1, second - first - 1)));
  int b = std::stoi(std::string(s.substr(second + 1, end - second - 1)));

  return {a, b};
}

taddr_t BootstrapTool::compute_load_address(const binary_t &b,
                                            const binary_state_t &x,
/*                                          const taddr_t the_vma_start,      */
                                            const taddr_t the_file_offset,
                                            const taddr_t the_pc) {
  if (!b.IsPIC)
    return 0;

  auto &svec = x.cb.second.svec;
  const auto &omap = x.cb.second.omap;
  auto it = intvl_map_find(x.cb.second.omap, the_file_offset);
  aassert_msg(it != omap.end(), [&](void) -> std::string { return std::to_string(the_file_offset); } );
  auto &section = svec[(*it).second];

  const taddr_t Addr = section.addr() + (the_file_offset - section.off());

#if 0
  const taddr_t LoadAddr =
      the_vma_start -
      (align_down_pow2_known<taddr_t, JOVE_PAGE_SIZE>(section.addr()) - x.bounds.first);
#else
  const taddr_t LoadAddr = the_pc - (Addr - x.bounds.first);
#endif

#if 0
  llvm::errs()
      << llvm::format_hex(the_pc, 18) << " the_pc\n"
//    << llvm::format_hex(the_vma_start, 18) << " the_vma_start\n"
      << llvm::format_hex(the_file_offset, 18) << " the_file_offset\n"
      << llvm::format_hex(section.addr(), 18) << " section.addr()\n"
      << llvm::format_hex(section.off(), 18) << " section.off()\n"
      << llvm::format_hex(x.bounds.first, 18) << " bounds.first\n"
      << llvm::format_hex(Addr, 18) << " Addr\n"
      << llvm::format_hex(LoadAddr, 18) << " LoadAddr\n";
#endif

  return LoadAddr;
}

void BootstrapTool::ScanAddressSpace(pid_t child, bool VMUpdate) {
  if (unlikely(!Engaged))
    return;

  if (VMUpdate) {
    if (!UpdateVM(child)) {
      WithColor::warning() << "failed to update view of /proc/<PID>/maps\n";
      return;
    }
  }

  {
    auto e_lck = SafeAddressSpace.exclusive_access();
    SafeAddressSpace.m.clear();
  }
  for_each_binary(jv, [&](binary_t &b) { state.for_binary<BootstrapTool>(b).Reset(); });

  if (has_ProcMapQuery) {
    aassert(false); /* FIXME */

    auto &cached = SafeProcMaps.Cached;
    for (const proc_map_t &pm : cached) {
      if (!pm.x)
        continue;
      if (pm.nm.empty())
        continue;

      {
        auto s_lck = SafeAddressSpace.shared_access();
        auto it = intvl_map_find(SafeAddressSpace.m, pm.beg);
        if (it != SafeAddressSpace.m.end())
          continue;
      }

      binary_at_program_counter(pm.beg);
    }
  } else {
    auto s_lck = SafeProcMaps.shared_access();
    auto &cached = SafeProcMaps.Cached;
  for (const proc_map_t &pm : cached) {
#if 0 /* XXX? */
    if (!pm.x)
      continue;
#endif

    const std::string &nm = pm.nm;
    if (nm.empty())
      continue;

    auto ItsTheBinary = [&](binary_index_t BIdx,
                            const taddr_t vma_start,
                            const taddr_t off) -> void {
      if (!is_binary_index_valid(BIdx))
        return;

      binary_t &b = jv.Binaries.at(BIdx);

      {
        auto e_lck = SafeAddressSpace.exclusive_access();
        intvl_map_add(SafeAddressSpace.m, right_open_addr_intvl(pm.beg, pm.end), BIdx);
      }

      auto &x = state.for_binary<BootstrapTool>(b);

      aassert(false);
      x.LoadAddr = compute_load_address(b, x, off, vma_start /* FIXME */);
      if (!x.Loaded()) {
        x.NumSectionsLoaded.store(x.cb.second.amap.size(), std::memory_order_relaxed); /* FIXME */
        on_binary_loaded(child, b);
      }
    };

    if (nm.front() == '/') {
      ItsTheBinary(this->BinaryFromPath<false>(nm.c_str()), pm.beg, pm.off);
    } else if (nm.front() == '[') {
      if (boost::algorithm::starts_with(nm , "[anon:")) {
        std::string the_path;
        the_path.resize(2 * PATH_MAX);

        //
        // WINE will sometimes open and read the contents of a section into
        // memory. to get around this, we preserve the file and offset of
        // one of these such mappings via PR_SET_VMA_ANON_NAME.
        //
        int the_off;
        ssize_t len = ({
          int the_fd;
          std::tie(the_fd, the_off) = extract_fd_and_off(nm);

          char buff[1024];
          snprintf(buff, sizeof(buff), "/proc/%d/fd/%d", (int)child, the_fd);
          ::readlink(buff, &the_path[0], the_path.size());
        });

        aassert(len != the_path.size() && len != -1);
        the_path.resize(len);

        ItsTheBinary(this->BinaryFromPath<false>(the_path.c_str()), pm.beg, the_off);
      } else {
        //
        // [vdso], [vsyscall], ...
        //
        binary_index_set BIdxSet;
        if (jv.LookupByName(nm.c_str(), BIdxSet)) {
          assert(!BIdxSet.empty());
#if 0
          if (BIdxSet.size() > 1 && IsVerbose())
            houts() << llvm::formatv("ScanAddressSpace: \"{0}\" maps to more "
                                        "than one distinct binary!\n", nm);
#endif
          ItsTheBinary(*BIdxSet.begin(), pm.beg, pm.off);
        } else {
          if (IsVeryVerbose())
            msg(llvm::formatv("dont recognize {0}", nm).str());
        }
      }
    } else {
      msg(llvm::formatv("WTF? {0}", nm).str());
    }
  }
  }
}

void BootstrapTool::on_binary_loaded(pid_t child, const binary_t &b) {
  auto &ICFG = b.Analysis.ICFG;
  auto &x = state.for_binary<BootstrapTool>(b);
  const binary_index_t BIdx = index_of_binary(b, jv);

  assert(x.Loaded());
  assert(this->Loaded.insert(BIdx).second);

  //
  // if it's the dynamic linker, we need to set a breakpoint on the address of a
  // function internal to the run-time linker, that will always be called when
  // the linker begins to map in a library or unmap it, and again when the
  // mapping change is complete.
  //
  if (b.IsDynamicLinker)
    on_dynamic_linker_loaded(child, BIdx);

  if (b.IsVDSO) { /* FIXME confirm that there's empty space at the end */
    aassert(!emulator->ExecutableRegionAddress);

    taddr_t ExecutableRegionAddress =
        align_up<taddr_t>(pc_of_va(x.bounds.second - 1, b), JOVE_PAGE_SIZE) -
        (emulator->N + 1);
    ExecutableRegionAddress &= ~3UL;
    emulator->ExecutableRegionAddress = ExecutableRegionAddress;

    const auto wrote = this->poke(ExecutableRegionAddress, &ParkingInsn[0], ParkingInsnLen);
    aassert(wrote == ParkingInsnLen);

    vvmsg("ExecutableRegionAddress = " + taddr2str(ExecutableRegionAddress));
  }
}

binary_index_t BootstrapTool::found_binary(const binary_t &b,
                                           binary_state_t &x) {
  assert(x.HasLoadAddr());

  if (unlikely(x.Skip))
    return invalid_binary_index;

  //
  // it may be only half-loaded. nevertheless, we want to be eager about placing
  // breakpoints. there may already be other mappings that have been created.
  //
  struct JustLoadedSectionMap_t : public ip_base_rw_accessible_spin<IsToolMT> {
    boost::container::flat_map<addr_intvl, unsigned, addr_intvl_cmp> m;
  } JustLoadedSectionMap;

  std::atomic<unsigned> &NumSectionsLoaded = x.NumSectionsLoaded;
  NumSectionsLoaded.store(0, std::memory_order_relaxed);

  assert(has_ProcMapQuery);

  const binary_index_t BIdx = index_of_binary(b, jv);

  auto &svec = x.cb.second.svec;
  auto sorted_sr = x.cb.second.sorted_by_addr();
  aassert(maybe_par_unseq_for_each(
      sorted_sr.begin(),
      sorted_sr.end(),
              [&](auto &section, std::ostream &out) {
                const taddr_t pc = pc_of_va(section.addr(), b);

                if (section.extra.Loaded) {
                  NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);

                  assert(({
                    auto s_lck = SafeAddressSpace.shared_access();
                    intvl_map_find(SafeAddressSpace.m, pc) != SafeAddressSpace.m.end();
                  }));

                  return;
                }

#if 0
                if (IsVerbose())
                  msg((fmt("testing for section at %#lx (%s)") % pc % b.Name.c_str()).str());
#endif

                char name[PATH_MAX];
                name[0] = '\0';

                struct procmap_query q;
                q.size = sizeof(q);
                q.query_flags = PROCMAP_QUERY_VMA_READABLE;
                q.query_addr = pc;
                (void)q.vma_start;
                (void)q.vma_end;
                (void)q.vma_flags;
                (void)q.vma_page_size;
                (void)q.vma_offset;
                (void)q.inode;
                (void)q.dev_major;
                (void)q.dev_minor;
                q.vma_name_size = sizeof(name);   /* in/out */
                q.vma_name_addr = reinterpret_cast<uintptr_t>(&name[0]);
                q.build_id_size = 0;   /* in/out */
                q.build_id_addr = 0;

                scoped_fd &fd = maps_for_child();
                aassert(fd);
                int ret = ProcMapQuery::get(fd.get(), q);
                if (likely(ret == 0)) {
                  if (IsVerbose())
                    msg((fmt(/*just*/ "found section %s mapping [%#lx, %#lx) for %s")
                                   % section.Name.str()
                                   % q.vma_start
                                   % q.vma_end
                                   % name).str());

                  {
                    auto e_lck = SafeAddressSpace.exclusive_access();
                    intvl_map_add<false>(
                        SafeAddressSpace.m,
                        right_open_addr_intvl(q.vma_start, q.vma_end), BIdx);
                  }

#if 0
                  assert(q.vma_start == vma_start);
                  assert(q.vma_end == vma_end);
#endif

                  const unsigned idx = &section - svec.data();
                  {
                    auto e_lck = JustLoadedSectionMap.exclusive_access();
                    intvl_map_add<false>(
                        JustLoadedSectionMap.m,
                        right_open_addr_intvl(q.vma_start, q.vma_end), idx);
                    /* TODO subsume */
                  }

                  NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);
                  on_section_loaded(section);
                } else {
#if 0
                  if (IsVeryVerbose())
                    out << llvm::formatv("ProcMapQuery::get() failed: {0}\n{1}\n", strerror(-ret), ProcMapsForPid(_child)).str();
#endif
                  aassert(false);
                }
              }));

#if 0
#ifndef NDEBUG
  {
    auto s_lck = SafeAddressSpace.shared_access();

    assert(intvl_map_find(SafeAddressSpace.m, the_vma_start) != SafeAddressSpace.m.end());
//  assert(intvl_map_find(SafeAddressSpace.m, the_vma_end-1) != SafeAddressSpace.m.end());
  }
#endif
#endif

#if 0
  scoped_iouring iouring;
#endif

  vvmsg("planting breakpoints in " +
        std::to_string(NumSectionsLoaded.load(std::memory_order_relaxed)) +
        " sections (" + std::string(b.Name.c_str()) + ")");

  auto &ICFG = b.Analysis.ICFG;

  scoped_fd &mem_fd = mem_for_child();

  for_each_basic_block_in_binary(maybe_par_unseq, b, [&](bb_t bb) -> void {
    const bbprop_t &bbprop = ICFG[bb];

    //
    // NOTE: we are assuming that the program counter of the start of the block
    // resides in the same section as the program counter of its terminator.
    //
    const taddr_t Addr0 = bbprop.Addr();
    const taddr_t pc = pc_of_va(Addr0, b);
    {
#if 1
      auto s_lck = JustLoadedSectionMap.shared_access();
#endif
      auto it = intvl_map_find(JustLoadedSectionMap.m, pc);
      if (it == JustLoadedSectionMap.m.end())
        return;
    }

    TERMINATOR TermType;
    bool IC;
    bool Lj;
    bool NonZeroOutDegree;
    bool HasDynTarget;

    basic_block_index_t BBIdx = index_of_basic_block(b, bb);
    const std::optional<taddr_t> MaybeTermAddr =
        fallthru<std::optional<taddr_t>>(
            b, BBIdx,
            [&](const bbprop_t &bbprop,
                basic_block_index_t TheBBIdx) -> std::optional<taddr_t> {
              const auto TheTermType = bbprop.Term.Type;
              if (!ShouldTrapTerminator(TheTermType))
                return {};

              BBIdx = TheBBIdx;
              TermType = TheTermType;
              IC = IsTerminatorCall(TheTermType);
              Lj = bbprop.Analysis.Lj();
              NonZeroOutDegree = ICFG.template out_degree<false>(basic_block_of_index(TheBBIdx, b)) != 0;
              HasDynTarget = bbprop.hasDynTarget();

              return bbprop.Term.Addr;
            });

    if (!MaybeTermAddr)
      return;
    const taddr_t TermAddr = *MaybeTermAddr;

    assert(TermAddr);
    assert(TermAddr >= Addr0);
    const unsigned diff = TermAddr - Addr0;
    const taddr_t termpc = pc + diff;

    // NOTE: it's not the end of the world if BBIdx refers to a split block. we
    // could get a fresh index, but it could be split anyways, in the future.
    try
    {
      auto e_lck = safe_trapmap.exclusive_access();
      auto trapped_pair = safe_trapmap.m.try_emplace(
          termpc, *emulator, BIdx, termpc, TermAddr, x.cb.first.get(), opts.BpfBreakpoints);
      if (!trapped_pair.second)
        return;

      trapped_t::essential_t &essential = (*trapped_pair.first).second.essential;

      essential.BBIdx = BBIdx;
      essential.BIdx = BIdx;
      essential.TT = static_cast<unsigned>(TermType);
      essential.IC = static_cast<unsigned>(IC);
      essential.LJ = static_cast<unsigned>(Lj);
      essential.OD = static_cast<unsigned>(NonZeroOutDegree);
      essential.DT = static_cast<unsigned>(HasDynTarget);

#if 0
    iouring.prep_pwrite(mem_fd.get(), termpc, TargetBrkpt, TargetBrkptLen);
#else
    /* FIXME (mips32/mips64, since we do differently for returns) */
    aassert(robust::pwrite(mem_fd.get(), TheTargetBrkpt(), TargetBpfBrkptLen, termpc) == TargetBpfBrkptLen);
#endif
    } catch (...) {}
  });

  if (x.Loaded())
    on_binary_loaded(_child, b);

  return BIdx;
}

void BootstrapTool::on_section_loaded(auto &section) {
  section.extra.Loaded = true;
}

typedef struct jove_saved_char_t {
  char *p;
  char ch;
} jove_saved_char_t;

static jove_saved_char_t _jove_save_and_set_char(char *const p, const char ch) {
  jove_saved_char_t sav;

  aassert(p);

  /* save */
  sav.ch = *p;

  /* set */
  *p = ch;

  sav.p = p;
  return sav;
}

static void _jove_restore_char(const jove_saved_char_t *sav) {
  *sav->p = sav->ch;
}

#define ___set_restore_char___(p, ch)                                          \
  const jove_saved_char_t UNIQUE_VAR_NAME(__set_restore)                       \
      __attribute__((cleanup(_jove_restore_char))) = _jove_save_and_set_char(p, ch)

#define ___set_restore_char_safe___(p, ch, expected)                           \
  aassert(*((const char *)(p)) == expected);                                   \
  ___set_restore_char___(p, ch)

bool load_proc_maps(pid_t child, std::vector<struct proc_map_t> &out, std::string &maps) {
  std::string path = "/proc/" + std::to_string(child) + "/maps";

  maps = read_file_into_string(path.c_str());

  if (maps.empty())
    return false;

  out.clear();

  unsigned n = maps.size();
  char *const beg = &maps[0];
  char *const end = &maps[n];

  char *eol;
  for (char *line = beg; line != end; line = eol + 1) {
    {
      unsigned left = n - (line - beg);

      //
      // find the end of the current line
      //
      eol = (char *)memchr(line, '\n', left);
    }

    assert(eol);

    unsigned left = eol - line;

#if 0
    *eol = '\0';
    llvm::errs() << line << '\n';
#endif

    proc_map_t &proc_map = out.emplace_back();

    char *const dash = (char *)memchr(line, '-', left);
    assert(dash);

    char *const space = (char *)memchr(line, ' ', left);
    assert(space);

    {
      ___set_restore_char_safe___(dash, '\0', '-');
      proc_map.beg = strtoul(line, nullptr, 0x10);
    }

    {
      ___set_restore_char_safe___(space, '\0', ' ');
      proc_map.end = strtoul(dash + 1, nullptr, 0x10);
    }

    proc_map.r = space[1] == 'r';
    proc_map.w = space[2] == 'w';
    proc_map.x = space[3] == 'x';
    proc_map.p = space[4] == 'p';

    char *const space2 = space + 5;
    assert(*space2 == ' ');

    char *const space3 = (char *)memchr(space2 + 1, ' ', eol - (space2 + 1));
    assert(space3);

    {
      ___set_restore_char_safe___(space3, '\0', ' ');
      proc_map.off = strtoul(space2 + 1, nullptr, 0x10);
    }

    char *const space4 = (char *)memchr(space3 + 1, ' ', eol - (space3 + 1));
    assert(space4);

    char *const space5 = (char *)memchr(space4 + 1, ' ', eol - (space4 + 1));
    assert(space5);

    std::string &nm = proc_map.nm;

    {
      ___set_restore_char_safe___(eol, '\0', '\n');
      nm = space5;
    }

    boost::trim_left(nm);

#ifdef JOVE_HAVE_MEMFD
    //
    // XXX memfd cover-up
    //
    if (boost::algorithm::starts_with(nm, "/memfd:jove/bootstrap")) {
      nm = nm.substr(sizeof("/memfd:jove/bootstrap") - 1); /* chop it off */

      if (boost::algorithm::ends_with(nm, " (deleted)"))
        nm = nm.substr(0, nm.size() - sizeof(" (deleted)") + 1); /* chop it off */
    }
#endif
  }

  return true;
}

void BootstrapTool::dump_link_map() {
  const taddr_t rdbg_va = this->_r_debug.va;
  if (!rdbg_va)
    return;

  struct r_debug rdbg;

  if (catch_exception([&] { peek(rdbg_va, (uint8_t *)(&rdbg), sizeof(rdbg)); }))
    return;

  llvm::errs() << llvm::formatv("[r_debug] r_version = {0}\n"
                              "          r_map     = {1}\n"
                              "          r_brk     = {2}\n"
                              "          r_state   = {3}\n"
                              "          r_ldbase  = {4}\n",
                              (void *)rdbg.r_version,
                              (void *)rdbg.r_map,
                              (void *)rdbg.r_brk,
                              (void *)rdbg.r_state,
                              (void *)rdbg.r_ldbase).str();

  if (IsVerbose()) {
    WARN_ON(rdbg.r_state != r_debug::RT_CONSISTENT &&
            rdbg.r_state != r_debug::RT_ADD &&
            rdbg.r_state != r_debug::RT_DELETE);
  }

  if (!rdbg.r_map)
    return;

  const unsigned SavedNumBinaries = jv.NumBinaries();

  taddr_t lmp = rdbg.r_map;
  do {
    struct link_map lm;

    if (catch_exception([&] { peek(lmp, (uint8_t *)&lm, sizeof(lm)); }))
      return;

    std::string s = this->read_c_str(_child, lm.l_name);

    llvm::errs() << llvm::formatv("[link_map] l_addr = {0}\n"
                                "           l_name =\"{1}\" ({5})\n"
                                "           l_prev = {2}\n"
                                "           l_next = {3}\n"
                                "           l_ld   = {4}\n",
                                (void *)lm.l_addr,
                                s,
                                (void *)lm.l_prev,
                                (void *)lm.l_next,
                                (void *)lm.l_ld,
                                (void *)lm.l_name).str();

    lmp = lm.l_next;
  } while (lmp && lmp != rdbg.r_map);
}

void BootstrapTool::scan_rtld_link_map(pid_t child) {
  const taddr_t rdbg_va = this->_r_debug.va;
  if (!rdbg_va)
    return;

  struct r_debug rdbg;

  if (catch_exception([&] { peek(rdbg_va, (uint8_t *)(&rdbg), sizeof(rdbg)); }))
    return;

  if (opts.PrintLinkMap)
      houts() << llvm::formatv("[r_debug] r_version = {0}\n"
                                  "          r_map     = {1}\n"
                                  "          r_brk     = {2}\n"
                                  "          r_state   = {3}\n"
                                  "          r_ldbase  = {4}\n",
                                  (void *)rdbg.r_version,
                                  (void *)rdbg.r_map,
                                  (void *)rdbg.r_brk,
                                  (void *)rdbg.r_state,
                                  (void *)rdbg.r_ldbase).str();

  if (IsVerbose()) {
    WARN_ON(rdbg.r_state != r_debug::RT_CONSISTENT &&
            rdbg.r_state != r_debug::RT_ADD &&
            rdbg.r_state != r_debug::RT_DELETE);
  }

  if (!rdbg.r_map)
    return;

  const unsigned SavedNumBinaries = jv.NumBinaries();

  taddr_t lmp = rdbg.r_map;
  do {
    struct link_map lm;

    if (catch_exception([&] { peek(lmp, (uint8_t *)&lm, sizeof(lm)); }))
      return;

    std::string s;
    try {
      s = this->read_c_str(child, lm.l_name);
    } catch (const std::exception &e) {
      ;
    }

    if (opts.PrintLinkMap)
      houts() << llvm::formatv("[link_map] l_addr = {0}\n"
                                  "           l_name =\"{1}\"\n"
                                  "           l_prev = {2}\n"
                                  "           l_next = {3}\n"
                                  "           l_ld   = {4}\n",
                                  (void *)lm.l_addr,
                                  s,
                                  (void *)lm.l_prev,
                                  (void *)lm.l_next,
                                  (void *)lm.l_ld).str();

    if (!s.empty() && s.front() == '/' && fs::exists(s)) {
      ignore_exception([&]() { this->BinaryFromPath<true>(s.c_str()); });
    }

    lmp = lm.l_next;
  } while (lmp && lmp != rdbg.r_map);

  if (jv.NumBinaries() > SavedNumBinaries)
    ScanAddressSpace(child);
}

const uint8_t *BootstrapTool::TheTargetBrkpt(void) const {
  return opts.BpfBreakpoints ? TargetBpfBrkpt : TargetBrkpt;
}

template <bool ValidatePath>
binary_index_t BootstrapTool::BinaryFromPath(const char *path) {
  struct EmptyBasicBlockProcSetter {
    BootstrapTool &tool;
    on_newbb_proc_t<IsToolMT, IsToolMinSize> sav_proc;

    EmptyBasicBlockProcSetter(BootstrapTool &tool)
        : tool(tool), sav_proc(tool.E->get_newbb_proc()) {
      tool.E->set_newbb_proc(nop_on_newbb_proc<IsToolMT, IsToolMinSize>);
    }

    ~EmptyBasicBlockProcSetter() { tool.E->set_newbb_proc(sav_proc); }
  } __EmptyBasicBlockProcSetter(*this); /* on_binary_loaded will place brkpts */

  vvmsg(llvm::formatv("BinaryFromPath: \"{0}\"", path).str());

  using namespace std::placeholders;

  return jv.AddFromPath<ValidatePath>(*E, jv_file, path,
                                      std::bind(&BootstrapTool::on_new_binary, this, _1)).first;
}

binary_index_t BootstrapTool::BinaryFromData(std::string_view sv,
                                             const char *name) {
  struct EmptyBasicBlockProcSetter {
    BootstrapTool &tool;
    on_newbb_proc_t<IsToolMT, IsToolMinSize> sav_proc;

    EmptyBasicBlockProcSetter(BootstrapTool &tool)
        : tool(tool), sav_proc(tool.E->get_newbb_proc()) {
      tool.E->set_newbb_proc(nop_on_newbb_proc<IsToolMT, IsToolMinSize>);
    }

    ~EmptyBasicBlockProcSetter() { tool.E->set_newbb_proc(sav_proc); }
  } __EmptyBasicBlockProcSetter(*this); /* on_binary_loaded will place brkpts */

  vvmsg(llvm::formatv("BinaryFromData: \"{0}\"", name).str());

  using namespace std::placeholders;

  return jv.AddFromData(*E, jv_file, sv, name,
                        std::bind(&BootstrapTool::on_new_binary, this, _1)).first;
}

void BootstrapTool::on_dynamic_linker_loaded(pid_t child,
                                             const binary_index_t BIdx) {
  if (!opts.RtldDbgBrk)
    return;

  binary_t &b = jv.Binaries.at(BIdx);

  if (state.for_binary<BootstrapTool>(b)._elf.OptionalDynSymRegion) {
    auto DynSyms = state.for_binary<BootstrapTool>(b)
                       ._elf.OptionalDynSymRegion->getAsArrayRef<Elf_Sym>();

    for (const Elf_Sym &Sym : DynSyms) {
      if (Sym.isUndefined())
        continue;

      llvm::Expected<llvm::StringRef> ExpectedSymName =
          Sym.getName(state.for_binary<BootstrapTool>(b)._elf.DynamicStringTable);
      if (!ExpectedSymName)
        continue;

      llvm::StringRef SymName = *ExpectedSymName;
      if (SymName == "_dl_debug_state") {
        if (Sym.getType() != llvm::ELF::STT_FUNC)
          continue;

        const taddr_t addr = Sym.st_value; /* FIXME? va vs. off */
        const taddr_t pc = pc_of_va(addr, b);

        if (IsVerbose())
          msg(llvm::formatv("_dl_debug_state @ {0}:{1}", b.Name.c_str(), taddr2str(pc)).str());

        //
        // install breakpoint
        //
        scoped_fd &mem_fd = mem_for_child();
        aassert(robust::pwrite(mem_fd.get(), TargetBrkpt, TargetBrkptLen, pc) == TargetBrkptLen);

        this->_r_debug.brk_pc = pc;
      } else if (SymName == "_r_debug" ||
                 SymName == "_dl_debug_addr") {
        if (Sym.getType() != llvm::ELF::STT_OBJECT)
          continue;

        const taddr_t addr = Sym.st_value; /* FIXME? va vs. off */
        const taddr_t pc = pc_of_va(addr, b);

        if (IsVerbose())
          msg(llvm::formatv("_r_debug @ {0}:{1}", b.Name.c_str(), taddr2str(pc)).str());

        this->_r_debug.Found = true;
        this->_r_debug.va = pc;
      }
    }
  }

  if (!this->_r_debug.Found)
    msg(llvm::formatv("{0}: could not find _r_debug", __PRETTY_FUNCTION__).str());
}

bool BootstrapTool::rendezvous_with_dynamic_linker(void) {
  if (!opts.RtldDbgBrk)
    return false;

  if (!this->_r_debug.Found)
    return false;

  //
  // _r_debug is the "Rendezvous structure used by the run-time dynamic linker
  // to communicate details of shared object loading to the debugger."
  //
  if (this->_r_debug.brk_pc)
    return false; /* already done */

  struct r_debug rdbg;
  if (catch_exception([&] { peek(this->_r_debug.va, (uint8_t *)&rdbg, sizeof(rdbg)); }))
    return false;

  const taddr_t pc = rdbg.r_brk;
  if (!pc)
    return false;

  auto BBPair = block_at_program_counter(pc);

  if (unlikely(!is_basic_block_index_valid(BBPair.second)))
    return false;

    aassert(updateVariable(this->_r_debug.brk_pc, pc));

    if (IsVerbose()) {
      std::string maps;
      UpdateVM(_child, &maps);

      msg(llvm::formatv("r_brk is now {0}{1}\n", description_of_program_counter(pc), maps).str());
    }

    scoped_fd &mem_fd = mem_for_child();

    uint32_t insn;
    robust::pread(mem_fd.get(), &insn, sizeof(insn), pc);
    msg(llvm::formatv("insn @ r_brk is {0}\n", taddr2str(insn, true)).str());
    aassert(robust::pwrite(mem_fd.get(), TargetBrkpt, TargetBrkptLen, pc) == TargetBrkptLen);
    robust::pread(mem_fd.get(), &insn, sizeof(insn), pc);
    msg(llvm::formatv("insn @ r_brk is now {0}\n", taddr2str(insn, true)).str());
    return true;
}

void BootstrapTool::on_return(binary_index_t RetBIdx,
                              taddr_t AddrOfRet,
                              taddr_t RetAddr) {
  const bool ShowA = __atomic_load_n(&ShowMeA, __ATOMIC_RELAXED);

  if (unlikely(!opts.Quiet && !ShowMeN && ShowA)) {
    const bool Should = ({
      auto s_lck = SafeDoNotShow.shared_access();
      auto &_ = SafeDoNotShow.x;

      !(RetBIdx < _.size() && _.test(RetBIdx));
    });

    if (Should)
    touts() << llvm::formatv(__ANSI_YELLOW "[{2}] (ret) {0} <-- {1}" __ANSI_NORMAL_COLOR "\n",
                                description_of_program_counter(RetAddr),
                                description_of_program_counter(AddrOfRet),
                                _child).str();
  }

  //
  // examine AddrOfRet
  //
  if (AddrOfRet)
  {
    taddr_t pc = AddrOfRet;

#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
    pc &= ~1UL;
#endif

    binary_t &b = jv.Binaries.at(RetBIdx);

    auto s_lck = b.BBMap.shared_access();

    binary_index_t BIdx;
    basic_block_index_t BBIdx;
    std::tie(BIdx, BBIdx) = existing_block_at_program_counter(pc);
    if (unlikely(!is_basic_block_index_valid(BBIdx))) {
      if (IsVerbose())
        houts() << llvm::formatv("on_return: unknown AddrOfRet @ {0}",
                                    description_of_program_counter(pc, true)).str();
      return;
    }

    assert(BIdx == RetBIdx);

    auto &ICFG = b.Analysis.ICFG;
    bb_t bb = basic_block_of_index(BBIdx, ICFG);

    if (unlikely(ICFG[bb].Term.Type != TERMINATOR::RETURN))
      die("on_return: block @ " + description_of_program_counter(pc, true) +
          " does not return!");

    ICFG[bb].Term._return.Returns = true; /* witnessed */
  }

  //
  // examine RetAddr; we know this is the start of a block
  //
  if (RetAddr)
  {
    taddr_t pc = RetAddr;

#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
    pc &= ~1UL;
#endif

    binary_index_t BIdx;
    basic_block_index_t BBIdx;
    std::tie(BIdx, BBIdx) = block_at_program_counter(pc);

    if (unlikely(!is_basic_block_index_valid(BBIdx)))
      die("on_return: returned to unknown @ " +
          description_of_program_counter(pc, true));

    binary_t &b = jv.Binaries.at(BIdx);

    auto s_lck = b.BBMap.shared_access();

    //
    // what came before?
    //
    taddr_t before_pc = pc - 1 - IsMIPSTarget*4;

    binary_index_t Before_BIdx;
    basic_block_index_t Before_BBIdx;
    std::tie(Before_BIdx, Before_BBIdx) =
        existing_block_at_program_counter(before_pc);

    if (unlikely(!is_basic_block_index_valid(Before_BBIdx))) {
      if (IsVeryVerbose())
        msg(llvm::formatv("on_return: unknown block before @ {0}",
                          description_of_program_counter(pc, true)).str());
      return;
    }

    if (unlikely(BIdx != Before_BIdx)) {
      if (IsVeryVerbose())
        msg(llvm::formatv("on_return: unexpected crossing of boundary @ {0}",
                          description_of_program_counter(before_pc, true)).str());
      return;
    }

    auto &ICFG = b.Analysis.ICFG;
    bb_t before_bb = basic_block_of_index(Before_BBIdx, ICFG);

    auto &before_Term = ICFG[before_bb].Term;

    bool isCall = before_Term.Type == TERMINATOR::CALL;
    bool isIndirectCall = before_Term.Type == TERMINATOR::INDIRECT_CALL;

    if (!isCall && !isIndirectCall) {
      if (IsVerbose())
        msg(llvm::formatv("on_return: unexpected term {0} @ {1}",
                          description_of_terminator(before_Term.Type),
                          description_of_program_counter(before_pc, true)).str());
      return;
    }

    assert(ICFG.out_degree(before_bb) <= 1);

    if (isCall && is_function_index_valid(before_Term._call.Target))
      b.Analysis.Functions.at(before_Term._call.Target).Analysis.SetReturns();

    // connect
    if (ICFG.add_edge(before_bb, basic_block_of_index(BBIdx, ICFG)).second)
      eager_invalidate_block(ICFG[before_bb], b);
  }
}

std::string BootstrapTool::StringOfMCInst(llvm::MCInst &Inst) {
  std::string res;

  {
    llvm::raw_string_ostream ss(res);

    disas->IP->printInst(&Inst, 0x0 /* XXX */, "", *disas->STI, ss);

    ss << " <" << Inst.getOpcode() << '>';
    for (unsigned i = 0; i < Inst.getNumOperands(); ++i) {
      const llvm::MCOperand &opnd = Inst.getOperand(i);

      char buff[0x100];
      if (opnd.isReg())
        snprintf(buff, sizeof(buff), "<reg %u>", opnd.getReg());
      else if (opnd.isImm())
        snprintf(buff, sizeof(buff), "<imm %" PRId64 ">", opnd.getImm());
#if 0
      else if (opnd.isFPImm())
        snprintf(buff, sizeof(buff), "<imm %lf>", opnd.getFPImm());
#endif
      else if (opnd.isExpr())
        snprintf(buff, sizeof(buff), "<expr>");
      else if (opnd.isInst())
        snprintf(buff, sizeof(buff), "<inst>");
      else
        snprintf(buff, sizeof(buff), "<unknown>");

      ss << (fmt(" %u:%s") % i % buff).str();
    }
  }

  return res;
}

binary_index_t BootstrapTool::binary_at_program_counter(taddr_t pc) {
  {
    auto s_lck = SafeAddressSpace.shared_access();

    auto it = intvl_map_find(SafeAddressSpace.m, pc);
    if (likely(it != SafeAddressSpace.m.end()))
      return (*it).second;
  }

  if (has_ProcMapQuery) {
    scoped_fd &fd = maps_for_child();

    char name[PATH_MAX];
    name[0] = '\0';

    struct procmap_query q;
    q.size = sizeof(q);
    q.query_flags = PROCMAP_QUERY_VMA_READABLE;
    q.query_addr = pc;
    (void)q.vma_start;
    (void)q.vma_end;
    (void)q.vma_flags;
    (void)q.vma_page_size;
    (void)q.vma_offset;
    (void)q.inode;
    (void)q.dev_major;
    (void)q.dev_minor;
    q.vma_name_addr = reinterpret_cast<uintptr_t>(&name[0]);
    q.vma_name_size = sizeof(name);   /* in/out */
    q.build_id_size = 0;   /* in/out */
    q.build_id_addr = uintptr_t(0);

    int ret = ProcMapQuery::get(fd.get(), q);
    if (likely(ret == 0)) {
      if (q.vma_name_size) {
        const taddr_t the_start = q.vma_start;
        const taddr_t the_end = q.vma_end;
        const taddr_t the_off = (pc - q.vma_start) + q.vma_offset;
        auto the_binary = [&](binary_index_t BIdx) -> binary_index_t {
          if (!is_binary_index_valid(BIdx)) {
            vvmsg(name + std::string(" is unrecognized"));
            return invalid_binary_index;
          }

          const binary_t &b = jv.Binaries.at(BIdx);
          binary_state_t &x = state.for_binary<BootstrapTool>(b);
          if (x.Loaded()) {
            vvmsg(name + std::string(" is already loaded"));
            return index_of_binary(b, jv);
          }

          if (!x.HasLoadAddr())
            x.LoadAddr = compute_load_address(b, x, the_off, pc);

          return this->found_binary(b, x);
        };

        const char front_ch = name[0];
        switch (front_ch) {
        case '/':
          break;
        case '[': {
          if (boost::algorithm::starts_with(name, "[anon:")) {
            //
            // WINE will sometimes open and read the contents of a section into
            // memory. we preserve the file and offset of such a mapping
            // via prctl(PR_SET_VMA_ANON_NAME, ...)
            //
            int the_off;
            ssize_t len = ({
              int the_fd;
              std::tie(the_fd, the_off) = extract_fd_and_off(name);

              char buff[1024];
              snprintf(buff, sizeof(buff), "/proc/%u/fd/%u",
                       static_cast<unsigned>(_child),
                       static_cast<unsigned>(the_fd));
              ::readlink(buff, &name[0], sizeof(name));
            });

            q.vma_offset = the_off;
            break;
          }

          binary_index_set BIdxSet;
          if (jv.LookupByName(name, BIdxSet)) {
            assert(!BIdxSet.empty());
            return the_binary(*BIdxSet.begin());
          }

          vvmsg("unrecognized vma: " + std::string(name));
          return invalid_binary_index;
        }

        default:
          vvmsg("unknown vma: " + std::string(name));
          return invalid_binary_index;
        }

        return the_binary(this->BinaryFromPath<false>(name));
      } else {
        // anonymous. period. TODO?
//      vvmsg("anon");
        return invalid_binary_index;
      }
    } else {
//    vvmsg(std::string("ProcMapQuery::get() failed: ") + strerror(-ret));
      return invalid_binary_index;
    }

    __compiletime_unreachable();
  }

  {
  auto s_lck = SafeProcMaps.shared_access();

  auto &pmm = SafeProcMaps.Map;
  auto pm_it = intvl_map_find(pmm, pc);
  if (pm_it == pmm.end()) {
    UpdateVM(_child);

    pm_it = intvl_map_find(pmm, pc);
    if (pm_it == pmm.end()) {
      if (IsVerbose())
      houts() << llvm::formatv(
          "binary_at_program_counter: unknown code @ {0}\n",
          description_of_program_counter(pc, true)).str();
      return invalid_binary_index;
    }
  }

  assert(pm_it != pmm.end());

  const proc_map_t &pm = SafeProcMaps.Cached.at((*pm_it).second);
  if (pm.nm.empty() || (pm.nm.front() == '[' && pm.nm != "[vdso]"))
    return invalid_binary_index;
  }

  // WARN_ON(!pm.x);
#if 0
  binary_index_t BIdx = invalid_binary_index;

  const std::string &nm = pm.nm;
  if (nm.empty()) {
    if (IsVerbose())
      houts() << llvm::formatv(
          "binary_at_program_counter: anonymous memory @ {0}\n",
          description_of_program_counter(pc, true));

    // no way to determine what this is
    return invalid_binary_index;
  } else if (nm.front() != '/') {
    //
    // [vdso], [vsyscall], ...
    //
    if (nm.front() != '[')
      die("unrecognized mapping \"" + nm + "\"");

    if (boost::algorithm::starts_with(nm , "[anon:")) {
      // COFF HACK

      int the_fd, the_off;
      std::tie(the_fd, the_off) = extract_fd_and_off(nm);

      // readlink fd
      // /proc/<child>/fd/<fd>
      char buff[PATH_MAX];
      char the_path[2 * PATH_MAX];

      snprintf(buff, sizeof(buff), "/proc/%d/fd/%d", (int)child, the_fd);
      buff[strlen(buff) - 1] = '\0';

      ssize_t len = ::readlink(buff, &the_path[0], sizeof(the_path));
      if (len == -1) {
        houts() << "readlink failed: " << strerror(errno) << '\n';
      }
      aassert(len != sizeof(the_path) && len != -1);

      houts() << "we got a path: " << the_path << '\n';

      BIdx = this->BinaryFromPath<false>(the_path);
    } else {
      const bool IsVDSO = nm == "[vdso]";
      std::string_view sv;
      std::vector<uint8_t> buff_bytes;
      if (IsVDSO) {
        sv = get_vdso();
      } else {
        try {
          ptrace::memcpy_from(child, buff_bytes, (const void *)pm.beg, pm.end - pm.beg);
        } catch (const std::exception &e) {
          if (IsVerbose())
            houts() << llvm::formatv("failed to read {0} in tracee\n", nm);
          return invalid_binary_index;
        }

        sv = std::string_view(reinterpret_cast<const char *>(buff_bytes.data()),
                              buff_bytes.size());
      }

      BIdx = BinaryFromData(sv, nm.c_str());

      if (is_binary_index_valid(BIdx) && IsVDSO)
        jv.Binaries.at(BIdx).IsVDSO = true;
    }
  } else {
    BIdx = this->BinaryFromPath<false>(nm.c_str());
  }

  if (!is_binary_index_valid(BIdx)) {
    if (IsVerbose()) {
      houts() << llvm::formatv("failed to add {0} for {1} \n", nm, taddr2str(pc));
      if (IsVeryVerbose())
        houts() << ProcMapsForPid(child);
    }

    return invalid_binary_index;
  }

  assert(is_binary_index_valid(BIdx));
#endif

  //
  // rescan address space (NOTE: we may just want to add the binary of interest)
  //
  ScanAddressSpace(_child, false);

  {
    const binary_index_t BIdx = ({
      auto s_lck = SafeAddressSpace.shared_access();
      auto it = intvl_map_find(SafeAddressSpace.m, pc);
      unlikely(it == SafeAddressSpace.m.end()) ? invalid_binary_index : (*it).second;
    });

    if (is_binary_index_valid(BIdx))
        return BIdx;

#if 0
    if (IsVeryVerbose()) {
      const proc_map_t &pm = SafeProcMaps.Cached.at((*pm_it).second);
      die("added " + pm.nm + " but AddressSpace unchanged");
    }
#endif

    return invalid_binary_index;
  }
}

std::pair<binary_index_t, function_index_t>
BootstrapTool::function_at_program_counter(taddr_t pc) {
  binary_index_t BIdx = binary_at_program_counter(pc);
  if (!is_binary_index_valid(BIdx))
    return std::make_pair(invalid_binary_index, invalid_function_index);

  binary_t &b = jv.Binaries.at(BIdx);
  auto &x = state.for_binary<BootstrapTool>(b);

  basic_block_index_t BBIdx =
      E->explore_basic_block(b, x.cb, va_of_pc(pc, b));
  if (!is_basic_block_index_valid(BBIdx))
    return std::make_pair(BIdx, invalid_function_index);

  function_index_t FIdx =
      E->explore_function(b, x.cb, va_of_pc(pc, b));

  /* FIXME is new? */
  eager_invalidate_block(b.Analysis.ICFG[basic_block_of_index(b.Analysis.Functions.at(FIdx).Entry, b)], b);

  return std::make_pair(BIdx, FIdx);
}

block_t
BootstrapTool::block_at_program_counter(taddr_t pc) {
  binary_index_t BIdx = binary_at_program_counter(pc);
  if (!is_binary_index_valid(BIdx))
    return std::make_pair(invalid_binary_index, invalid_basic_block_index);

  binary_t &b = jv.Binaries.at(BIdx);
  auto &x = state.for_binary<BootstrapTool>(b);

  basic_block_index_t BBIdx =
      this->E->explore_basic_block(b, x.cb, va_of_pc(pc, b));

  return std::make_pair(BIdx, BBIdx);
}

// bbmap needs to be locked.
std::pair<binary_index_t, basic_block_index_t>
BootstrapTool::existing_block_at_program_counter(taddr_t pc) {
  binary_index_t BIdx = binary_at_program_counter(pc);
  if (!is_binary_index_valid(BIdx))
    return std::make_pair(invalid_binary_index, invalid_basic_block_index);

  binary_t &b = jv.Binaries.at(BIdx);
  taddr_t rva = va_of_pc(pc, b);

  basic_block_index_t BBIdx = ({
    bbmap_t *const pbbmap = b.BBMap.map.get();
    assert(pbbmap);
    bbmap_t &bbmap = *pbbmap;
    auto it = bbmap_find(bbmap, rva);
    if (it == bbmap.end())
      return std::make_pair(BIdx, invalid_basic_block_index);

    (*it).second;
  });

  return std::make_pair(BIdx, BBIdx);
}

template <bool Enhanced>
std::string BootstrapTool::description_of_program_counter(taddr_t pc,
                                                          bool ForceVerbose,
                                                          bool DoNotSymbolize,
                                                          taddr_t representative_addr) {
#if 0 /* defined(__mips64) || defined(__mips__) */
  if (ExecutableRegionAddress &&
      pc >= ExecutableRegionAddress &&
      pc < ExecutableRegionAddress + 8) {
    taddr_t off = pc - ExecutableRegionAddress;
    return (fmt("[exeregion]+%#lx") % off).str();
  }
#endif

  if (!pc)
    return taddr2str(0x0, true);

  auto do_simple = [&](void) -> std::string {
    return (fmt("%#lx") % pc).str();
  };

  const bool NeedsUpdate = ({
    auto s_lck = SafeProcMaps.shared_access();

    auto &pmm = SafeProcMaps.Map;
    intvl_map_find(pmm, pc) == pmm.end();
  });

  std::string maps;
  if (NeedsUpdate)
    UpdateVM(_child, &maps);

  std::string nm;
  taddr_t pm_off;
  const taddr_t pm_beg = ({
    auto s_lck = SafeProcMaps.shared_access();

    auto &pmm = SafeProcMaps.Map;
    auto pm_it = intvl_map_find(pmm, pc);
    if (unlikely(pm_it == pmm.end())) {
      robust::write(STDOUT_FILENO, maps.c_str(), maps.size());
      return do_simple();
    }

    const proc_map_t &pm = SafeProcMaps.Cached.at((*pm_it).second);

    nm = pm.nm;
    pm_off = pm.off;

    pm.beg;
  });

  if (nm.empty()) {
    std::string extra = (unlikely(ForceVerbose) || IsVeryVerbose())
                            ? (" (" + do_simple() + ")")
                            : "";

    return (fmt("%#lx+%#lx%s") % pm_beg % (pc - pm_beg) % extra).str();
  }

  if (boost::algorithm::starts_with(nm, "[anon:")) {
    nm.resize(2 * PATH_MAX);

    ssize_t len = ({
      int the_fd;
      std::tie(the_fd, pm_off) = extract_fd_and_off(nm);

      char buff[1024];
      snprintf(buff, sizeof(buff), "/proc/%d/fd/%d", (int)_child, the_fd);
      ::readlink(buff, &nm[0], nm.size());
    });

    aassert(len != nm.size() && len != -1);
    nm.resize(len);
  }

  const taddr_t the_off = (pc - pm_beg) + pm_off;

  if (likely(!DoNotSymbolize) && opts.Symbolize) {
    const binary_index_t BIdx = ({
      auto s_lck = SafeAddressSpace.shared_access();
      auto it = intvl_map_find(SafeAddressSpace.m, pc);
      it == SafeAddressSpace.m.end() ? invalid_binary_index : (*it).second;
    });

    if (is_binary_index_valid(BIdx)) {
      binary_t &b = jv.Binaries.at(BIdx);
      auto &x = state.for_binary<BootstrapTool>(b);

      std::string str = fs::path(nm).filename().string();

      assert(x.Loaded());

      const taddr_t Addr = B::cached::va_of_offset(x.cb, the_off);

      //
      // pc is in binary that's been "loaded"
      //
      symbolizer_t *const psymbolizer = symbolizer.get();
      if (psymbolizer) {
        std::string res;
        std::string emsg;
        if (handle_exceptions([&](void) -> void { res = psymbolizer->addr2line(b, Enhanced ? representative_addr : Addr); }, emsg)) {
          if (IsVerbose())
            houts() << emsg << '\n';
        } else {
          if (!res.empty()) {
            std::string extra = (unlikely(ForceVerbose) || IsVeryVerbose())
                                    ? (fmt(" (%s:%#lx)") % str % Addr).str()
                                    : "";
            return res + extra;
          }
        }
      }

      return (fmt("%s:%#lx") % str % Addr).str();
    }
  }

  return (fmt("%s+%#lx") % nm % the_off).str();
}

void BootstrapTool::DropPrivileges(void) {
  if (!opts.Group.empty()) {
    unsigned gid = atoi(opts.Group.c_str());

    if (::setgid(gid) < 0) {
      int err = errno;
      msg(llvm::formatv("setgid failed: {0}", strerror(err)).str());
    }
  }

  if (!opts.User.empty()) {
    unsigned uid = atoi(opts.User.c_str());

    if (::setuid(uid) < 0) {
      int err = errno;
      msg(llvm::formatv("setuid failed: {0}", strerror(err)).str());
    }
  }
}

#ifdef JOVE_BOOTSTRAP_EAGER_INVALIDATION
void BootstrapTool::invalidate_block(bbprop_t &bbprop,
                                     binary_t &binary) {
  bbprop.InvalidateAnalyses(this->jv, binary);
}
#endif

void BootstrapTool::msg(const std::string &the_msg) {
  std::stringstream ss;
  ss << '[';
  ss << std::to_string(_jove_sys_gettid());
  ss << ']';
  ss << ' ';
  ss << the_msg.c_str();
  ss << '\n';

  auto s = ss.view();

  fwrite(s.data(), s.size(), 1, stderr);
}

void arch_put_breakpoint(void *code) {
#if defined(__x86_64__) || defined(__i386__)
  reinterpret_cast<uint8_t *>(code)[0] = 0xcc; /* int3 */
#elif defined(__aarch64__)
  reinterpret_cast<uint32_t *>(code)[0] = 0xd4200000; /* brk */
#elif defined(__mips64) || defined(__mips__)
  reinterpret_cast<uint32_t *>(code)[0] = 0x00ff000d; /* break 0xff */
#else
#error
#endif
}

std::string ProcMapsForPid(pid_t pid) {
  std::string path = "/proc/" + std::to_string(pid) + "/maps";
  return read_file_into_string(path.c_str());
}

void SignalHandler(int no) {
  BootstrapTool *const pTool = the_pTool;
  assert(pTool);
  BootstrapTool &tool = *pTool;

  switch (no) {
  case SIGABRT:
  case SIGSEGV: {
    tool.houts() << "***JOVE*** bootstrap crashed! detaching from tracee...\n";

    //
    // detach from tracee
    //
#if 0
    for (pid_t child : boost::adaptors::reverse(tool.children.set)) {
//    for (unsigned i = 0; i < 10; ++i)
        if (::tgkill(child, child, SIGSTOP) < 0)
          continue;

      tool.houts() << llvm::formatv("waiting on {0}...\n", child);

      int status;
      do
        ::waitpid(-1, &status, __WALL);
      while (!WIFSTOPPED(status));

      tool.houts() << llvm::formatv("waited on {0}.\n", child);

      if (_jove_sys_ptrace(PTRACE_DETACH, child, 0UL, SIGSTOP) < 0) {
        int err = errno;
        tool.houts() << llvm::formatv(
            "failed to detach from tracee [{0}]: {1}\n", child,
            strerror(err));
      } else {
        tool.houts() << "PTRACE_DETACH succeeded\n";
      }
    }
#endif

    for (;;) sleep(1);

    __builtin_unreachable();
  }

  case SIGUSR1: {
    __atomic_store_n(&tool.ShowMeA, true, __ATOMIC_RELAXED);
    break;
  }

  case SIGUSR2: {
    __atomic_store_n(&tool.ShowMeA, false, __ATOMIC_RELAXED);
    break;
  }

#if 0
  case SIGUSR1:
    tool.ToggleTurbo.store(true);
    break;
#endif

#if 0
  //
  // SIGUSR2: write jv and exit
  //
  case SIGUSR2: {
    tool.houts() << "writing jv and exiting...\n";

    //
    // write jv
    //
    SerializeJVToFile(tool.jv, tool.jv_file, "/tmp/serialized.jv", true /* text */);

    exit(0);
  }
#endif

  default:
    abort();
  }

#if 0
  if (tool.saved_child) {
    //
    // instigate a ptrace-stop
    //
    if (::kill(tool.saved_child, SIGSTOP /* SIGWINCH */) < 0) {
      int err = errno;
      tool.houts() << llvm::formatv("kill of {0} failed: {1}\n",
                                       tool.saved_child, strerror(err));
    }
  }
#endif
}

template ssize_t BootstrapTool::poke<true>(const taddr_t, const uint8_t *, const size_t);
template ssize_t BootstrapTool::poke<false>(const taddr_t, const uint8_t *, const size_t);

template ssize_t BootstrapTool::peek<true>(const taddr_t, uint8_t *const, const size_t);
template ssize_t BootstrapTool::peek<false>(const taddr_t, uint8_t *const, const size_t);

}

#else

//
// target architecture != host architecture
//
#include "tool.h"

namespace cl = llvm::cl;

namespace jove {

struct BootstrapTool : public Tool {
  struct Cmdline {
    cl::opt<std::string> Prog;
    cl::list<std::string> Args;

    Cmdline(llvm::cl::OptionCategory &JoveCategory)
        : Prog(cl::Positional, cl::desc("prog"), cl::Required,
               cl::value_desc("filename"), cl::cat(JoveCategory)),

          Args("args", cl::CommaSeparated, cl::ConsumeAfter,
               cl::desc("<program arguments>..."), cl::cat(JoveCategory)) {}
  } opts;

  BootstrapTool() : opts(JoveCategory) {}

  int Run(void) override {
    houts() << "bootstrap: invalid host arch for target\n";
    return 1;
  }
};

JOVE_REGISTER_TOOL("bootstrap", BootstrapTool);

}

#endif
