#if (defined(__x86_64__)  && defined(TARGET_X86_64))  || \
    (defined(__x86_64__)  && defined(TARGET_I386))  || \
    (defined(__i386__)    && defined(TARGET_I386))    || \
    (defined(__aarch64__) && defined(TARGET_AARCH64)) || \
    (defined(__mips64)    && defined(TARGET_MIPS64))  || \
    (defined(__mips64)    && defined(TARGET_MIPS32))  || \
    (defined(__mips__)    && defined(TARGET_MIPS32))
#include "bootstrap.h"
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

template <bool Throw>
ssize_t BootstrapTool::peek(const taddr_t src,
                            uint8_t *const dst,
                            const size_t len) {
  auto peek_using_proc_mem = [&](void) -> bool {
    const int fd = mem_for_child();
    if (unlikely(fd < 0))
      return false;

    size_t n = 0;
    while (n != len) {
      size_t left = len - n;
      ssize_t ret = sys::retry_eintr(::pread64, fd, &dst[n], left, src + n);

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
    const int fd = mem_for_child();
    if (unlikely(fd < 0))
      return false;

    size_t n = 0;
    while (n != len) {
      size_t left  = len - n;
      ssize_t ret = sys::retry_eintr(::pwrite64, fd, &src[n], left, dst + n);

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

  tracer.BpfBreakpoints          = opts.BpfBreakpoints;
  consumer_tracer.BpfBreakpoints = opts.BpfBreakpoints;

  auto &state = tracer.state;

  boost::unordered::concurrent_flat_map<std::string_view, binary_index_t> concurrent_soname_map;
  for_each_binary(maybe_par_unseq, jv, [&](binary_t &b) {
    auto &x = state.for_binary<tracer_t>(b);

    B::_elf(x.Bin().get(), [&](ELFO &O) {
      auto &MaybeSOName = x._elf._tracer.MaybeSOName;
      if (MaybeSOName) {
        auto &SOName = *MaybeSOName;
        concurrent_soname_map.emplace(SOName, index_of_binary(b, jv));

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

  this->soname_map = std::move(concurrent_soname_map);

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

  emulator.SetVerbosityLevel(GetVerbosityLevel());
  tracer.SetVerbosityLevel(GetVerbosityLevel());
  consumer_tracer.SetVerbosityLevel(GetVerbosityLevel());

  tracer.OutputToFILE(this->tfilep);
  consumer_tracer.OutputToFILE(this->tfilep);

  //
  // look around, what do we see?
  //
  _child = child;
  Engaged = true;

  //
  // we should be at the entry point of the dynamic linker
  //
  ptrace::target_tracee_state_t tracee_state;
  tracee_state.get(child);

  const auto pc = tracee_state.program_counter();

  auto BBPair = tracer.block_at_program_counter(pc);

  aassert(has_ProcMapQuery);

  if (unlikely(!is_basic_block_index_valid(BBPair.second)))
    houts() << llvm::formatv(
            "failed to translate block at first ptrace-stop @ {0}\n",
            tracer.description_of_program_counter(pc, true)).str();

  if (IsVerbose())
    houts() << llvm::formatv("first ptrace-stop @ {0}\n",
                             tracer.description_of_program_counter(pc, true)).str();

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
    auto e_lck = SafeTrapped.exclusive_access<IsToolMT>();
    SafeTrapped.Map.clear();
  }
  Loaded.clear();
  {
    auto e_lck = SafeProcMaps.exclusive_access<IsToolMT>();

    SafeProcMaps.Cached.clear();
    SafeProcMaps.Map.clear();
  }
  {
    auto e_lck = SafeAddressSpace.exclusive_access<IsToolMT>();

    SafeAddressSpace.Map.clear();
  }
  {
    auto e_lck = SafeProcFdMM.exclusive_access<IsToolMT>();
    SafeProcFdMM.Map.clear();
  }

  this->tracer.Reset();
  this->consumer_tracer.Reset();

  this->r_debug.Reset();
  this->emulator.Reset();

  this->children_syscall_state_map.clear();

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

static struct ring_buffer *the_prb = nullptr;

int BootstrapTool::TracerLoop(pid_t child) {
  siginfo_t si;
  long sig = 0;
  unsigned long syscall_or_cont = opts.Syscalls ? PTRACE_SYSCALL : PTRACE_CONT;
  const unsigned SavedGeneration = jv.generation.load(boost::memory_order_relaxed);
  const unsigned SavedNumBinaries = jv.NumBinaries();

  auto &state = this->tracer.state;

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

#if 0
  if (opts.BpfBreakpoints)
    syscall_or_cont = PTRACE_SYSCALL;
#endif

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
      _child = child;
      if (unlikely(child < 0)) {
        const int err = -child;
        aassert(err != EINTR);

        if (IsVerbose())
          msg(llvm::formatv("exiting... ({0})\n", strerror(err)).str());

        break;
      }

#if 0
      children.set.insert(child);
#endif

      if (likely(WIFSTOPPED(status))) {
        auto &child_entry = SafeProcFdMM.Entry(child);
        _child_entry = &child_entry;

        const bool target = std::is_void_v<ptrace::compat_tracee_state_t> ||
                            child_entry.is_target();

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
#if 0
            if (opts.BpfBreakpoints) {
              syscall_or_cont = PTRACE_CONT;
            }
#endif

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

          if (unlikely(this->r_debug.brk_pc == the_target_tracee_state.program_counter())) {
            vvmsg(__ANSI_BOLD_MAGENTA "_r_debug.brk_pc!" __ANSI_NORMAL_COLOR);
            aassert(tracer.UpdateProcMaps(child));

//          houts() << ProcMapsForPid(child);
//          dump_link_map();
//          synchronize_ring_buffer();
//          sleep(1);

            const taddr_t rdbg_va = this->r_debug.va;
            assert(rdbg_va);

            struct r_debug rdbg;
            if (likely(rdbg_va &&
                !catch_exception([&] { peek(rdbg_va, (uint8_t *)(&rdbg), sizeof(rdbg)); }))) {
              const int state_last = this->r_debug.last_state;
              const int state_now = rdbg.r_state;
              aassert(state_now >= 0 && state_now <= 2);

#if 0
              if (!(state_last == -1 && state_now == r_debug::RT_ADD))
#endif
                this->r_debug.last_state = state_now;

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
                      this->tracer.found_binary(b, x);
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
                            aassert_msg(!x.Loaded(), [&](void) -> std::string { return b.Name.c_str(); });
                            x.LoadAddr = LoadAddr;
                            this->tracer.found_binary(b, x);
                            aassert(x.Loaded());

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
                      auto LoadedLast = this->Loaded;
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

              this->exe_BIdx = this->tracer.jv.AddFromPath<true>(this->tracer.explorer, this->exe_path).first;

#if 0
              if (opts.BpfBreakpoints)
                syscall_or_cont = PTRACE_SYSCALL;
#endif

              //
              // the address space has been reset, so we need
              // to clear our breakpoint tables and anything else that is
              // dependent on the tracee's state.
              //
              this->Reset(); /* right arch is assumed */
              _child_entry = &SafeProcFdMM.Entry(child);

              const pid_t consumer_pid = this->_producer.consumer_pid;
              if (opts.BpfBreakpoints && consumer_pid) {
                int ret = _jove_sys_ptrace(PTRACE_BPF_SET_RINGBUF, _child, this->bpf_ringbuffer_fd.get(), 0);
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

              if (!child_entry.is_target())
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
                aassert(has_ProcMapQuery);
                aassert(tracer.UpdateProcMaps(child));

                ptrace::tracee_state_t tracee_state;
                tracee_state.get(child);
                const auto pc = tracee_state.program_counter();
                const binary_index_t BIdx = tracer.binary_at_program_counter(pc);
                aassert(is_binary_index_valid(BIdx));

                if (IsVerbose())
                  msg(llvm::formatv("exec'd program at {0}", tracer.description_of_program_counter(pc)).str());

                const pid_t consumer_pid = this->_producer.consumer_pid;
                if (opts.BpfBreakpoints && consumer_pid) {
                  binary_t &b = jv.Binaries.at(BIdx);
                  auto &x = state.for_binary<BootstrapTool>(b);
                  aassert(x.HasLoadAddr());

                  LoadedFirst = ConsumerLoaded_t(BIdx, x.LoadAddr);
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

                ptrace::tracee_state_t tracee_state;
                tracee_state.get(child);
                tracee_state.program_counter() = the_pair.first;
                tracee_state.set(child);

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
              msg(llvm::formatv("sigsegv @ {0}", tracer.description_of_program_counter(program_counter(), true)).str());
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

        if (tracer.explorer.fix_ambiguous_indirect_jump(b, state.for_binary<BootstrapTool>(b).cb, TermAddr)) {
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

struct ring_buffer &BootstrapTool::create_ringbuffer(void) {
  ring_buffer_sample_fn fn = [](void *ctx, void *data, size_t size) -> int {
//  assert(size == sizeof(bootstrap_bpf_event));

    BootstrapTool::ConsumerArg_t &ConsumerArg = *((ConsumerArg_t *)ctx);

    auto &e = *reinterpret_cast<bootstrap_bpf_event *>(data);

    BootstrapTool &tool = ConsumerArg.tool;

    if (tool._consumer.Signaled.load(std::memory_order_relaxed))
      return -ECANCELED;

#if 0
    address_space_t &address_space = tool.SafeAddressSpace.m;

#define ____on_program_point____(name)                                         \
  std::string BOOST_PP_CAT(name,_desc);                                        \
  binary_index_t BOOST_PP_CAT(name,_BIdx) = invalid_binary_index;              \
  (void)({                                                                     \
    auto it = intvl_map_find(address_space, e.name);                           \
    if (unlikely(it == address_space.end())) {                                 \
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
#endif
    consumer_tracer_t &consumer_tracer = ConsumerArg.consumer_tracer;

    auto &SafeTrapped = consumer_tracer.SafeTrapped;

    const trapped_t::essential_t essential = ({
      auto s_lck = SafeTrapped.shared_access<false>();

      auto it = SafeTrapped.Map.find(e.src);
      if (unlikely(it == SafeTrapped.Map.end()))
        return true;
      (*it).second.essential;
    });

    consumer_tracer.control_flow(e.src, e.dst, essential);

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

  auto consumer_arg = std::make_unique<ConsumerArg_t>(*this, consumer_tracer);
  auto *const prb = ring_buffer__new(bpf_rb_fd, fn, consumer_arg.get(), NULL);
  aassert(prb);
  consumer_arg.release();

  int ret = _jove_sys_ptrace(PTRACE_BPF_SET_RINGBUF, _child, bpf_rb_fd, 0);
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
    auto &b = consumer_tracer.jv.Binaries.at(BIdx);
    auto &x = consumer_tracer.state.for_binary<consumer_tracer_t>(b);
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

      const binary_index_t BIdx = index_of_binary(b, consumer_tracer.jv);

      auto &svec = x.cb.second.svec;
      auto sorted_sr = x.cb.second.sorted_by_addr();
      aassert(maybe_par_unseq_for_each(
          sorted_sr.begin(),
          sorted_sr.end(),
                  [&](auto &section, std::ostream &out) {
                    const taddr_t va = x.LoadAddr + section.addr();

                    if (section.extra.Loaded) {
                      NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);

                      assert(({
                        auto s_lck = SafeAddressSpace.shared_access<true>();
                        intvl_map_find(SafeAddressSpace.Map, va) != SafeAddressSpace.Map.end();
                      }));

                      return;
                    }

#if 0
                    if (IsVerbose())
                      out << (fmt("testing for section at %#lx (%s)\n") % va % b.Name.c_str()).str();
#endif

                    // FIXME tracee could have exited by this point.
                    const taddr_t va_end = x.LoadAddr + section.addr() + section.length();
                    {
                      auto e_lck = SafeAddressSpace.exclusive_access<true>();
                      intvl_map_add<false>(
                          SafeAddressSpace.Map,
                          right_open_addr_intvl(va, va_end), BIdx);
                    }
                    NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);

                    section.extra.Loaded = true;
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
    const auto &b = tracer.jv.Binaries.at(BIdx);
    const auto &x = tracer.state.for_binary<tracer_t>(b);

    auto &b_ = consumer_tracer.jv.Binaries.at(BIdx);
    auto &x_ = consumer_tracer.state.for_binary<consumer_tracer_t>(b_);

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
      memset(&sa, 0, sizeof(sa));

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

  ptrace::tracee_state_t tracee_state;

  tracee_state.get(tracee);
  const auto saved_pc = tracee_state.program_counter();
  vvmsg("parking... (" + tracer.description_of_program_counter(saved_pc, true) + ")");
  tracee_state.program_counter() = emulator.ExecutableRegionAddress;
  tracee_state.set(tracee);

  aassert(_jove_sys_ptrace(PTRACE_DETACH, tracee, 0UL, 0UL) == 0);

  scoped_fd our_pfd(pidfd_open(::getpid(), 0));
  if (jove::fork()) {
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
  aassert(inserted);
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
  std::tie(BIdx, BBIdx) = tracer.existing_block_at_program_counter<false, true>(SavedPC);

  if (unlikely(!is_basic_block_index_valid(BBIdx))) {
    aassert(has_ProcMapQuery);
    (void)tracer.binary_at_program_counter(pc); /* FIXME use result */

    std::tie(BIdx, BBIdx) = tracer.existing_block_at_program_counter<false, true>(SavedPC);
    if (!is_basic_block_index_valid(BBIdx))
      return false;
  }

  binary_t &b = jv.Binaries.at(BIdx);
  auto &ICFG = b.Analysis.ICFG;
  fallthru<void>(
      b, BBIdx,
      [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) {
        aassert(ShouldTrapTerminator(bbprop.Term.Type));
        this->tracer.place_breakpoint_in_block<false /* !Write */>(b, ICFG[ICFG.vertex<false>(TheBBIdx)], TheBBIdx);
      });

  if (on_breakpoint(_child, tracee_state)) {
    vvmsg("!on_breakpoint()");
    return false; /* failure */
  }

  tracee_state.set(_child);
  return true;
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
    auto s_lck = SafeTrapped.shared_access<false /* IsToolMT */>();

    auto it = SafeTrapped.Map.find(SavedPC);
    if (unlikely(it == SafeTrapped.Map.end()))
      return true;
    essential = (*it).second.essential;
  }

  const taddr_t TargetPC = ({
    pc = SavedPC;
    const auto NewPC =
        essential.single_step_proc(tracee_state, essential, emulator);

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

  return tracer.control_flow(SavedPC, TargetPC, essential);
}

void BootstrapTool::dump_link_map() {
  const taddr_t rdbg_va = this->r_debug.va;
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

const uint8_t *BootstrapTool::TheTargetBrkpt(void) const {
  return opts.BpfBreakpoints ? TargetBpfBrkpt : TargetBrkpt;
}

template <bool ValidatePath>
binary_index_t BootstrapTool::BinaryFromPath(const char *path) {
  struct EmptyBasicBlockProcSetter {
    tracer_t &tracer;
    on_newbb_proc_t<IsToolMT, IsToolMinSize> sav_proc;

    EmptyBasicBlockProcSetter(tracer_t &tracer)
        : tracer(tracer), sav_proc(tracer.explorer.get_newbb_proc()) {
      tracer.explorer.set_newbb_proc(nop_on_newbb_proc<IsToolMT, IsToolMinSize>);
    }

    ~EmptyBasicBlockProcSetter() { tracer.explorer.set_newbb_proc(sav_proc); }
  } __EmptyBasicBlockProcSetter(this->tracer); /* on_binary_loaded will place brkpts */

  vvmsg(llvm::formatv("BinaryFromPath: \"{0}\"", path).str());

  using namespace std::placeholders;

  return tracer.jv
      .AddFromPath<ValidatePath>(
          tracer.explorer, path,
          std::bind(&BootstrapTool::on_new_binary, this, _1))
      .first;
}

binary_index_t BootstrapTool::BinaryFromData(std::string_view sv,
                                             const char *name) {
  struct EmptyBasicBlockProcSetter {
    tracer_t &tracer;
    on_newbb_proc_t<IsToolMT, IsToolMinSize> sav_proc;

    EmptyBasicBlockProcSetter(tracer_t &tracer)
        : tracer(tracer), sav_proc(tracer.explorer.get_newbb_proc()) {
      tracer.explorer.set_newbb_proc(nop_on_newbb_proc<IsToolMT, IsToolMinSize>);
    }

    ~EmptyBasicBlockProcSetter() { tracer.explorer.set_newbb_proc(sav_proc); }
  } __EmptyBasicBlockProcSetter(this->tracer); /* on_binary_loaded will place brkpts */

  vvmsg(llvm::formatv("BinaryFromData: \"{0}\"", name).str());

  using namespace std::placeholders;

  return jv.AddFromData(tracer.explorer, sv, name,
                        std::bind(&BootstrapTool::on_new_binary, this, _1)).first;
}

bool BootstrapTool::rendezvous_with_dynamic_linker(void) {
  if (!opts.RtldDbgBrk)
    return false;

  if (!this->r_debug.Found)
    return false;

  //
  // _r_debug is the "Rendezvous structure used by the run-time dynamic linker
  // to communicate details of shared object loading to the debugger."
  //
  if (this->r_debug.brk_pc)
    return false; /* already done */

  struct r_debug rdbg;
  if (catch_exception([&] { peek(this->r_debug.va, (uint8_t *)&rdbg, sizeof(rdbg)); }))
    return false;

  const taddr_t pc = rdbg.r_brk;
  if (!pc)
    return false;

  auto BBPair = tracer.block_at_program_counter(pc);

  if (unlikely(!is_basic_block_index_valid(BBPair.second)))
    return false;

    aassert(updateVariable(this->r_debug.brk_pc, pc));

    if (IsVerbose()) {
      std::string maps;
      tracer.UpdateProcMaps(_child, &maps);

      msg(llvm::formatv("r_brk is now {0}{1}\n", tracer.description_of_program_counter(pc), maps).str());
    }

    const int fd = mem_for_child();

    uint32_t insn;
    robust::pread(fd, &insn, sizeof(insn), pc);
    msg(llvm::formatv("insn @ r_brk is {0}\n", taddr2str(insn, true)).str());
    aassert(robust::pwrite(fd, TargetBrkpt, TargetBrkptLen, pc) == TargetBrkptLen);
    robust::pread(fd, &insn, sizeof(insn), pc);
    msg(llvm::formatv("insn @ r_brk is now {0}\n", taddr2str(insn, true)).str());
    return true;
}

std::string BootstrapTool::StringOfMCInst(llvm::MCInst &Inst) {
  std::string res;

  {
    llvm::raw_string_ostream ss(res);

    disas.IP->printInst(&Inst, 0x0 /* XXX */, "", *disas.STI, ss);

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
  fflush(stderr);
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
  aassert(pTool);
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
