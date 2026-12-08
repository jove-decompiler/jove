#include "tool.h"
#include "B.h"
#include "serialize.h"
#include "fd.h"
#include "temp.h"
#include "mmap.h"
#include "redirect.h"
#include "jove.constants.h"
#include "recompile.h"
#include "analyze.h"
#include "robust.h"
#include "eintr.h"
#include "tcg.h"
#include "safe.h"
#include "autoreap.h"
#include "loop.h"

#include <tbb/parallel_for_each.h>
#include <tbb/parallel_invoke.h>

#include <boost/filesystem.hpp>
#include <boost/algorithm/string/predicate.hpp>

#include <llvm/IR/Module.h>
#include <llvm/Support/FormatVariadic.h>
#include <llvm/Support/WithColor.h>
#include <llvm/Bitcode/BitcodeReader.h>

#include <string>
#include <cinttypes>
#include <cstring>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "jove/assert.h"

namespace fs = boost::filesystem;
namespace cl = llvm::cl;
namespace obj = llvm::object;

using llvm::WithColor;

namespace jove {

namespace {

struct binary_state_t {
  B::cached::type<> cb;

  binary_state_t(const auto &b) { B::cached::create(cb, b.data()); }
};

}

class LoopTool : public StatefulJVTool<ToolKind::Standard, binary_state_t, void, void> {
  struct Cmdline {
    cl::opt<std::string> Prog;
    cl::list<std::string> Args;
    cl::list<std::string> Envs;
    cl::opt<std::string> EnvFromFile;
    cl::opt<std::string> ArgsFromFile;
    cl::list<std::string> BindMountDirs;
    cl::opt<std::string> Sysroot;
    cl::opt<bool> DaemonizeLLVM;
    cl::opt<int> DaemonizeLLVMThreshold;
    cl::opt<unsigned> Conservative;
    cl::opt<unsigned> Precision;
    cl::opt<bool> DFSan;
    cl::opt<bool> CallStack;
    cl::opt<bool> Optimize;
    cl::opt<bool> SkipCopyRelocHack;
    cl::opt<bool> ForceRecompile;
    cl::alias ForceRecompileAlias;
    cl::opt<bool> JustRun;
    cl::opt<bool> JustOnce;
    cl::opt<std::string> UseLd;
    cl::opt<bool> Trace;
    cl::opt<bool> DebugSjlj;
    cl::opt<std::string> Connect;
    cl::alias ConnectAlias;
    cl::opt<unsigned> Sleep;
    cl::opt<unsigned> DangerousSleep1;
    cl::opt<unsigned> DangerousSleep2;
    cl::opt<bool> ForeignLibs;
    cl::alias ForeignLibsAlias;
    cl::opt<bool> NoChroot;
    cl::alias NoChrootAlias;
    cl::list<std::string> PinnedGlobals;
    cl::opt<std::string> ChangeDirectory;
    cl::opt<bool> ABICalls;
    cl::opt<bool> InlineHelpers;
    cl::opt<bool> RuntimeMT;
    cl::opt<std::string> HumanOutput;
    cl::opt<bool> Silent;
    cl::opt<bool> RunAsRoot;
    cl::alias RunAsRootAlias;
    cl::opt<bool> PreserveEnvironment;
    cl::alias PreserveEnvironmentAlias;
    cl::opt<bool> Gdb;
    cl::alias GdbAlias;
    cl::opt<bool> Gdbs;
    cl::opt<bool> WineDdb;
    cl::opt<bool> BreakBeforeUnreachables;
    cl::opt<bool> LayOutSections;
    cl::opt<bool> PlaceSectionBreakpoints;
    cl::opt<std::string> WineStderr;
    cl::opt<std::string> Stdout;
    cl::opt<std::string> Stderr;
    cl::opt<bool> SoftfpuBitcode;
    cl::opt<bool> DumpPreOpt1;
    cl::opt<bool> Symbolize;
    cl::opt<bool> VerifyBitcode;
    cl::opt<bool> ForceText;
    cl::opt<bool> LoadRelocSectionPointers;

    Cmdline(llvm::cl::OptionCategory &JoveCategory)
        : Prog(cl::Positional, cl::desc("prog"), cl::Required,
               cl::value_desc("filename"), cl::cat(JoveCategory)),

          Args("args", cl::CommaSeparated, cl::ConsumeAfter,
               cl::desc("<program arguments>..."), cl::cat(JoveCategory)),

          Envs("env", cl::CommaSeparated,
               cl::value_desc("KEY_1=VALUE_1,KEY_2=VALUE_2,...,KEY_n=VALUE_n"),
               cl::desc("Extra environment variables"), cl::cat(JoveCategory)),

          EnvFromFile("env-from-file",
                      cl::desc("use output from `cat /proc/<pid>/environ`"),
                      cl::cat(JoveCategory)),

          ArgsFromFile("args-from-file",
                       cl::desc("use output from `cat /proc/<pid>/cmdline`"),
                       cl::cat(JoveCategory)),

          BindMountDirs("bind", cl::CommaSeparated,
                        cl::value_desc(
                            "/path/to/dir_1,/path/to/dir_2,...,/path/to/dir_n"),
                        cl::desc("List of directories to bind mount"),
                        cl::cat(JoveCategory)),

          Sysroot("sysroot", cl::desc("Output directory"),
                  cl::cat(JoveCategory)),

          DaemonizeLLVM("daemonize-llvm", cl::desc("Run `jove llvm` as daemon"),
                        cl::init(true), cl::cat(JoveCategory)),

          DaemonizeLLVMThreshold(
              "daemonize-llvm-threshold",
              cl::desc("Re-exec when |invalidated| becomes too big"),
              cl::init(-1 /* FIXME */), cl::cat(JoveCategory)),

          Conservative(
              "conservative",
              cl::desc(
                  "1 => assume any arg registers could be live for ABI calls."
                  "This is the default in --foreign-libs mode, since we may "
                  "not see all the targets."),
              cl::cat(JoveCategory)),

          Precision("precision", cl::value_desc(">=0"), cl::init(0),
                    cl::cat(JoveCategory)),

          DFSan("dfsan", cl::desc("Run dfsan on bitcode"),
                cl::cat(JoveCategory)),

          CallStack("call-stack",
                    cl::desc("Write state of recompiled call stack to file "
                             "path formed from $JOVECALLS"),
                    cl::cat(JoveCategory)),

          Optimize("optimize", cl::desc("Run optimizations on bitcode"),
                   cl::cat(JoveCategory)),

          SkipCopyRelocHack(
              "skip-copy-reloc-hack",
              cl::desc("Do not insert COPY relocations in output file (HACK)"),
              cl::cat(JoveCategory)),

          ForceRecompile("force-recompile",
                         cl::desc("Skip running the prog the first time"),
                         cl::cat(JoveCategory)),

          ForceRecompileAlias("f", cl::desc("Alias for --force-recompile."),
                              cl::aliasopt(ForceRecompile),
                              cl::cat(JoveCategory)),

          JustRun("just-run", cl::desc("Just run, nothing else"),
                  cl::cat(JoveCategory)),

          JustOnce("just-once", cl::desc("Just run & recompile, nothing else"),
                   cl::cat(JoveCategory)),

          UseLd("use-ld",
                cl::desc("Force using particular linker (lld,bfd,gold)"),
                cl::cat(JoveCategory)),

          Trace(
              "trace",
              cl::desc("Instrument code to output basic block execution trace"),
              cl::cat(JoveCategory)),

          DebugSjlj(
              "debug-sjlj",
              cl::desc(
                  "Before setjmp/longjmp, dump information about the call"),
              cl::cat(JoveCategory)),

          Connect("connect", cl::desc("Offload work to remote server"),
                  cl::value_desc("ip address:port"), cl::cat(JoveCategory)),

          ConnectAlias("c", cl::desc("Alias for -connect."),
                       cl::aliasopt(Connect), cl::cat(JoveCategory)),

          Sleep("sleep", cl::value_desc("seconds"),
                cl::desc("Time in seconds to sleep for after finishing waiting "
                         "on child; "
                         "can be useful if the program being recompiled forks"),
                cl::cat(JoveCategory)),

          DangerousSleep1("dangerous-sleep1", cl::value_desc("useconds"),
                          cl::desc("Time in useconds to wait for the dynamic "
                                   "linker to do its thing (1)"),
                          cl::init(30000), cl::cat(JoveCategory)),

          DangerousSleep2("dangerous-sleep2", cl::value_desc("useconds"),
                          cl::desc("Time in useconds to wait for the dynamic "
                                   "linker to do its thing (2)"),
                          cl::init(40000), cl::cat(JoveCategory)),

          ForeignLibs(
              "foreign-libs",
              cl::desc("only recompile the executable itself; "
                       "treat all other binaries as \"foreign\". Implies "
                       "--no-chroot"),
              cl::cat(JoveCategory), cl::init(true)),

          ForeignLibsAlias("x", cl::desc("Exe only. Alias for --foreign-libs."),
                           cl::aliasopt(ForeignLibs), cl::cat(JoveCategory)),

          NoChroot("no-chroot", cl::desc("run program under real sysroot"),
                   cl::cat(JoveCategory)),

          NoChrootAlias("N", cl::desc("Alias for --no-chroot."),
                        cl::aliasopt(NoChroot), cl::cat(JoveCategory)),

          PinnedGlobals(
              "pinned-globals", cl::CommaSeparated,
              cl::value_desc("glb_1,glb_2,...,glb_n"),
              cl::desc(
                  "force specified tcg globals to always go through CPUState"),
              cl::cat(JoveCategory)),

          ChangeDirectory("cd",
                          cl::desc("change directory after chroot(2)'ing"),
                          cl::cat(JoveCategory)),

          ABICalls("abi-calls",
                   cl::desc("Call ABIs indirectly through _jove_call"),
                   cl::cat(JoveCategory), cl::init(true)),

          InlineHelpers("inline-helpers",
                        cl::desc("Try to inline all helper function calls"),
                        cl::cat(JoveCategory)),

          RuntimeMT("rtmt", cl::desc("Runtime thread model"),
                    cl::cat(JoveCategory), cl::init(true)),

          HumanOutput("human-output",
                      cl::desc("Print messages to the given file path"),
                      cl::cat(JoveCategory)),

          Silent("silent",
                 cl::desc(
                     "Leave the stdout/stderr of the application undisturbed"),
                 cl::cat(JoveCategory)),

          RunAsRoot("superuser",
                    cl::desc("Run the given command as the superuser"),
                    cl::cat(JoveCategory)),

          RunAsRootAlias("r", cl::desc("Alias for --superuser"),
                         cl::aliasopt(RunAsRoot), cl::cat(JoveCategory)),

          PreserveEnvironment(
              "preserve-environment", cl::init(true),
              cl::desc("Preserve environment variables when running as root"),
              cl::cat(JoveCategory)),

          PreserveEnvironmentAlias(
              "E", cl::desc("Alias for --preserve-environment"),
              cl::aliasopt(PreserveEnvironment), cl::cat(JoveCategory)),

          Gdb("gdb", cl::desc("Run program under gdb"), cl::cat(JoveCategory)),

          GdbAlias("g", cl::desc("Alias for --gdb"), cl::aliasopt(Gdb),
                   cl::cat(JoveCategory)),

          Gdbs("gdbs", cl::desc("Run program under gdbserver"),
               cl::cat(JoveCategory)),

          WineDdb("winedbg", cl::desc("Run program under winedbg")),

          BreakBeforeUnreachables("break-before-unreachables",
                                  cl::desc("Debugging purposes only"),
                                  cl::cat(JoveCategory)),

          LayOutSections(
              "lay-out-sections",
              cl::desc("mode where each section becomes a "
                       "distinct global variable. we check in "
                       "_jove_check_sections_laid_out() at runtime to make "
                       "sure that those aforementioned global variables exist "
                       "side-by-side in memory in the way we expect them to"),
              cl::cat(JoveCategory)),

          PlaceSectionBreakpoints(
              "place-section-breakpoints",
              cl::desc("In the section globals, overwrite the bytes at the "
                       "start of every ABI function (which is not setjmp() or "
                       "longjmp()) with an illegal instruction. This is "
                       "used to provoke a fault at runtime when such functions "
                       "are called into from non-recompiled code, so that the "
                       "recompiled versions are called. Unless JOVESECTS=exe, "
                       "this is unnecessary because the section globals will "
                       "not be executable to begin with thus triggering a "
                       "fault."),
              cl::cat(JoveCategory)),

          WineStderr("wine-stderr",
                     cl::desc("Redirect WINEDEBUG output with WINEDEBUGLOG"),
                     cl::cat(JoveCategory)),

          Stdout("stdout", cl::desc("Redirect stdout to file"),
                 cl::cat(JoveCategory)),

          Stderr("stderr", cl::desc("Redirect stderr to file"),
                 cl::cat(JoveCategory)),

          SoftfpuBitcode(
              "softfpu-bitcode",
              cl::desc("Link the softfpu bitcode rather than the object file"),
              cl::cat(JoveCategory)),

          DumpPreOpt1("dump-pre-opt1", cl::cat(JoveCategory)),

          Symbolize("symbolize",
                    cl::desc("When recovering try to symbolize addresses"),
                    cl::init(true), cl::cat(JoveCategory)),

          VerifyBitcode("verify-bitcode", cl::desc("Run the LLVM verifier"),
                        cl::cat(JoveCategory)),

          ForceText("force-text", cl::desc("Force text serialization"),
                    cl::init(true), cl::cat(JoveCategory)),

          LoadRelocSectionPointers("load-reloc-section-pointers", cl::desc(""),
                                   cl::cat(JoveCategory))

    {}
  } opts;

  const bool IsCOFF;
  const unsigned SavedNumBinaries = 0;

  struct {
    std::unique_ptr<temp_file> file;
    std::unique_ptr<scoped_fd> mm_fd;
    std::unique_ptr<loop::shared_mapping_t> mapping;
  } run;

  int get_child_pid(void) const { return run.mapping->get_child_pid(); }

public:
  LoopTool()
      : opts(JoveCategory),
        IsCOFF(B::is_coff(state.for_binary(jv.Binaries.at(0)).cb.first.get())),
        SavedNumBinaries(jv.Binaries.size()) {}

  int Run(void) override;

  int PossiblyReexec(const invalidated_t &, bool ForceRecompile = false);
};

JOVE_REGISTER_TOOL("loop", LoopTool);

static const std::array<int, 4> ToRedirect = {
    SIGINT, SIGTERM, SIGUSR1, SIGUSR2
};

int LoopTool::Run(void) {
  aassert(SetAutomaticReaping(false));

  int rc;

  if (!opts.Silent && !opts.HumanOutput.empty())
    HumanOutToFile(opts.HumanOutput);

  fs::create_directories(jove_dir());

  const bool WillChroot = !(opts.NoChroot || opts.ForeignLibs);
  const bool LivingDangerously = !WillChroot && !opts.ForeignLibs;

  const bool sudo =
      (WillChroot || LivingDangerously || opts.RunAsRoot) && ::getuid() != 0;

  if (!opts.Connect.empty() && opts.Connect.find(':') == std::string::npos) {
    HumanOut() << "usage: --connect IPADDRESS:PORT\n";
    return 1;
  }

  std::string sysroot = opts.Sysroot;
  if (sysroot.empty())
    sysroot = path_to_sysroot(opts.Prog.c_str(), opts.ForeignLibs);

  if (!fs::exists(sysroot)) {
    fs::create_directory(sysroot);
  } else if (!fs::is_directory(sysroot)) {
    HumanOut() << llvm::formatv("sysroot {0} is not directory\n", sysroot).str();
    return 1;
  }

  if (opts.Gdb)
    fs::copy_file(locator().gdb(),
                  fs::path(sysroot) / "usr" / "bin" / "gdb",
                  fs::copy_options::overwrite_existing);
  else if (opts.Gdbs)
    fs::copy_file(locator().gdbserver(),
                  fs::path(sysroot) / "usr" / "bin" / "gdbserver",
                  fs::copy_options::overwrite_existing);

  std::vector<uint8_t> zeros(JOVE_PAGE_SIZE, 0u);

  run.file = std::make_unique<temp_file>(&zeros[0], zeros.size(), "jove.loop", false);
  run.file->store();

  run.mm_fd = std::make_unique<scoped_fd>(
      sys::retry_eintr(::open, run.file->path().c_str(), O_RDWR));
  aassert(run.mm_fd && *run.mm_fd);

  run.mapping = std::make_unique<loop::shared_mapping_t>(
      nullptr, JOVE_PAGE_SIZE, PROT_READ, MAP_SHARED, run.mm_fd->get(), 0);
  assert(run.mapping);
  assert(run.mapping->get_child_pid() == 0);
  assert(run.mapping->get_recovered() == '\0');

  SetupSignalsRedirection(ToRedirect, *this,
                          std::bind(&LoopTool::get_child_pid, this));

  tcg_t<> tcg;

#ifndef JOVE_NO_BACKEND
  boost::concurrent_flat_set<dynamic_target_t> inflight;
  std::atomic<uint64_t> done = 0;

  recompiler_options_t recompiler_options;

  for (const std::string &PinnedGlobalName : opts.PinnedGlobals) {
    int idx = tcg.tcg_index_of_named_global(PinnedGlobalName.c_str());
    if (idx < 0)
      die("unknown global to pin: " + PinnedGlobalName);

    tcg_global_set_set(recompiler_options.PinnedEnvGlbs, idx);
  }

  ConfigureVerbosity(recompiler_options);

#define PROPOGATE_OPTION(name)                                                 \
  do {                                                                         \
    recompiler_options.name = opts.name;                                          \
  } while (false)

  if (opts.Conservative.getNumOccurrences() == 0)
    opts.Conservative = opts.ForeignLibs ? 1 : 0;

  PROPOGATE_OPTION(DaemonizeLLVM);
  PROPOGATE_OPTION(Conservative);
  PROPOGATE_OPTION(Precision);
  PROPOGATE_OPTION(DFSan);
  PROPOGATE_OPTION(ForeignLibs);
  PROPOGATE_OPTION(Trace);
  PROPOGATE_OPTION(InlineHelpers);
  PROPOGATE_OPTION(Optimize);
  PROPOGATE_OPTION(SkipCopyRelocHack);
  PROPOGATE_OPTION(DebugSjlj);
  PROPOGATE_OPTION(ABICalls);
  PROPOGATE_OPTION(RuntimeMT);
  PROPOGATE_OPTION(CallStack);
  PROPOGATE_OPTION(LayOutSections);
  PROPOGATE_OPTION(SoftfpuBitcode);
  PROPOGATE_OPTION(VerifyBitcode);
  PROPOGATE_OPTION(LoadRelocSectionPointers);

  recompiler_options.temp_dir = temporary_dir();
  recompiler_options.Output = sysroot;

  analyzer_options_t analyzer_options = recompiler_options.to_analyzer_options();

  disas_t disas;
  SafeLLVMContext SafeContext;

  tcg_helpers_t helpers(tcg, SafeContext, analyzer_options);

  analyzer_t analyzer(analyzer_options,
                      SafeContext,
                      helpers,
                      jv_file, jv, inflight, done);

  recompiler_t recompiler(jv,
                          recompiler_options,
                          tcg,
                          helpers,
                          disas,
                          locator());

  invalidated_t invalidated;
#endif

  bool FirstTime = true;
  bool LaunchedLLVM = false;
  while (!this->interrupted.load(std::memory_order_relaxed)) {
    pid_t pid;

    BOOST_SCOPE_DEFER [&] {
      FirstTime = false;
    };

    if (unlikely(FirstTime)) {
      if (opts.ForceRecompile)
        goto skip_run;
    }

    {
      fs::path chrooted_path(sysroot);
      chrooted_path /= jv.Binaries.at(0).path_str();

      if (!fs::exists(chrooted_path)) {
        HumanOut() << llvm::formatv(
            "{0} does not exist; recompiling...\n", chrooted_path.c_str()).str();
        goto skip_run;
      }
    }

#ifndef JOVE_NO_BACKEND
    {
      analyzer.state.clear(); /* FIXME */

      inflight.clear();
      done.store(0, std::memory_order_relaxed);

      analyzer.examine_blocks();
      oneapi::tbb::parallel_invoke(
          [&analyzer](void) -> void { analyzer.examine_callers(); },
          [&analyzer](void) -> void { analyzer.identify_ABIs(); });
      analyzer.identify_Sjs();
      analyzer.refine_analyses();
    }
#endif

    //
    // run
    //
run:
    {
      pid = RunTool(
          "run",
          [&](auto Arg) {
            Arg("--loopfd");
            Arg(std::to_string(run.mm_fd->get()));

            if (sudo && ::getgid() > 0 && !opts.RunAsRoot) {
              Arg("-g");
              Arg(std::to_string(::getgid()));
            }

            if (sudo && ::getuid() > 0 && !opts.RunAsRoot) {
              Arg("-u");
              Arg(std::to_string(::getuid()));
            }

            Arg("--sysroot");
            Arg(sysroot);

            if (!opts.Stdout.empty()) {
              Arg("--stdout");
              Arg(opts.Stdout);
            }

            if (!opts.Stderr.empty()) {
              Arg("--stderr");
              Arg(opts.Stderr);
            }

            if (!opts.HumanOutput.empty()) {
              Arg("--human-output");
              Arg(opts.HumanOutput);
            }

            if (!opts.ForeignLibs)
              Arg("--x=0");

            if (opts.NoChroot || opts.ForeignLibs)
              Arg("--no-chroot");

            if (!opts.Symbolize)
              Arg("--symbolize=0");

            if (opts.LoadRelocSectionPointers)
              Arg("--load-reloc-section-pointers");

            if (opts.NoChroot && !opts.ForeignLibs)
              Arg("--dangerous-sleep1=" + std::to_string(opts.DangerousSleep1));

            if (opts.NoChroot && !opts.ForeignLibs)
              Arg("--dangerous-sleep2=" + std::to_string(opts.DangerousSleep2));

            if (!opts.ChangeDirectory.empty()) {
              Arg("--cd");
              Arg(opts.ChangeDirectory);
            }

            if (!opts.EnvFromFile.empty()) {
              Arg("--env-from-file");
              Arg(opts.EnvFromFile);
            }

            if (!opts.ArgsFromFile.empty()) {
              Arg("--args-from-file");
              Arg(opts.ArgsFromFile);
            }

            if (!opts.BindMountDirs.empty()) {
              std::string bind_arg = "--bind=";

              for (const std::string &Dir : opts.BindMountDirs) {
                bind_arg.append(Dir);
                bind_arg.push_back(',');
              }
              bind_arg.resize(bind_arg.size() - 1); /* remove extra comma */

              Arg(bind_arg);
            }

            if (!opts.Envs.empty()) {
              std::string env_arg;

              for (std::string &s : opts.Envs) {
                env_arg.append(s);
                env_arg.push_back(',');
              }
              env_arg.resize(env_arg.size() - 1);

              Arg("--env");
              Arg(env_arg);
            }

            if (unsigned Sec = opts.Sleep) {
              Arg("--sleep");
              Arg(std::to_string(Sec));
            }

            if (!opts.WineStderr.empty()) {
              Arg("--wine-stderr");
              Arg(opts.WineStderr);
            }

            //
            // program + args
            // FIXME locator
            if (opts.Gdb) {
              Arg("/usr/bin/gdb");
              Arg("--args");
              Arg(sysroot + "/" + opts.Prog);
            } else if (opts.Gdbs) {
              Arg("/usr/bin/gdbserver");
              Arg("--multi");
              Arg("*:2345");
              return;
            } else if (opts.WineDdb) {
              Arg("/usr/bin/winedbg");
              Arg("--gdb");
              if (WillChroot)
                Arg(opts.Prog);
              else
                Arg(sysroot + "/" + opts.Prog);
            } else {
              Arg(opts.Prog);
            }
            for (std::string &s : opts.Args)
              Arg(s);
          },
          [&](auto Env) {
            InitWithEnviron(Env);

            Env("JVPATH=" + path_to_jv());
            Env("JOVEDIR=" + jove_dir());
          },
          std::string(), std::string(),
          Tool::RunToolExtraArgs(sudo, opts.PreserveEnvironment, sudo ? false : true));

      {
        const int ret = WaitForProcessToExit(pid);
        const char ch = run.mapping->get_recovered();

        if ((ch != 'b' &&
             ch != 'B' &&
             ch != 'f' &&
             ch != 'F' &&
             ch != 'O' &&
             ch != 'a' &&
             ch != 'r') || opts.JustRun)
          return ret;
      }
    }

    if (run.mapping->get_child_pid() != 0)
      WithColor::warning() << "jove run should have reset the child pid\n";

#ifndef JOVE_NO_BACKEND
    if (opts.DaemonizeLLVM) {
      if (opts.ForceRecompile)
        PossiblyReexec(invalidated);
      else
        PossiblyReexec(invalidated, true);
    }
#endif

    if (unlikely(opts.JustOnce && opts.ForceRecompile))
      return 0;

skip_run:
    if (!opts.Connect.empty()) { /* remote */
      //
      // connect to jove-server
      //
      scoped_fd remote_fd(::socket(AF_INET, SOCK_STREAM, 0));
      if (!remote_fd) {
        int err = errno;
        HumanOut() << llvm::formatv("socket failed: {0}\n", strerror(err)).str();
        return 1;
      }

      std::string addr_str;

      unsigned port = 0;
      {
        auto colon_idx = opts.Connect.find(':');
        assert(colon_idx != std::string::npos);
        std::string port_s = opts.Connect.substr(colon_idx + 1, std::string::npos);
        if (IsVerbose())
          HumanOut() << llvm::formatv("parsed port as {0}\n", port_s).str();
        port = atoi(port_s.c_str());

        addr_str = opts.Connect.substr(0, colon_idx);
      }

      struct sockaddr_in server_addr;

      server_addr.sin_family = AF_INET;
      server_addr.sin_port = htons(port);
      server_addr.sin_addr.s_addr = inet_addr(addr_str.c_str());

      int connect_ret;
      if (IsVerbose())
        HumanOut() << llvm::formatv("connecting to remote {0}...\n", opts.Connect).str();
      connect_ret =
          sys::retry_eintr(::connect, remote_fd.get(),
                           reinterpret_cast<struct sockaddr *>(&server_addr),
                           sizeof(sockaddr_in));
      if (connect_ret < 0 && errno != EINPROGRESS) {
        int err = errno;
        HumanOut() << llvm::formatv("connect failed: {0}\n", strerror(err)).str();
        return 1;
      }

      const char our_endianness =
          __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? 'b' : 'l';

      //
      // send magic bytes
      //
      {
        char magic[5] = {'J', 'O', 'V', 'E', our_endianness};

        ssize_t ret = robust::write(remote_fd.get(), &magic[0], sizeof(magic));

        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to send magic bytes: {0}\n", strerror(-ret)).str();
          return 1;
        }
      }

      //
      // receive magic bytes
      //
      const char other_endianness = ({
        char magic[5];
        ssize_t ret = robust::read(remote_fd.get(), &magic[0], sizeof(magic));
        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to receive magic bytes: {0}\n", strerror(-ret)).str();
          return 1;
        }

        if (magic[0] != 'J' ||
            magic[1] != 'O' ||
            magic[2] != 'V' ||
            magic[3] != 'E' ||
           (magic[4] != 'b' && magic[4] != 'l')) {
          WithColor::error() << "invalid magic bytes\n";
          return 1;
        }
        magic[4];
      });

      const bool text = opts.ForceText || (our_endianness != other_endianness);
      if (IsVerbose())
        WithColor::note() << llvm::formatv("serializing to {0}\n",
                                           text ? "text" : "binary");

      //
      // send header
      //
      {
        std::bitset<16> headerBits;

        headerBits.set(0, opts.DFSan);
        headerBits.set(1, opts.ForeignLibs);
        headerBits.set(2, opts.Trace);
        headerBits.set(3, opts.Optimize);
        headerBits.set(4, opts.SkipCopyRelocHack);
        headerBits.set(5, opts.DebugSjlj);
        headerBits.set(6, opts.ABICalls);
        headerBits.set(7, opts.RuntimeMT);
        headerBits.set(8, opts.CallStack);
        headerBits.set(9, opts.LayOutSections);
        headerBits.set(10, IsToolMT);
        headerBits.set(11, IsToolMinSize);
        headerBits.set(12, opts.SoftfpuBitcode);
        headerBits.set(13, opts.VerifyBitcode);
        headerBits.set(14, opts.ForceText);

        uint16_t header = headerBits.to_ullong();

        ssize_t ret = robust::write(remote_fd.get(), &header, sizeof(header));

        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to send header to remote: {0}\n", strerror(-ret)).str();

          return 1;
        }
      }

      //
      // --pinned-globals XXX
      //
      {
        uint8_t NPinnedGlobals = opts.PinnedGlobals.size();

        ssize_t ret = robust::write(remote_fd.get(), &NPinnedGlobals, sizeof(NPinnedGlobals));

        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to send NPinnedGlobals to remote: {0}\n",
              strerror(-ret)).str();

          return 1;
        }

        for (const std::string &PinnedGlobalStr : opts.PinnedGlobals) {
          uint8_t PinnedGlobalStrLen = PinnedGlobalStr.size();

          if (robust::write(remote_fd.get(), &PinnedGlobalStrLen, sizeof(PinnedGlobalStrLen)) < 0) {
            HumanOut() << "failed to send PinnedGlobalStr to remote: {0}\n";
            return 0;
          }

          if (robust::write(remote_fd.get(), PinnedGlobalStr.c_str(), PinnedGlobalStr.size()) < 0) {
            HumanOut() << "failed to send PinnedGlobalStr\n";
            return 0;
          }
        }
      }

      std::string tmpjv_path = temporary_dir() + "/serialized.jv";

      //
      // send the jv
      //
      {
        if (IsVerbose())
          HumanOut() << "serializing...\n";

        HumanOut() << llvm::formatv("jv.Binaries.size()={0}\n", jv.Binaries.size()).str();

        SerializeJVToFile(jv, jv_file, tmpjv_path.c_str(), text);

        if (IsVerbose())
          HumanOut() << "serialized.\n";

        if (IsVerbose())
          HumanOut() << llvm::formatv("sending {0}...\n", tmpjv_path.c_str()).str();

        ssize_t ret = robust::sendfile_with_size(remote_fd.get(), tmpjv_path.c_str());

        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to send jv: {0}\n", strerror(-ret)).str();

          return 1;
        }

        if (IsVerbose())
          HumanOut() << llvm::formatv("sent {0}.\n", tmpjv_path.c_str()).str();
      }

      //
      // ... the remote analyzes and recompiles and sends us a new jv
      //
      {
        if (IsVerbose())
          HumanOut() << llvm::formatv("receiving {0}...\n", tmpjv_path.c_str()).str();

        ssize_t ret = robust::receive_file_with_size(remote_fd.get(), tmpjv_path.c_str(), 0666);
        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to receive jv from remote: {0}\n",
              strerror(-ret)).str();
          return 1;
        }

        if (IsVerbose())
          HumanOut() << llvm::formatv("received {0}.\n", tmpjv_path.c_str()).str();

        if (IsVerbose())
          HumanOut() << "unserializing...\n";

        // XXX is this really necessary for all cases?
        UnserializeJVFromFile(jv, jv_file, tmpjv_path.c_str(), text);

        if (IsVerbose())
          HumanOut() << "unserialized.\n";

        HumanOut() << llvm::formatv(" jv.Binaries.size()={0}\n", jv.Binaries.size()).str();
      }

      for (const binary_t &binary : jv.Binaries) {
        if (binary.IsVDSO)
          continue;
        if (binary.IsDynamicLinker)
          continue;
        if (!binary.is_file())
          continue;

        fs::path chrooted_path(fs::path(sysroot) / binary.path_str());

        fs::create_directories(chrooted_path.parent_path());

        std::string new_chrooted_path = chrooted_path.string() + ".new";

        if (IsVerbose())
          HumanOut() << llvm::formatv("receiving {0}\n", chrooted_path.c_str()).str();

        ssize_t ret = robust::receive_file_with_size(remote_fd.get(), new_chrooted_path.c_str(), 0777);
        if (ret < 0) {
          HumanOut()
              << llvm::formatv("failed to receive file {0} from remote: {1}\n",
                               chrooted_path.c_str(), strerror(-ret)).str();
          return 1;
        }

        if (::rename(new_chrooted_path.c_str(), chrooted_path.c_str()) < 0) {
          int err = errno;
          HumanOut() << llvm::formatv("rename of {0} to {1} failed: {2}\n",
                                      new_chrooted_path.c_str(),
                                      chrooted_path.c_str(),
                                      strerror(err)).str();
        }
      }

      // XXX duplicated code with jove-recompile
      if (opts.DFSan) {
        {
          fs::path dir = fs::path(sysroot) / "jove" / "BinaryBlockAddrTables";
          fs::remove_all(dir); /* wipe any old tables */
          fs::create_directories(dir);
        }

        {
          std::ofstream ofs((fs::path(sysroot) / "jove" / "BinaryPathsTable.txt").c_str());

          for (const binary_t &binary : jv.Binaries)
            ofs << binary.Name << '\n';
        }

        for (binary_index_t BIdx = 0; BIdx < jv.Binaries.size(); ++BIdx) {
          binary_t &binary = jv.Binaries.at(BIdx);
          auto &ICFG = binary.Analysis.ICFG;

          {
            std::ofstream ofs((fs::path(sysroot) / "jove" /
                               "BinaryBlockAddrTables" / std::to_string(BIdx))
                                  .c_str());

            for (basic_block_index_t BBIdx = 0; BBIdx < ICFG.num_vertices(); ++BBIdx) {
              bb_t bb = basic_block_of_index(BBIdx, ICFG);
              uint64_t Addr = ICFG[bb].Term.Addr; /* XXX */
              ofs.write(reinterpret_cast<char *>(&Addr), sizeof(Addr));
            }
          }
        }
      }

      //
      // XXX duplicated code with jove-recompile
      //

#if 0
      //
      // create symlink back to jv
      //
      if (fs::exists(fs::path(sysroot) / ".jv")) // delete any stale symlinks
        fs::remove(fs::path(sysroot) / ".jv");

      fs::create_symlink(fs::canonical(path_to_jv()), fs::path(sysroot) / ".jv");
#endif

      //
      // create basic directories (for chroot) XXX duplicated code from recompile
      //
      if (!opts.NoChroot) {
        fs::create_directories(fs::path(sysroot) / "proc");
        fs::create_directories(fs::path(sysroot) / "sys");
        fs::create_directories(fs::path(sysroot) / "dev");
        fs::create_directories(fs::path(sysroot) / "run");
        fs::create_directories(fs::path(sysroot) / "tmp");
        fs::create_directories(fs::path(sysroot) / "etc");
        fs::create_directories(fs::path(sysroot) / "mnt"); /* dfsan_log.pb */
        fs::create_directories(fs::path(sysroot) / "usr" / "bin");
        fs::create_directories(fs::path(sysroot) / "usr" / "lib");
        fs::create_directories(fs::path(sysroot) / "var" / "run");
        fs::create_directories(fs::path(sysroot) / "lib"); /* XXX */
      }

#if 0
      //
      // (1) copy jove runtime XXX duplicated code w/ jove-recompile
      //
      {
        fs::path chrooted_path =
            fs::path(Prefix) / "usr" / "lib" / "libjove_rt.so";

        fs::create_directories(chrooted_path.parent_path());
        fs::copy_file(locator().runtime(), chrooted_path,
                      fs::copy_options::overwrite_existing);

        //
        // /lib could just be a symlink to usr/lib, in which case we don't want
        // the following
        //
        if (!fs::equivalent(chrooted_path,
                            fs::path(Prefix) / "lib" / "libjove_rt.so")) {
          fs::create_directories(fs::path(Prefix) / "lib");

          try {
            // XXX some dynamic linkers only look in /lib
            fs::copy_file(locator().runtime(),
                          fs::path(Prefix) / "lib" / "libjove_rt.so",
                          fs::copy_options::overwrite_existing);
          } catch (...) {
            ;
          }
        }
      }
#else
      //
      // delete any pre-existing runtime libraries so that we can be sure that
      // the newest version is the one that the dynamic linker reads
      //
      const char *Prefix = opts.NoChroot ? "/" : sysroot.c_str();

      fs::remove(fs::path(Prefix) / "usr" / "lib" / "libjove_rt.so");
      fs::remove(fs::path(Prefix) / "lib" / "libjove_rt.so");

      //
      // get jove runtime from remote
      //
      if (IsCOFF) {
        fs::path rt_path =
            fs::path(fs::path(sysroot) / jv.Binaries.at(0).path_str())
                .parent_path() /
            "libjove_rt.dll";

        if (IsVerbose())
          HumanOut() << "receiving jove runtime\n";

        ssize_t ret =
            robust::receive_file_with_size(remote_fd.get(), rt_path.c_str(), 0777);
        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to receive runtime {0} from remote: {1}\n",
              rt_path.c_str(), strerror(-ret)).str();
          return 1;
        }
      } else
      {
        fs::path rt_path =
            fs::path(Prefix) / "usr" / "lib" / "libjove_rt.so";

        if (IsVerbose())
          HumanOut() << "receiving jove runtime\n";

        ssize_t ret =
            robust::receive_file_with_size(remote_fd.get(), rt_path.c_str(), 0777);
        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to receive runtime {0} from remote: {1}\n",
              rt_path.c_str(), strerror(-ret)).str();
          return 1;
        }

        //
        // /lib could just be a symlink to usr/lib, in which case we don't want
        // the following
        //
        if (!fs::equivalent(rt_path,
                            fs::path(Prefix) / "lib" / "libjove_rt.so")) {
          fs::create_directories(fs::path(Prefix) / "lib");

          try {
            // XXX some dynamic linkers only look in /lib
            fs::copy_file(rt_path,
                          fs::path(Prefix) / "lib" / "libjove_rt.so",
                          fs::copy_options::overwrite_existing);
          } catch (...) {
            ;
          }
        }
      }
#endif

      //
      // additional stuff for DFSan XXX taken from recompile
      //
      if (opts.DFSan) {
        fs::create_directories(fs::path(Prefix) / "jove");
        fs::create_directories(fs::path(Prefix) / "dfsan");

        {
          std::ofstream ofs(
              (fs::path(Prefix) / "jove" / "BinaryPathsTable.txt").c_str());

          for (const binary_t &binary : jv.Binaries)
            ofs << binary.Name << '\n';
        }

        fs::create_directories(fs::path(Prefix) / "jove" /
                               "BinaryBlockAddrTables");

        for (binary_index_t BIdx = 0; BIdx < jv.Binaries.size(); ++BIdx) {
          binary_t &binary = jv.Binaries.at(BIdx);
          auto &ICFG = binary.Analysis.ICFG;

          {
            std::ofstream ofs((fs::path(Prefix) / "jove" /
                               "BinaryBlockAddrTables" / std::to_string(BIdx))
                                  .c_str());

            for (basic_block_index_t BBIdx = 0; BBIdx < ICFG.num_vertices(); ++BBIdx) {
              bb_t bb = basic_block_of_index(BBIdx, ICFG);
              uint64_t Addr = ICFG[bb].Term.Addr; /* XXX */
              ofs.write(reinterpret_cast<char *>(&Addr), sizeof(Addr));
            }
          }
        }
      }

      //
      // get dfsan runtime from remote
      //
      if (opts.DFSan) {
        const char *dfsan_rt_filename = "libclang_rt.dfsan.jove-" TARGET_ARCH_NAME ".so";

        fs::remove(fs::path(Prefix) / "usr" / "lib" / dfsan_rt_filename);
        fs::remove(fs::path(Prefix) / "lib" / dfsan_rt_filename);

        fs::path dfsan_rt_path =
            fs::path(Prefix) / "usr" / "lib" / dfsan_rt_filename;

        if (IsVerbose())
          HumanOut() << "receiving jove dfsan runtime\n";

        ssize_t ret =
            robust::receive_file_with_size(remote_fd.get(), dfsan_rt_path.c_str(), 0777);
        if (ret < 0) {
          HumanOut() << llvm::formatv(
              "failed to receive runtime {0} from remote: {1}\n",
              dfsan_rt_path.c_str(), strerror(-ret)).str();
          return 1;
        }

        //
        // /lib could just be a symlink to usr/lib, in which case we don't want
        // the following
        //
        if (!fs::equivalent(dfsan_rt_path,
                            fs::path(Prefix) / "lib" / dfsan_rt_filename)) {
          try {
            // XXX some dynamic linkers only look in /lib
            fs::copy_file(dfsan_rt_path,
                          fs::path(Prefix) / "lib" / dfsan_rt_filename,
                          fs::copy_options::overwrite_existing);
          } catch (...) {
            ;
          }
        }
      }

      //
      // create symlinks as necessary
      //
      if (!opts.NoChroot) {
        for_each_binary(maybe_par_unseq, jv, [&](binary_t &b) {
          if (!b.is_file())
            return;

          auto Bin = B::Create(b.data());

          B::_elf(Bin.get(), [&](ELFO &O) {

          auto _soname = elf::soname(O);
          if (!_soname)
            return;

          const std::string &soname = *_soname;
          if (soname.empty())
            return;

          fs::path chrooted_path = fs::path(sysroot) / b.path_str();
          std::string binary_filename = fs::path(b.path_str()).filename().string();

          if (IsVeryVerbose())
            HumanOut() << llvm::formatv("{0}'s soname is {1}\n", b.path_str(), soname).str();

          if (binary_filename != soname) {
            fs::path dst = chrooted_path.parent_path() / soname;

            if (fs::exists(dst))
              fs::remove(dst);

            fs::remove(dst);
            fs::create_symlink(binary_filename, dst);
          }

          });
        });
      }

      char ch = 'x';
      aassert(robust::write(remote_fd.get(), &ch, sizeof(ch)) == sizeof(ch));
    } else { /* local */
#ifdef JOVE_NO_BACKEND
      std::abort();
#else
      //
      // analyze
      //
#if 0
      rc = RunToolToExit("analyze",
        [&](auto Arg) {
          if (!opts.ForeignLibs)
            Arg("--x=0");

          Arg("--conservative=" + std::to_string(opts.Conservative));

          if (!opts.PinnedGlobals.empty()) {
            std::string pinned_globals_arg = "--pinned-globals=";

            for (const std::string &PinnedGlbStr : opts.PinnedGlobals) {
              pinned_globals_arg.append(PinnedGlbStr);
              pinned_globals_arg.push_back(',');
            }

            pinned_globals_arg.resize(pinned_globals_arg.size() - 1);

            Arg(pinned_globals_arg);
          }
        },
        [&](auto Env) {
          InitWithEnviron(Env);

          Env("JVPATH=" + path_to_jv());
          Env("JOVEDIR=" + jove_dir());
        });
#else
      analyzer.state.clear(); /* FIXME */

      inflight.clear();
      done.store(0, std::memory_order_relaxed);

      analyzer.examine_blocks();
      oneapi::tbb::parallel_invoke(
          [&analyzer](void) -> void { analyzer.examine_callers(); },
          [&analyzer](void) -> void { analyzer.identify_ABIs(); });
      analyzer.identify_Sjs();
      analyzer.refine_analyses();

      if (LaunchedLLVM && opts.DaemonizeLLVM) {
        invalidated.resize(jv.Binaries.size());

        int rc = analyzer.analyze_blocks(tcg, invalidated);
        if (rc)
          return rc;

        rc = analyzer.analyze_functions(invalidated);
      } else {
        rc = (analyzer.analyze_blocks(tcg) || analyzer.analyze_functions());
      }
#endif

      if (rc) {
        HumanOut() << "jove analyze failed!\n";
        return rc;
      }

      //
      // recompile
      //
#if 0
      rc = RunToolToExit("recompile",
        [&](auto Arg) {
          Arg("-o");
          Arg(sysroot);

          if (!opts.UseLd.empty())
            Arg("--use-ld=" + opts.UseLd);

          if (opts.DFSan)
            Arg("--dfsan");

          if (opts.CallStack)
            Arg("--call-stack");

          if (opts.Optimize)
            Arg("--optimize");

          if (opts.Trace)
            Arg("--trace");

          if (opts.DebugSjlj)
            Arg("--debug-sjlj");

          if (!opts.ForeignLibs)
            Arg("--x=0");

          if (!opts.ABICalls)
            Arg("--abi-calls=0");

          if (opts.InlineHelpers)
            Arg("--inline-helpers");

          if (!opts.RuntimeMT)
            Arg("--rtmt=0");

          if (opts.BreakBeforeUnreachables)
            Arg("--break-before-unreachables");

          if (opts.LayOutSections)
            Arg("--lay-out-sections");

          if (opts.SoftfpuBitcode)
            Arg("--softfpu-bitcode");

          if (opts.VerifyBitcode)
            Arg("--verify-bitcode");

          if (opts.DumpPreOpt1)
            Arg("--dump-pre-opt1");

          if (opts.PlaceSectionBreakpoints)
            Arg("--place-section-breakpoints");

          if (!opts.PinnedGlobals.empty()) {
            std::string pinned_globals_arg = "--pinned-globals=";

            for (const std::string &PinnedGlbStr : opts.PinnedGlobals) {
              pinned_globals_arg.append(PinnedGlbStr);
              pinned_globals_arg.push_back(',');
            }

            pinned_globals_arg.resize(pinned_globals_arg.size() - 1);

            Arg(pinned_globals_arg);
          }
        },
        [&](auto Env) {
          InitWithEnviron(Env);

          Env("JVPATH=" + path_to_jv());
          Env("JOVEDIR=" + jove_dir());
        });
#else
      if (opts.DaemonizeLLVM) {
        rc = recompiler.go(invalidated);
        LaunchedLLVM = true;
      } else {
        rc = recompiler.go();
      }
      aassert(SetAutomaticReaping(false));
#endif

      if (rc) {
        HumanOut() << "jove recompile failed!\n";
        return rc;
      }

      //
      // undoubtedly, the next thing to do is run.
      //
      if (opts.DaemonizeLLVM && !FirstTime) {
        if (opts.ForceRecompile)
          ;                            /* will not */
        else
          PossiblyReexec(invalidated); /* will */
      }
#endif
    }

    if (unlikely(opts.JustOnce && !opts.ForceRecompile))
      return 0;
  }

  assert(this->interrupted.load(std::memory_order_relaxed));
  return 1;
}

int LoopTool::PossiblyReexec(const invalidated_t &invalidated,
                             bool ForceRecompile) {
  static const char *extra[] = {"-f"};

  if (opts.DaemonizeLLVM) {
    if (jv.Binaries.size() != SavedNumBinaries)
      aassert(this->reexec(extra));

    if (opts.DaemonizeLLVMThreshold > 0) {
      const uint64_t invalidated_functions_count =
          std::accumulate(invalidated.begin(),
                          invalidated.end(), 0u,
                          [&](uint64_t n, const auto &set) -> uint64_t { return n + set.size();
                          });
      if (IsVeryVerbose()) {
        WithColor::note() << llvm::formatv(
            "not reexec'ing: {0} function{1} were invalid.\n",
            invalidated_functions_count,
            invalidated_functions_count == 1 ? "" : "s");
      }

      if (invalidated_functions_count > opts.DaemonizeLLVMThreshold)
        aassert(this->reexec(extra));
    }
  }
  return 0;
}
}
