#define NO_JOVE_ASSERT
#include "tool.h"
#include "crypto.h"
#include "locator.h"
#include "sizes.h"
#include "reflink.h"
#include "ansi.h"
#include "tbb_hacks.h"
#include "except.h"
#include "crash.h"
#include "term.h"

#include <stdexcept>
#include <fstream>
#include <locale>

#include <boost/algorithm/string/predicate.hpp>
#include <boost/dll/runtime_symbol_info.hpp>
#include <boost/filesystem.hpp>
#include <boost/stacktrace.hpp>
#include <boost/stacktrace/this_thread.hpp>
#include <boost/scope/defer.hpp>

#include <llvm/Support/WithColor.h>
#include <llvm/Support/InitLLVM.h>
#include <llvm/Support/FormatVariadic.h>
#include <llvm/Support/raw_ostream.h>

#include <pwd.h>

namespace jove {

//
// AllTools must be constructed before any global instances of
// AutoRegisterTool, so tool.o should come first on the command-line when
// linking jove.
//
static boost::unordered::unordered_flat_map<std::string_view,
                                            jove::ToolCreationProc>
    AllTools;

void RegisterTool(const char *name, ToolCreationProc proc) {
  AllTools.emplace(name, proc);
}

[[maybe_unused]] void initialize_ctype_cache() {
  const auto &facet = std::use_facet<std::ctype<char>>(std::locale());

  for (unsigned i = 0; i < 256; ++i)
    facet.narrow(static_cast<char>(i), '\0');
}

}

using llvm::WithColor;

int main(int argc, char **argv) {
  const int saved_argc = argc;
  char **const saved_argv = argv;

#ifdef JOVE_TSAN
  jove::initialize_ctype_cache();
#endif

#if !defined(__mips64) && !defined(__mips__) /* ld.lld --wrap is broken on MIPS. FIXME */
  boost::stacktrace::this_thread::set_capture_stacktraces_at_throw(true);
  assert(boost::stacktrace::this_thread::get_capture_stacktraces_at_throw());
#endif

#ifndef JOVE_NO_TBB
  jove::tbb_hacks::disable();
#endif

  auto usage = [&](void) -> std::string {
    std::string res =
"jove multi-call binary."                  "\n"
                                           "\n"
"Usage: jove [tool [arguments]...]"        "\n"
"   or: tool [arguments]..."               "\n"
                                           "\n"
"Currently defined tools:"                 "\n"
"       ";

    for (const auto &x : jove::AllTools) {
      res.push_back(' ');
      res.append(x.first);
    }
    res.push_back('\n');

    return res;
  };

  if (argc < 1) {
    llvm::errs() << usage();
    return 1;
  }

  //
  // examine argv[0]
  //
  std::vector<char *> _argv;
  std::string name_str;
  const char *name = nullptr;

  auto select_tool =
      [&](const char *nm) -> std::optional<jove::ToolCreationProc> {
    auto it = jove::AllTools.find(nm);
    if (it != jove::AllTools.end()) {
      auto &x = *it;

      name_str = x.first;
      name = name_str.c_str();
      return x.second;
    }

    return std::nullopt;
  };

  auto MaybeToolCreationProc = select_tool(argv[0]);
  if (!MaybeToolCreationProc) {
    if (argc < 2) {
      WithColor::error() << llvm::formatv("unknown tool requested (\"{0}\")\n",
                                          argv[0]);

      llvm::errs() << usage();
      return 1;
    }
    MaybeToolCreationProc = select_tool(argv[1]);
    if (MaybeToolCreationProc) {
      //
      // shuffle argc/argv
      //
      _argv.reserve(argc);
      _argv.push_back(argv[1]);
      for (unsigned i = 2; i < argc; ++i)
        _argv.push_back(argv[i]);
      _argv.push_back(nullptr);

      argc = argc - 1;
      argv = _argv.data();
    } else {
      WithColor::error() << llvm::formatv(
          "unknown tool requested (\"{0}\") (\"{1}\")\n", argv[0], argv[1]);
      llvm::errs() << usage();
      return 1;
    }
  }

  assert(name);
  assert(MaybeToolCreationProc);

  int rc = EXIT_FAILURE;
  {
  std::string msg;

#ifndef JOVE_NO_TBB
  BOOST_SCOPE_DEFER [] {
#if 0
    jove::tbb_hacks::pre_fork();
#endif
    jove::tbb_hacks::disable();
  };
#endif

  //
  // select tool
  //
  llvm::cl::AddExtraVersionPrinter([](llvm::raw_ostream &OS) -> void {
    static const char *rev_tbl[][2] = {
#define VERS(NAME, REV) {NAME, REV},
#include "version.inc"
#undef VERS
    };

    for (unsigned i = 0; i < std::size(rev_tbl); ++i)
      OS << llvm::formatv("{0}\t{1}\n", rev_tbl[i][0], rev_tbl[i][1]);
  });
  const std::string Desc = (std::string("jove-") + name) + "\n";

  ::srand(time(NULL));
  ::setlocale(LC_ALL, "C");

#ifndef JOVE_NO_TBB
  jove::tbb_hacks::enable();
#endif

#ifndef NDEBUG
  //
  // In non-debug builds we want to catch any stray crashes by just looping
  // endlessly. Eventually, we will (hopefully) investigate.
  //
  jove::setup_crash_signal_handler();
#endif
  jove::setup_crash_handler();
  try {

  if (jove::handle_exceptions([&] {
        std::unique_ptr<jove::Tool> tool((*MaybeToolCreationProc)());
        tool->_name = name;
        tool->saved.argc = saved_argc;
        tool->saved.argv = saved_argv;

        llvm::cl::ParseCommandLineOptions(argc, argv, Desc);
        tool->UpdateVerbosity();

        if (tool->shouldBeSilent())
          tool->Silence();

        if (!tool->opt_OutputForHumans.empty())
          tool->OutputForHumansToFile(tool->opt_OutputForHumans.c_str());

        if (!tool->opt_ToolOutput.empty())
          tool->ToolOutputToFile(tool->opt_ToolOutput.c_str());

        jove::smartterm = tool->is_smart_terminal();

        rc = tool->Run();
      }, msg)) {
  //
  // if we get here, an exception occurred. something *might* be in an undefined
  // state. At this point, behave as though `execve("/usr/bin/false")` occurred.
  //
  if (msg.empty()) {
    jove::robust::write(STDERR_FILENO, "empty exception message",
                        sizeof("empty exception message"));
  } else {
    jove::robust::write(STDERR_FILENO, msg.c_str(), msg.size());
  }
  char nl = '\n';

  jove::robust::write(STDERR_FILENO, &nl, 1);

  char *const crashp = getenv("JOVE_SLEEP_ON_CRASH");
  if (crashp && crashp[0] == '1')
    for (;;) sleep(1);

  for (;;)
    _exit(1);

  __builtin_unreachable();
  }

  } catch (const jove::end_of_tool_exception &) {}

  return rc;
  }
}

namespace fs = boost::filesystem;

namespace jove {

Tool::Tool()
    : hfilep(stderr),
      tfilep(stderr),

      JoveCategory("Specific Options"),

      opt_Silent("silent",
                 llvm::cl::desc("Leave stdout/stderr undisturbed"),
                 llvm::cl::cat(JoveCategory)),

      opt_Verbose("verbose", llvm::cl::desc("Print debugging messages"),
                  llvm::cl::cat(JoveCategory)),

      opt_VerboseAlias("v", llvm::cl::desc("Alias for -verbose."),
                       llvm::cl::aliasopt(opt_Verbose),
                       llvm::cl::cat(JoveCategory)),

      opt_VeryVerbose("very-verbose",
                      llvm::cl::desc("Print debugging messages"),
                      llvm::cl::cat(JoveCategory)),

      opt_VeryVerboseAlias("vv", llvm::cl::desc("Alias for -verbose."),
                           llvm::cl::aliasopt(opt_VeryVerbose),
                           llvm::cl::cat(JoveCategory)),

      opt_TemporaryDir("temp-dir", llvm::cl::value_desc("directory"),
                       llvm::cl::cat(JoveCategory)),

      opt_NoDeleteTemporaryDir(
          "no-rm-temp-dir",
          llvm::cl::desc("Do not remove temporary directory on exit"),
          llvm::cl::cat(JoveCategory)),

      opt_DumbTerm("dumb-term",
                   llvm::cl::desc("Assume smart terminal does not exist"),
                   llvm::cl::cat(JoveCategory)),

      opt_OutputForHumans("human-output",
                          llvm::cl::desc("Print messages to the given file path"),
                          llvm::cl::cat(JoveCategory)),

      opt_ToolOutput("tool-output",
                     llvm::cl::desc("Write output for this tool to the given file path"),
                     llvm::cl::cat(JoveCategory))
{}

Tool::~Tool() {
  if (FILE* filep = this->hfilep) {
    if (filep != stderr &&
        filep != stdout)
      fclose(filep);
  }
  if (FILE* filep = this->tfilep) {
    if (filep != stderr &&
        filep != stdout)
      fclose(filep);
  }

  cleanup_temp_dir();
}

void Tool::UpdateVerbosity(void) {
  this->SetVerbosity(opt_Verbose, opt_VeryVerbose);
}

void Tool::OutputForHumansToFile(const char *path) {
  this->hfilepath = path;

  FILE *hfilep = fopen(path, "w");
  aassert(hfilep);
  this->hfilep = hfilep;
}

void Tool::ToolOutputToFile(const char *path) {
  FILE *tfilep = fopen(path, "w");
  aassert(tfilep);
  this->tfilep = tfilep;
}

[[noreturn]] void Tool::die(const std::string &reason) {
  throw std::runtime_error(reason);
}

void Tool::CURIOSITY(const std::string &message) {
  if (!IsVerbose())
    return;

  houts() << llvm::formatv(
      __ANSI_BOLD_YELLOW "CURIOSITY: {0}" __ANSI_NORMAL_COLOR "\n", message).str();
}

void Tool::warn(const char *file, int line) {
  houts() << llvm::formatv("WARNING @ {0}:{1}\n", file, line).str();
}

bool Tool::ShouldSleepOnCrash(void) const {
  const char *const s = std::getenv("JOVE_SLEEP_ON_CRASH");
  return s && s[0] == '1';
}

void Tool::print_command_environment(const char **envp) {
  for (const char **env = envp; *env; ++env) {
    const char *const e = *env;

    if (strncmp(e, "JVPATH=", sizeof("JVPATH=") - 1) != 0)
      continue;

    houts() << e << ' ';
    break;
  }
}

void Tool::print_command(const char **argv) {
  for (const char **argp = argv; *argp; ++argp) {
    houts() << *argp;

    if (*(argp + 1))
      houts() << ' ';
  }

  houts() << '\n';
}

void Tool::on_exec(process::before_exec_t before_exec, const char **argv, const char **envp) {
  if (IsVerbose()) {
    print_command_environment(envp);
    print_command(argv);
  }

  before_exec(argv, envp);
}

void Tool::on_exec_tool(process::before_exec_t before_exec, const char **argv, const char **envp) {
  if (IsVerbose()) {
    print_command_environment(envp);
    houts() << path_to_jove() << ' ';
    print_command(argv);
  }

  before_exec(argv, envp);
}

void Tool::persist_tool_options(std::function<void(const std::string &)> Arg) {
  if (opt_DumbTerm)
    Arg("--dumb-term");

  if (IsVeryVerbose())
    Arg("-vv");
  else if (IsVerbose())
    Arg("-v");

  if (opt_NoDeleteTemporaryDir)
    Arg("--no-rm-temp-dir");
}

std::string Tool::path_to_jove(void) {
  std::string jove_path = boost::dll::program_location().string();

  if (boost::algorithm::ends_with(jove_path, " (deleted)")) /* XXX */
    jove_path = jove_path.substr(0, jove_path.size() - sizeof(" (deleted)") + 1);

  if (!fs::exists(jove_path))
    throw std::runtime_error("could not locate jove executable");

  return jove_path;
}

std::string Tool::home_dir(void) {
  errno = 0;
  const char *homedir = getpwuid(getuid())->pw_dir;
  if (int err = errno)
    throw std::runtime_error(std::string("home_dir: getpwuid failed: ") +
                             strerror(err));

  assert(homedir);
  return homedir;
}

std::string Tool::jove_dir(void) {
  if (char *var = getenv("JOVEDIR"))
    return var;

  return home_dir() + "/.jove";
}

std::string Tool::jv_filename;
bool Tool::is_jv_cow_copy = false;

std::string JVTool<ToolKind::Dual>::initial_jv_filename;
bool JVTool<ToolKind::Dual>::is_initial_jv_cow_copy = false;

std::string Tool::get_path_to_jv(void) {
  if (char *var = getenv("JVPATH"))
    return var;

  return home_dir() + ("/.jv." TARGET_SHORT_NAME);
}

#if 0
std::string Tool::path_to_jv(const char *exe_path) {
  std::vector<uint8_t> exe_bytes;
  read_file_into_vector(exe_path, exe_bytes);

  return jove_dir() + "/" + crypto::hash(&exe_bytes[0], exe_bytes.size()) +
         ".jv";
}
#endif

std::string Tool::path_to_sysroot(const char *exe_path, bool ForeignLibs) {
  std::vector<uint8_t> exe_bytes;
  read_file_into_vector(exe_path, exe_bytes);

  std::string res = jove_dir() + "/" +
                    crypto::hash(&exe_bytes[0], exe_bytes.size()) + ".sysroot";
  if (ForeignLibs)
    res.append(".x");

  return res;
}

bool Tool::is_smart_terminal(int fd) const {
  if (opt_DumbTerm)
    return false;

  const char *const term = getenv("TERM");
  if (!term)
    return false;

  if (strcmp(term, "dumb") == 0)
    return false;

  return ::isatty(fd);
}

const std::string &Tool::temporary_dir(void) {
  std::lock_guard<std::mutex> lck(_temp_dir_mtx);

  auto &dir = _temp_dir;
  if (dir.empty()) {
    if (opt_TemporaryDir.empty())
      dir = "/tmp";
    else
      dir = opt_TemporaryDir;

    dir.append("/jove.");

    assert(_name);
    dir.append(_name);

    dir.append(".XXXXXX");

    if (!mkdtemp(&dir[0])) {
      int err = errno;
      throw std::runtime_error(std::string("Tool::temporary_dir: mkdtemp failed: ") +
                               strerror(err));
    }

    assert(!dir.empty());

    if (IsVerbose())
      houts() << llvm::formatv("created temporary directory at {0}\n", dir).str();
  }

  return dir;
}

void Tool::cleanup_temp_dir(void) {
  if (opt_NoDeleteTemporaryDir)
    return;

  if (!_temp_dir.empty() &&
      fs::exists(_temp_dir) &&
      fs::is_directory(_temp_dir)) {
    if (IsVerbose())
      houts() << llvm::formatv(
          "removing temporary directory at {0}{1}\n", _temp_dir,
          IsVeryVerbose() ? " (prevent by passing --no-rm-temp-dir)" : "").str();

    fs::remove_all(_temp_dir);
  }
}

int Tool::reexec(std::span<const char *> extra_tool_args) {
  if (IsVeryVerbose())
    houts() << "re-exec'ing...\n";

  std::vector<char *> argv;
  argv.reserve(saved.argc);

  char **p = saved.argv;
  if (*p) { /* "jove" */
    argv.push_back(*p++);
    if (*p) { /* loop */
      argv.push_back(*p++);

      for (const char *extra : extra_tool_args)
        argv.push_back(const_cast<char *>(extra));

      for (; *p; ++p)
        argv.push_back(*p);
      argv.push_back(nullptr);

      return ::execve("/proc/self/exe", &argv[0], ::environ);
    }
  }

  return -1;
}

struct invalid_size_exception {};

template <bool MT, bool MinSize>
std::optional<size_t> BaseJVTool<MT, MinSize>::jvSize(void) {
  if (char *var = getenv("JVSIZE")) {
    try {
      if (!var[0])
        throw invalid_size_exception();

      char *endptr = nullptr;

      errno = 0;
      size_t size = strtoull(var, &endptr, 0);
      if (!size || errno)
        throw invalid_size_exception();
      if (!endptr || endptr[0] == '\0')
        return size;

      size_t res;
      if ((strcmp(endptr, "G") == 0 && !__builtin_mul_overflow(size, GiB, &res)) ||
          (strcmp(endptr, "M") == 0 && !__builtin_mul_overflow(size, MiB, &res)))
        return res;

      throw invalid_size_exception();
    } catch (const invalid_size_exception &) {
      WithColor::error() << "invalid JVSIZE provided: falling back on default\n";
    }
  }

  return std::nullopt;
}

template <bool MT, bool MinSize>
size_t BaseJVTool<MT, MinSize>::jvCreationSize(void) {
  if (auto userProvidedSize = jvSize())
    return *userProvidedSize;
  return jvDefaultInitialSize();
}

template <bool MT, bool MinSize>
std::pair<std::string, bool> BaseJVTool<MT, MinSize>::cow_copy_if_possible(
    const std::string &the_jv_filename) {
  int err;
  scoped_fd src_fd(({
    int res = ::open(the_jv_filename.c_str(), O_RDONLY);
    err = errno;
    res;
  }));
  if (!src_fd)
    throw std::runtime_error("failed to open \"" + the_jv_filename + "\" (" +
                             strerror(err) + '\"');

  std::string cow_filename(the_jv_filename + ".copy.XXXXXX");

  int fd_ = mkstemp(&cow_filename[0]);
  if (fd_ < 0)
    return std::make_pair(the_jv_filename, false); /* we failed to make a CoW copy :( */

  scoped_fd dst_fd(fd_);
  assert(dst_fd);

  if (cp_reflink(src_fd.get(), dst_fd.get()) < 0) {
    WithColor::warning() << "filesystem does not support reflink copy!! XFS or "
                            "btrfs is recommended.\n";
    return std::make_pair(the_jv_filename, false);
  }

  is_jv_cow_copy = true;
  return std::make_pair(cow_filename, true);
}

template struct BaseJVTool<>;

}
