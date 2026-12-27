#pragma once
#include "tool.h"
#include "fd.h"
#include "B.h"
#include "ptrace.h"
#include "tcg.h"
#include "kernel.h"
#include "procmap_query.h"
#include "emulate.h"
#include "linkmap.h"
#include "align.h"

#include <llvm/DebugInfo/DWARF/DWARFContext.h>
#include <llvm/DebugInfo/DWARF/DWARFCompileUnit.h>

#include <boost/container/flat_set.hpp>
#include <boost/interprocess/anonymous_shared_memory.hpp>
#include <boost/interprocess/managed_external_buffer.hpp>

struct ring_buffer;

namespace llvm {
class MCInst;
}

namespace jove {

namespace cl = llvm::cl;

struct disas_t;
struct symbolizer_t;
struct ptrace_emulator_t;
struct trapped_t;

using indirect_branch_t = trapped_t;
using return_t          = trapped_t;
using breakpoint_t      = trapped_t;


struct child_syscall_state_t {
  unsigned no = ~0u;
  unsigned dir : 1;

  union {
    struct {
      uint64_t args[6];
      uint64_t pc;
    } _64;

    struct {
      uint32_t args[6];
      uint32_t pc;
    } _32;
  };

  child_syscall_state_t() : dir(0) {}
};

struct proc_map_t {
  uint64_t beg = ~0ul;
  uint64_t end = ~0ul;
  uint64_t off = ~0ul;

  bool r, w, x; /* unix permissions */
  bool p;       /* private memory? (i.e. not shared) */

  std::string nm;

  bool operator==(const proc_map_t &pm) const {
    return beg == pm.beg && end == pm.end;
  }

  bool operator<(const proc_map_t &pm) const { return beg < pm.beg; }
};

enum PTraceStop {
  Unknown,
  Event,
  Group,
  SignalDelivery,
  SyscallEnter,
  SyscallExit
};

struct BootstrapTool : public JVTool<ToolKind::Dual> {
  struct Cmdline {
    cl::opt<std::string> Prog;
    cl::list<std::string> Args;
    cl::list<std::string> Envs;
    cl::opt<bool> Quiet;
    cl::alias QuietAlias;
    cl::opt<bool> BpfBreakpoints;
    cl::alias BpfBreakpointsAlias;
    cl::opt<bool> RtldDbgBrk;
    cl::opt<bool> PrintPtraceEvents;
    cl::alias PrintPtraceEventsAlias;
    cl::opt<bool> Syscalls;
    cl::opt<bool> PrintSyscalls;
    cl::alias SyscallsAlias;
    cl::opt<bool> Signals;
    cl::opt<bool> PrintLinkMap;
    cl::alias PrintLinkMapAlias;
    cl::opt<unsigned> PID;
    cl::alias PIDAlias;
    cl::opt<bool> Fast;
    cl::alias FastAlias;
    cl::opt<bool> Longjmps;
    cl::opt<std::string> ShowMe;
    cl::opt<std::string> ShowMeOnExec;
    cl::list<unsigned> NoShow;
    cl::opt<bool> Symbolize;
    cl::opt<bool> Addr2Line;
    cl::opt<std::string> Group;
    cl::alias GroupAlias;
    cl::opt<std::string> User;
    cl::alias UserAlias;
    cl::list<std::string> SkipBins;
    cl::opt<bool> TrapDirectCalls;
    cl::alias TrapDirectCallsAlias;
    cl::opt<bool> EffectiveDebugInfo;

    Cmdline(llvm::cl::OptionCategory &JoveCategory)
        : Prog(cl::Positional, cl::desc("prog"), cl::Required,
               cl::value_desc("filename"), cl::cat(JoveCategory)),

          Args("args", cl::CommaSeparated, cl::ConsumeAfter,
               cl::desc("<program arguments>..."), cl::cat(JoveCategory)),

          Envs("env", cl::CommaSeparated,
               cl::value_desc("KEY_1=VALUE_1,KEY_2=VALUE_2,...,KEY_n=VALUE_n"),
               cl::desc("Extra environment variables"), cl::cat(JoveCategory)),

          Quiet("quiet", cl::desc("Suppress non-error messages"),
                cl::cat(JoveCategory), cl::init(false)),

          QuietAlias("q", cl::desc("Alias for -quiet."), cl::aliasopt(Quiet),
                     cl::cat(JoveCategory)),

          RtldDbgBrk("rtld-dbg-brk", cl::desc("look for r_debug::r_brk"),
                     cl::cat(JoveCategory)),

          BpfBreakpoints("bpf-breakpoints", cl::desc("look for r_debug::r_brk"),
                         cl::cat(JoveCategory)),

          BpfBreakpointsAlias("bpfbrk", cl::desc("Alias for -bpf-breakpoints."),
                              cl::aliasopt(BpfBreakpoints),
                              cl::cat(JoveCategory)),

          PrintPtraceEvents("events",
                            cl::desc("Print PTRACE events when they occur"),
                            cl::cat(JoveCategory)),

          PrintPtraceEventsAlias("e", cl::desc("Alias for -events."),
                                 cl::aliasopt(PrintPtraceEvents),
                                 cl::cat(JoveCategory)),

          Addr2Line("addr2line", cl::desc("Run addr2line to symbolize"),
                    cl::cat(JoveCategory)),

          Syscalls("syscalls", cl::desc("Always trace system calls"),
                   cl::cat(JoveCategory)),

          SyscallsAlias("s", cl::desc("Alias for -syscalls."),
                        cl::aliasopt(Syscalls), cl::cat(JoveCategory)),

          PrintSyscalls("print-syscalls", cl::desc("Always print system calls"),
                        cl::cat(JoveCategory)),

          Signals("signals", cl::desc("Print when delivering signals"),
                  cl::cat(JoveCategory)),

          PrintLinkMap("print-link-map", cl::desc("Always scan link map"),
                       cl::cat(JoveCategory)),

          PrintLinkMapAlias("l", cl::desc("Alias for -print-link-map."),
                            cl::aliasopt(PrintLinkMap), cl::cat(JoveCategory)),

          PID("attach", cl::desc("attach to existing process PID"),
              cl::cat(JoveCategory), cl::init(0)),

          PIDAlias("p", cl::desc("Alias for -attach."), cl::aliasopt(PID),
                   cl::cat(JoveCategory)),

          Fast("fast", cl::desc("\"Fast\" mode"), cl::cat(JoveCategory)),

          FastAlias("f", cl::desc("Alias for -fast."), cl::aliasopt(Fast),
                    cl::cat(JoveCategory)),

          Longjmps("longjmps", cl::desc("Print when longjmp happens"),
                   cl::cat(JoveCategory)),

          ShowMe("show",
                 cl::desc("Control whether to print when code is recovered"),
                 cl::value_desc("(n)ever|(a)lways|(s)ometimes"), cl::init("s"),
                 cl::cat(JoveCategory)),

          ShowMeOnExec("show-me-exec",
                       cl::desc("Control whether to print when code is "
                                "recovered, following at least a single exec "
                                "(after the initial one)."),
                       cl::value_desc("(n)ever|(a)lways|(s)ometimes"),
                       cl::init(""), cl::cat(JoveCategory)),

          NoShow("no-show",
                 cl::desc("Specify a subset of binaries to never show code "
                          "recovered in"),
                 cl::value_desc("idx_0,idx_1,...,idx_n"), cl::CommaSeparated,
                 cl::cat(JoveCategory)),

          Symbolize("symbolize", cl::desc("Whether to run addr2line"),
                    cl::cat(JoveCategory)),

          Group("group", cl::desc("Run as given group"), cl::cat(JoveCategory)),

          GroupAlias("g", cl::desc("Alias for --group"), cl::aliasopt(Group),
                     cl::cat(JoveCategory)),

          User("user", cl::desc("Run as given user"), cl::cat(JoveCategory)),

          UserAlias("u", cl::desc("Alias for --user"), cl::aliasopt(User),
                    cl::cat(JoveCategory)),

          SkipBins("skip-binaries", cl::CommaSeparated, cl::value_desc("name"),
                   cl::cat(JoveCategory)),

          TrapDirectCalls("direct-calls", cl::desc("Trap direct calls"),
                          cl::cat(JoveCategory)),

          TrapDirectCallsAlias("dc", cl::desc("Alias for --direct-calls."),
                               cl::aliasopt(TrapDirectCalls),
                               cl::cat(JoveCategory)),

          EffectiveDebugInfo("effective-debug-info",
                             cl::desc("Trap direct calls"),
                             cl::cat(JoveCategory)) {}
  } opts;

  template <typename Key, typename Value>
  using unordered_map = boost::unordered::unordered_flat_map<Key, Value>;

  template <typename Key, typename Value>
  using unordered_stable_map = boost::unordered::unordered_node_map<Key, Value>;

  template <typename T>
  using unordered_set = boost::unordered::unordered_flat_set<T>;

  struct section_extra_t {
    bool Loaded = false;
  };

  struct common_binary_state_t {
    BootstrapTool &tool;

    B::cached::type<section_extra_t> cb;
    taddr_t LoadAddr = std::numeric_limits<taddr_t>::max();
    std::atomic<unsigned> NumSectionsLoaded = 0;

    B::addr_pair bounds;

    const B::unique_ptr &Bin(void) const { return this->cb.first; }
    B::unique_ptr &Bin(void) { return cb.first; }

    const B::sections_t<section_extra_t> &sections(void) const { return cb.second; }
    B::sections_t<section_extra_t> &sections(void) { return cb.second; }

    common_binary_state_t(const auto &b, BootstrapTool &tool) : tool(tool) {
      cb.first = B::Create(b.data());
      B::_coff(cb.first.get(), [&](COFFO &O) { coff::sections(O, cb.second.svec); });
      B::_elf(cb.first.get(),  [&](ELFO &O)  { elf::segments(O, cb.second.svec); });
      B::cached::from_svec(cb.second, cb.second.svec);

      bounds = B::cached::bounds_of_binary(cb);
    }

    bool HasLoadAddr(void) const {
      return this->LoadAddr != std::numeric_limits<taddr_t>::max();
    }
    bool Loaded(void) const {
      return this->HasLoadAddr() &&
             this->NumSectionsLoaded.load(std::memory_order_relaxed) == this->sections().amap.size();
    }

    void ResetLoadAddr(void) {
      this->LoadAddr = std::numeric_limits<taddr_t>::max();
    }
    void Reset(void) {
      this->ResetLoadAddr();
      this->NumSectionsLoaded.store(0, std::memory_order_relaxed);
      for (auto &section : this->sections().svec)
        section.extra.Loaded = false;
    }
  };

  struct consumer_binary_state_t : public common_binary_state_t {
    consumer_binary_state_t(const auto &b, BootstrapTool &tool)
        : common_binary_state_t(b, tool) {}
  };

  struct binary_state_t : public common_binary_state_t {
    bool Skip = false;

    struct {
      elf::DynRegionInfo DynamicTable;
      llvm::StringRef DynamicStringTable;
      const Elf_Shdr *SymbolVersionSection;
      std::vector<elf::VersionMapEntry> VersionMap;
      std::optional<elf::DynRegionInfo> OptionalDynSymRegion;

      elf::DynRegionInfo DynRelRegion;
      elf::DynRegionInfo DynRelaRegion;
      elf::DynRegionInfo DynRelrRegion;
      elf::DynRegionInfo DynPLTRelRegion;

      std::unique_ptr<llvm::DWARFContext> upDwarfCtx;

      std::optional<std::string> MaybeSOName;
    } _elf;

    binary_state_t(const binary_t &b, BootstrapTool &tool)
        : common_binary_state_t(b, tool) {
      //
      // for the purposes of mapping addresses to file offsets, the segments
      // provide a quicker determination (but ignoring the sections can lead to
      // less-meaningful resolution of debug information).
      //
      const bool segments = true; /* FIXME */

      B::_elf(Bin().get(), [&](ELFO &Obj) {
      elf::loadDynamicTable(Obj, _elf.DynamicTable);

      _elf.OptionalDynSymRegion =
          loadDynamicSymbols(Obj,
                             _elf.DynamicTable,
                             _elf.DynamicStringTable,
                             _elf.SymbolVersionSection,
                             _elf.VersionMap);

      loadDynamicRelocations(Obj,
                             _elf.DynamicTable,
                             _elf.DynRelRegion,
                             _elf.DynRelaRegion,
                             _elf.DynRelrRegion,
                             _elf.DynPLTRelRegion);

      bool Result = true;
      auto NoOpErrorHandler = [&](llvm::Error E) {
        Result = false;
        llvm::consumeError(std::move(E));
      };

      _elf.upDwarfCtx = llvm::DWARFContext::create(
          Obj, llvm::DWARFContext::ProcessDebugRelocations::Ignore, nullptr, "",
          NoOpErrorHandler, NoOpErrorHandler);
#if 0
        DwarfCtx.setParseCUTUIndexManually(true);
#endif
      _elf.MaybeSOName = elf::soname(Obj);
      });
    }
  };

  struct basic_block_state_t {
    taddr_t RepresentativeAddress = invalid_taddr;
    std::string desc;

    basic_block_state_t(const binary_t &b, bb_t bb, const binary_state_t &x) {
      B::_elf(x.Bin().get(), [&](ELFO &Obj) {
        const bbprop_t &bbprop = b.Analysis.ICFG[bb];

        const auto Addr = bbprop.Addr();
        const auto Size = bbprop.Size;
        const auto End = Addr + Size;
        const auto TermType = bbprop.Term.Type;
        const auto TermAddr = bbprop.Term.Addr;

        this->RepresentativeAddress = Addr;

        if (!x.tool.opts.EffectiveDebugInfo)
          return;

        switch (TermType) {
        case TERMINATOR::INDIRECT_JUMP:
          if (IsDefinitelyTailCall(b.Analysis.ICFG, bb)) {
            this->RepresentativeAddress = TermAddr;
            return;
          }
          break;

        case TERMINATOR::CALL:
        case TERMINATOR::INDIRECT_CALL:
          this->RepresentativeAddress = TermAddr;
          return;
        }

#if 0
        if (b.Analysis.IsFunctionEntrypoint(bb))
          return;
#endif

        //
        // using heuristics, determine the program counter in this block which
        // is optimal (criteria being, "meaningful")
        //
        llvm::DWARFContext &DwarfCtx = *x._elf.upDwarfCtx;
        auto *const CU = DwarfCtx.getCompileUnitForAddress(Addr);
        if (!CU)
          return;

        auto *const LT = DwarfCtx.getLineTableForUnit(CU);
        if (!LT)
          return;

        llvm::object::SectionedAddress TheSectionedAddress;

        const auto &svec = x.cb.second.svec;
        const auto &amap = x.cb.second.amap;
        auto ait = intvl_map_find(amap, Addr);
        if (ait == amap.end()) {
          TheSectionedAddress = {Addr,
                                 llvm::object::SectionedAddress::UndefSection};
        } else {
          const unsigned idx = (*ait).second;
          auto &section = svec[idx];
          TheSectionedAddress = {Addr - section.addr(), idx};
        }

        std::vector<uint32_t> Indices;
        if (!LT->lookupAddressRange(TheSectionedAddress, Size, Indices))
          return;

        auto RowVA = [&](const llvm::DWARFDebugLine::Row &Row) -> taddr_t {
          const auto &SA = Row.Address;
          if (SA.SectionIndex == llvm::object::SectionedAddress::UndefSection)
            return SA.Address;

          assert(SA.SectionIndex < svec.size());
          return svec[SA.SectionIndex].addr() + SA.Address;
        };

        std::stable_sort(Indices.begin(),
                         Indices.end(),
                         [&](uint32_t L, uint32_t R) {
                           return RowVA(LT->Rows[L]) < RowVA(LT->Rows[R]);
                         }); /* by address */

        auto InBlock = [&](const llvm::DWARFDebugLine::Row &Row) {
          const auto RowAddr = RowVA(Row);
          return !Row.EndSequence && Addr <= RowAddr && RowAddr < End;
        };

        std::optional<taddr_t> MaybeFirstStmt;
        std::optional<taddr_t> MaybeLastStmtBeforeTerm;
        std::optional<taddr_t> MaybeLastStmtBeforeEpilogue;
        std::optional<taddr_t> MaybeEntryBasicBlock;
        std::optional<taddr_t> MaybePrologueEnd;
        std::optional<taddr_t> MaybeEpilogueBegin;

        const auto EpilogueIt =
            std::find_if(Indices.begin(),
                         Indices.end(), [&](uint32_t Index) {
              const auto &Row = LT->Rows[Index];
              return Row.EpilogueBegin && InBlock(Row);
            });

        if (EpilogueIt != Indices.end())
          MaybeEpilogueBegin = RowVA(LT->Rows[*EpilogueIt]);

        for (uint32_t Index : Indices) {
          const auto &Row = LT->Rows[Index];
          if (!InBlock(Row))
            continue;

          const auto RowAddr = RowVA(Row);

          // A boundary marker can be useful even when Row.Line == 0.
          if (Row.PrologueEnd && !MaybePrologueEnd)
            MaybePrologueEnd = RowAddr;

          if (Row.Line == 0 || !LT->hasFileAtIndex(Row.File))
            continue;

          if (Row.BasicBlock && RowAddr == Addr)
            MaybeEntryBasicBlock = RowAddr;

          if (!Row.IsStmt)
            continue;

          if (!MaybeFirstStmt)
            MaybeFirstStmt = RowAddr;
          if (RowAddr <= TermAddr)
            MaybeLastStmtBeforeTerm = RowAddr;
          if (RowAddr < MaybeEpilogueBegin.value_or(End))
            MaybeLastStmtBeforeEpilogue = RowAddr;
        }

        //
        // The effective row at the terminator can precede the terminator,
        // or even precede this block's first instruction.
        //
        const auto terminator_has_line = [&] {
          const auto it = std::find_if(
              Indices.rbegin(),
              Indices.rend(), [&](uint32_t Index) {
                return RowVA(LT->Rows[Index]) <= TermAddr;
              });

          if (it == Indices.rend())
            return false;

          const auto &Row = LT->Rows[*it];

          return !Row.EndSequence &&
                 Row.Line != 0 &&
                 LT->hasFileAtIndex(Row.File);
        };

        auto TheRepresentativeAddress = [&](taddr_t TheAddr) -> void {
          assert(Addr <= TheAddr && TheAddr < End);
          assert(TheAddr - Addr < UINT32_MAX);
          this->RepresentativeAddress = TheAddr;
        };

        switch (TermType) {
        case TERMINATOR::INDIRECT_JUMP:
          assert(!IsDefinitelyTailCall(b.Analysis.ICFG, bb));
          [[fallthrough]];

        case TERMINATOR::CONDITIONAL_JUMP:
          if (terminator_has_line())
            TheRepresentativeAddress(TermAddr);
          else if (MaybeLastStmtBeforeTerm)
            TheRepresentativeAddress(*MaybeLastStmtBeforeTerm);
          else if (MaybePrologueEnd)
            TheRepresentativeAddress(*MaybePrologueEnd);
          else
            TheRepresentativeAddress(Addr);
          break;

        case TERMINATOR::RETURN:
          TheRepresentativeAddress(MaybeLastStmtBeforeEpilogue.value_or(Addr));
          break;

        case TERMINATOR::UNCONDITIONAL_JUMP:
        case TERMINATOR::UNREACHABLE:
        case TERMINATOR::NONE:
        case TERMINATOR::UNKNOWN:
          if (MaybePrologueEnd)
            TheRepresentativeAddress(*MaybePrologueEnd);
          else if (MaybeEntryBasicBlock)
            TheRepresentativeAddress(*MaybeEntryBasicBlock);
          else if (MaybeFirstStmt)
            TheRepresentativeAddress(*MaybeFirstStmt);
          else
            TheRepresentativeAddress(Addr);
          break;

        default:
          abort();
        }
      });
    };
  };

  const jv_base_t<false, IsToolMinSize> &initial_jv0;

  jv_state_t<consumer_binary_state_t, void, basic_block_state_t, false, IsToolMinSize,
             StateOpt::LazyInitialization,
             DefaultLvl1StateOpts,
             StateOpt::LazyInitialization>
      initial_state;

  jv_state_t<binary_state_t, void, basic_block_state_t, IsToolMT, IsToolMinSize,
             StateOpt::LazyInitialization | StateOpt::SubjectToChange,
             DefaultLvl1StateOpts,
             StateOpt::LazyInitialization | StateOpt::SubjectToChange | StateOpt::Spin>
      state;

  bool Engaged = false;

  const bool IsCOFF;
  const bool has_ProcMapQuery;

  std::string exe_path_;
  const char *exe_path;
  binary_index_t exe_BIdx = invalid_binary_index;

  unordered_map<pid_t, pid_t> forked;
  unordered_map<pid_t, std::pair<taddr_t, bool>> interrupted;

#if 0
  unordered_set<pid_t> ignore_sigchld;
  unordered_set<pid_t> ignore_sigstop;
  unordered_set<pid_t> exited;
#endif

  std::unique_ptr<ptrace_emulator_t> emulator;

  std::unique_ptr<tcg_t<>> tcg;
  std::unique_ptr<disas_t> disas;
  std::unique_ptr<symbolizer_t> symbolizer;
  std::unique_ptr<explorer_t<IsToolMT, IsToolMinSize>> E;

  typedef boost::container::flat_map<addr_intvl, unsigned, addr_intvl_cmp>
      pmm_t;

  struct SafeProcMapsMap_t : public ip_base_rw_accessible_nospin<IsToolMT> {
    std::vector<struct proc_map_t> Cached;
    pmm_t Map;
  } SafeProcMaps;

  unordered_set<binary_index_t> Loaded;
  bool AllLoaded(void) const { return Loaded.size() == jv.Binaries.size(); }

  struct SafeAddressSpace_t : public ip_base_rw_accessible_spin<IsToolMT> {
    address_space_t m;
  } SafeAddressSpace;

  struct {
    std::string path_to_debug_log;
  } _coff;

  static constexpr int ptrace_options =
      PTRACE_O_TRACESYSGOOD
//  | PTRACE_O_EXITKILL
    | PTRACE_O_TRACEEXIT
    | PTRACE_O_TRACEEXEC
    | PTRACE_O_TRACEFORK
    | PTRACE_O_TRACEVFORK
    | PTRACE_O_TRACECLONE
  ;

  std::atomic<pid_t> _child = 0; /* XXX */

  struct {
#if 0
    std::set<pid_t> set;
#endif
    unordered_map<pid_t, bool> is_target_map;
    unordered_map<pid_t, scoped_fd> mem_fdmap;
    unordered_map<pid_t, scoped_fd> maps_fdmap;
  } children;

#if 0
  boost::unordered::concurrent_flat_map<taddr_t, trapped_t> trapmap;
#else
  struct safe_trapmap_t : public ip_base_rw_accessible_spin<IsToolMT> {
    unordered_map<taddr_t, trapped_t> m;
  } safe_trapmap;
#endif

  struct {
    bool Found = false;

    taddr_t va = 0;
    taddr_t brk_pc = 0;
    int last_state = -1;

    void Reset(void) {
      Found = false;

      va = 0;
      brk_pc = 0;
      last_state = -1;
    }
  } _r_debug;

  unordered_map<pid_t, child_syscall_state_t> children_syscall_state_map;

  boost::unordered::unordered_flat_map<std::string_view, binary_index_t> soname_map;

  bool ShowMeN = false;
  bool ShowMeA = false;
  bool ShowMeS = false;


  struct SafeDoNotShow_t : public ip_base_rw_accessible_spin<IsToolMT> {
    boost::dynamic_bitset<unsigned long> x;
  } SafeDoNotShow;

  scoped_fd bpf_ringbuffer_fd;

  struct {
    std::atomic<unsigned> Signaled = 0u;
    std::atomic_flag Exited = ATOMIC_FLAG_INIT;
    std::atomic<unsigned long> To = 0u;
    scoped_fd fd; /* communicate with producer */
  } _consumer;

  struct {
    pid_t consumer_pid = 0;
    scoped_fd consumer_pidfd;
    scoped_fd fd; /* communicate with consumer */
  } _producer;

  struct shared_t {
    std::atomic<unsigned long> SignaledPosition = std::numeric_limits<unsigned long>::max();
  };

  std::unique_ptr<boost::interprocess::mapped_region> up_shared_mem;
  std::unique_ptr<boost::interprocess::managed_external_buffer> up_shared_buff;
  shared_t *pshared = nullptr;

  static constexpr unsigned shared_region_size = align_up<unsigned>(sizeof(shared_t), JOVE_PAGE_SIZE);

  binary_index_t found_binary(const binary_t &,
                              binary_state_t &);

  void on_new_binary(binary_t &b) {
    const binary_index_t BIdx = index_of_binary(b, jv);

    assert(is_binary_index_valid(BIdx));

    b.IsDynamicallyLoaded = true;

    if (IsVerbose())
      houts() << llvm::formatv("added {0}\n", b.Name.c_str()).str();
  }

  void Reset(void);

public:
  BootstrapTool()
      : opts(JoveCategory),
        initial_jv0(*initial_jv_file.construct<jv_base_t<false, IsToolMinSize>>("JV_tmp")(std::move(initial_jv), initial_jv_file)),
        state(jv, this),
        initial_state(initial_jv0, this),
        IsCOFF(B::is_coff(state.for_binary<BootstrapTool>(jv.Binaries.at(0)).Bin().get())),
        has_ProcMapQuery(kernel::has_ProcMapQuery()),
        exe_path(jv.Binaries.at(0).Name.c_str()),
        exe_BIdx(0)
  {}

  ~BootstrapTool();

  int Run(void) override;

  const uint8_t *TheTargetBrkpt(void) const;

  int TracerLoop(pid_t child);

  template <bool Compat>
  enum PTraceStop on_syscall_enter_or_exit(std::add_lvalue_reference_t<
      std::conditional_t<Compat,
          ptrace::compat_tracee_state_t,
          ptrace::tracee_state_t>>);

  template <bool GTFOEarly = false>
  bool handle_breakpoint(ptrace::target_tracee_state_t &);

  bool is_child_target(pid_t);
  bool is_child_compat_of_target(bool target);
  bool is_child_compat(pid_t);

  // breakpoints aren't placed until on_binary_loaded()

  template <bool ValidatePath>
  binary_index_t BinaryFromPath(const char *path);
  binary_index_t BinaryFromData(std::string_view data,
                                const char *name = nullptr);

  void on_new_basic_block(binary_t &, bbprop_t &, basic_block_index_t);
  void on_new_function(binary_t &, function_t &);

  void place_breakpoint_at_indirect_branch(pid_t, taddr_t pc,
                                           indirect_branch_t &);

  void place_breakpoint_at_return(pid_t child, taddr_t pc, return_t &Ret);

  void on_section_loaded(auto &section);
  void on_binary_loaded(pid_t, const binary_t &);

  void on_dynamic_linker_loaded(pid_t, const binary_index_t);

  template <bool Write = true>
  void place_breakpoint_in_block(binary_t &, bbprop_t &, basic_block_index_t);

  // returns true if notrap_exception would be raised
  bool on_breakpoint(pid_t, ptrace::target_tracee_state_t &);
  void on_return(binary_index_t RetBIdx,
                 taddr_t AddrOfRet,
                 taddr_t RetAddr);

  bool rendezvous_with_dynamic_linker(void);
  void scan_rtld_link_map(pid_t);
  void dump_link_map();

  std::string read_c_str(pid_t child, taddr_t addr) {
    std::string res;
    for (;;) {
      char ch;
      peek(addr++, (uint8_t *)&ch, 1);
      if (ch == '\0')
        break;
      res.push_back(ch);
    }
    return res;
  }

  template <class Proc>
  void while_each_link_entry(struct r_debug &rdbg, Proc proc) {
#if 0
    if (IsVerbose()) {
      WARN_ON(rdbg.r_state != r_debug::RT_CONSISTENT &&
              rdbg.r_state != r_debug::RT_ADD &&
              rdbg.r_state != r_debug::RT_DELETE);
    }
#endif

    if (opts.PrintLinkMap)
      msg(llvm::formatv("[r_debug] r_version = {0}\n"
                        "          r_map     = {1}\n"
                        "          r_brk     = {2}\n"
                        "          r_state   = {3}\n"
                        "          r_ldbase  = {4}\n",
                        (void *)rdbg.r_version,
                        (void *)rdbg.r_map,
                        (void *)rdbg.r_brk,
                        (void *)rdbg.r_state,
                        (void *)rdbg.r_ldbase).str());

    if (!rdbg.r_map)
      return;

    const unsigned SavedNumBinaries = jv.NumBinaries();

    taddr_t lmp = rdbg.r_map;
    do {
      struct link_map lm;

      if (catch_exception([&] { peek(lmp, (uint8_t *)&lm, sizeof(lm)); }))
        return;

      const char *c_str = nullptr;
      std::string s;
      try {
        s = this->read_c_str(_child, lm.l_name);
        if (s.empty())
          c_str = this->exe_path; /* FIXME (glibc) */
        else
          c_str = s.c_str();
      } catch (...) {
        assert(!c_str);
      }

      if (opts.PrintLinkMap)
        msg(llvm::formatv("[link_map] l_addr = {0}\n"
                          "           l_name =\"{1}\" ({2})\n"
                          "           l_prev = {3}\n"
                          "           l_next = {4}\n"
                          "           l_ld   = {5}\n",
                          taddr2str(lm.l_addr),
                          c_str,
                          taddr2str(lm.l_name),
                          taddr2str(lm.l_prev),
                          taddr2str(lm.l_next),
                          taddr2str(lm.l_ld)).str());

      if (!proc(c_str, lm.l_addr))
        return;

      lmp = lm.l_next;
    } while (lmp && lmp != rdbg.r_map);
  }

  bool UpdateVM(pid_t, std::string *pmaps = nullptr);
  void ScanAddressSpace(pid_t child, bool VMUpdate = true);

  taddr_t compute_load_address(const binary_t &,
                               const binary_state_t &,
/*                             const taddr_t the_vma_start,                   */
                               const taddr_t the_file_offset,
                               const taddr_t the_pc);

  taddr_t pc_of_offset(taddr_t off, const binary_t &b);
  taddr_t pc_of_va(taddr_t addr, const binary_t &);
  taddr_t va_of_pc(taddr_t pc, const binary_t &);

  binary_index_t binary_at_program_counter(taddr_t pc);
  block_t
  block_at_program_counter(taddr_t valid_pc);
  std::pair<binary_index_t, function_index_t>
  function_at_program_counter(taddr_t valid_pc);

  std::pair<binary_index_t, basic_block_index_t>
  existing_block_at_program_counter(taddr_t pc);

  template <bool Enhanced = false>
  std::string description_of_program_counter(taddr_t,
                                             bool ForceVerbose = false,
                                             bool DoNotSymbolize = false,
                                             taddr_t representative_addr = invalid_taddr);

  std::string enhanced_description_of_program_counter(taddr_t pc,
                                                      taddr_t representative_addr,
                                                      bool ForceVerbose = false,
                                                      bool DoNotSymbolize = false) {
    return this->description_of_program_counter<true>(
        pc, ForceVerbose, DoNotSymbolize, representative_addr);
  }
  std::string StringOfMCInst(llvm::MCInst &);

  bool ShouldTrapTerminator(TERMINATOR TermType) {
    if (opts.TrapDirectCalls && TermType == TERMINATOR::CALL)
      return true;

    return IsTerminatorIndirect(TermType);
  }

  pid_t saved_child = -1;
  std::atomic<bool> ToggleTurbo = false;

  static_assert(sizeof(binary_index_t) + sizeof(basic_block_index_t) == 8);

  bool DidAttach(void) {
    return opts.PID != 0;
  }

  void DropPrivileges(void);

  scoped_fd &maps_for_child(void);
  scoped_fd &mem_for_child(void);

  template <bool Throw = true>
  ssize_t peek(const taddr_t src,
               uint8_t *const dst,
               const size_t len);

  template <bool Throw = true>
  ssize_t poke(const taddr_t dst, const uint8_t *src, const size_t len);

#ifdef JOVE_BOOTSTRAP_EAGER_INVALIDATION
  void invalidate_block(bbprop_t &, binary_t &);
#endif

  [[always_inline]]
  void vvmsg(const std::string &s) {
    if (IsVeryVerbose())
      this->msg(s);
  }

  void msg(const std::string &);

  void ShowMe(const char ch) {
    ShowMeN = ch == 'n';
    ShowMeA = ch == 'a';
    ShowMeS = ch == 's';

#if 0
    WARN_ON(!ShowMeN && !ShowMeA && !ShowMeS);
#endif
  }

  template <bool Consumer>
  bool on_control_flow(taddr_t src,
                       taddr_t dst,
                       trapped_t::essential_t *ptr_to_the_essential = nullptr);

  void fork(pid_t tracee_parent, pid_t tracee_child);

  void CreateRingbufferAndConsumer(void);

  struct ring_buffer *prb = nullptr;
  struct ring_buffer &create_ringbuffer(void);
  void consume_ringbuffer(struct ring_buffer &);
  void synchronize_ring_buffer(void);

  struct ConsumerArg_t {
    BootstrapTool *ptool;
    pid_t pid;
    std::unique_ptr<explorer_t<IsToolMT, IsToolMinSize>> explorer;

    ConsumerArg_t(BootstrapTool *ptool, pid_t);
  };

  __attribute__((packed)) struct ConsumerLoaded_t {
    uint32_t BIdx;
    taddr_t LoadAddr;

    ConsumerLoaded_t() = default;
    ConsumerLoaded_t(uint32_t BIdx, taddr_t LoadAddr)
        : BIdx(BIdx), LoadAddr(LoadAddr) {}
  };
};
}
