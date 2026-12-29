#pragma once
#include "jove/verbose.h"

#include "emulate.h"
#include "procmap.h"
#include "wine.h"
#include "outputs.h"
#include "ansi.h"
#include "kernel.h"
#include "brkpt.h"
#include "rdebug.h"
#include "explore.h"
#include "procmap_query.h"

#include <boost/unordered/unordered_flat_map.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/filesystem.hpp>

#include <sys/auxv.h>
#include <linux/fs.h>

/* FIXME */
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

namespace jove {

using pmm_t = boost::container::flat_map<addr_intvl, binary_index_t, addr_intvl_cmp>;
using trapmap_t = boost::unordered::unordered_flat_map<taddr_t, trapped_t>;

struct SafeProcMapsMap_t : public ip_mt_base_rw_accessible_nospin {
  std::vector<struct proc_map_t> Cached;
  pmm_t Map;
};

struct SafeAddressSpace_t : public ip_mt_base_rw_accessible_nospin {
  address_space_t Map;
};

struct SafeTrapped_t : public ip_mt_base_rw_accessible_nospin {
  trapmap_t Map;
};

struct ProcFdMM {
  scoped_fd2 fd2;

  int maps_fd(void) const { return fd2.get(); }
  int mem_fd(void) const { return fd2.get() + 1; }

  bool is_target(void) const noexcept { return fd2.get_flag(); }
};

struct SafeProcFdMM_t : public ip_mt_base_rw_accessible_nospin{
  boost::unordered::unordered_flat_map<pid_t, ProcFdMM> Map;

  ProcFdMM &Entry(pid_t);
};

/* TODO */
enum class DynamicTracerOpt : uint32_t {
  Trace     = 1u << 1,
  Symbolize = 1u << 2,
  PrintSome = 1u << 3,
  PrintAll  = 1u << 4,
  PrintNone = 1u << 5,

  Trap = 1u << 6,
  TrapDirectCalls = 1u << 7,
  TrapDirectIndirectCalls = 1u << 8,
  TrapDirectIndirectJumps = 1u << 9,

  BpfBreakpoints = 1u << 10,
  EffectiveDebugInfo = 1u << 11,
};

static inline bool ShouldTrapTerminator(TERMINATOR TermType) {
  return TermType == TERMINATOR::CALL || IsTerminatorIndirect(TermType);
}

template <bool Consumer, bool MT, bool MinSize,
          StateOpt BOpts, StateOpt FOpts, StateOpt BBOpts,
          typename binary_state_t, typename function_state_t, typename basic_block_state_t>
struct dynamic_tracer_t : public Outputs, public VerboseThing {
  static constexpr bool Tracer = !Consumer;

  using binary_t = binary_base_t<MT, MinSize>;
  using bb_t = binary_t::bb_t;
  using symbolizer_t = symbolizer_base_t<MT, MinSize>;

  const bool has_ProcMapQuery;
  bool BpfBreakpoints = false; /* FIXME */

  pid_t &the_pid;

  jv_base_t<MT, MinSize> &jv;
  jv_state_t<binary_state_t, function_state_t, basic_block_state_t, MT, MinSize,
             BOpts, FOpts, BBOpts>
      state;

  explorer_t<MT, MinSize> explorer;
  symbolizer_t symbolizer;

  struct tracer_t {
    ProcFdMM **the_ppentry;
    ptrace_emulator_t &emulator;
    r_debug_t &r_debug;

    tracer_t(ProcFdMM **the_ppentry, ptrace_emulator_t &emulator, r_debug_t &r_debug)
        : the_ppentry(the_ppentry), emulator(emulator), r_debug(r_debug) {}
  };

  [[no_unique_address]]
  std::conditional_t<Tracer, tracer_t, std::monostate> _tracer;

  SafeProcFdMM_t     &SafeProcFdMM;
  SafeProcMapsMap_t  &SafeProcMaps;
  SafeAddressSpace_t &SafeAddressSpace;
  SafeTrapped_t      &SafeTrapped;

  boost::unordered::unordered_set<binary_index_t> &Loaded;

  dynamic_tracer_t(pid_t &the_pid,
                   jv_base_t<MT, MinSize> &jv,
                   disas_t &disas,
                   ptrace_emulator_t &emulator,
                   SafeProcFdMM_t &SafeProcFdMM,
                   SafeProcMapsMap_t &SafeProcMaps,
                   SafeAddressSpace_t &SafeAddressSpace,
                   SafeTrapped_t &SafeTrapped,
                   r_debug_t &r_debug,
                   boost::unordered::unordered_set<binary_index_t> &Loaded,
                   locator_t &locator,
                   ProcFdMM **the_ppentry)
    requires(Tracer)
      : has_ProcMapQuery(kernel::has_ProcMapQuery()),
        the_pid(the_pid),
        jv(jv), state(jv, this),
        explorer(jv, disas),
        symbolizer(jv, locator),
        _tracer(the_ppentry, emulator, r_debug),
        SafeProcFdMM(SafeProcFdMM),
        SafeProcMaps(SafeProcMaps),
        SafeAddressSpace(SafeAddressSpace),
        SafeTrapped(SafeTrapped),
        Loaded(Loaded) {
    explorer.set_newbb_proc(std::bind(&dynamic_tracer_t::on_new_basic_block, this,
                            std::placeholders::_1,
                            std::placeholders::_2,
                            std::placeholders::_3));
  }

  dynamic_tracer_t(pid_t &the_pid,
                   jv_base_t<MT, MinSize> &jv,
                   disas_t &disas,
                   ptrace_emulator_t &emulator,
                   SafeProcFdMM_t     &SafeProcFdMM,
                   SafeProcMapsMap_t  &SafeProcMaps,
                   SafeAddressSpace_t &SafeAddressSpace,
                   SafeTrapped_t      &SafeTrapped,
                   boost::unordered::unordered_set<binary_index_t> &Loaded,
                   locator_t &locator)
    requires(Consumer)
      : has_ProcMapQuery(kernel::has_ProcMapQuery()),
        the_pid(the_pid),
        jv(jv), state(jv, this),
        explorer(jv, disas),
        symbolizer(jv, locator),
        SafeProcFdMM(SafeProcFdMM),
        SafeProcMaps(SafeProcMaps),
        SafeAddressSpace(SafeAddressSpace),
        SafeTrapped(SafeTrapped),
        Loaded(Loaded)
  {}

  void Reset(void) {
    /* TODO for each in Loaded */
    for_each_binary(this->jv, [&](binary_t &b) {
      state.template for_binary<decltype(*this)>(b).Reset();
    });
  }

  bool ShouldSymbolize(void) const {
    return true;
  }

  [[always_inline]]
  void msg(const std::string &the_msg) {
    StandardError() << '[' << std::to_string(_jove_sys_gettid()) << "] " << the_msg << '\n';
  }

  [[always_inline]]
  void vvmsg(const std::string &s) {
    if (IsVeryVerbose())
      this->msg(s);
  }

  [[always_inline]]
  void vmsg(const std::string &s) {
    if (IsVerbose())
      this->msg(s);
  }

  taddr_t compute_load_address(const binary_t &b,
                               const binary_state_t &x,
  /*                           const taddr_t the_vma_start,      */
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

  taddr_t pc_of_offset(taddr_t off, const binary_t &b) {
    const auto &x = state.template for_binary<decltype(*this)>(b);
    aassert(x.HasLoadAddr());

    // TODO? we can use the cached proc maps to get this faster
    return pc_of_va(B::cached::va_of_offset(x.cb, off), b);
  }

  taddr_t pc_of_va(taddr_t addr, const binary_t &b) {
    const auto &x = state.template for_binary<decltype(*this)>(b);
    aassert(x.HasLoadAddr());

    return x.LoadAddr + addr;
  }

  taddr_t va_of_pc(taddr_t pc, const binary_t &b) {
    auto &x = state.template for_binary<decltype(*this)>(b);
    aassert(x.HasLoadAddr());

    return pc - x.LoadAddr;
  }

  bool UpdateProcMaps(pid_t pid, std::string *pmaps = nullptr) {
    auto e_lck = SafeProcMaps.exclusive_access<MT>();

    std::string maps;
    if (!pmaps)
      pmaps = &maps;
    if (unlikely(!load_proc_maps(pid, SafeProcMaps.Cached, *pmaps)))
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

  template <bool Enhanced = false>
  std::string description_of_program_counter(taddr_t pc,
                                             bool ForceVerbose = false,
                                             bool DoNotSymbolize = false,
                                             taddr_t representative_addr = invalid_taddr) {
#if 0 /* defined(__mips64) || defined(__mips__) */
    if (ExecutableRegionAddress &&
        pc >= ExecutableRegionAddress &&
        pc < ExecutableRegionAddress + 8) {
      taddr_t off = pc - ExecutableRegionAddress;
      return (fmt("[exeregion]+%#lx") % off).str();
    }
#endif

    const pid_t pid = this->the_pid;

    if (!pc)
      return taddr2str(0x0, true);

    /* FIXME optimize */
    const bool NeedsUpdate = ({
      auto s_lck = SafeProcMaps.shared_access<MT>();

      auto &pmm = SafeProcMaps.Map;
      intvl_map_find(pmm, pc) == pmm.end();
    });

    std::string maps;
    if (NeedsUpdate)
      UpdateProcMaps(pid, &maps);

    std::string nm;
    taddr_t pm_off;
    const taddr_t pm_beg = ({
      auto s_lck = SafeProcMaps.shared_access<MT>();

      auto &pmm = SafeProcMaps.Map;
      auto pm_it = intvl_map_find(pmm, pc);
      if (unlikely(pm_it == pmm.end())) {
        robust::write(STDOUT_FILENO, maps.c_str(), maps.size());
        return taddr2str(pc);
      }

      const proc_map_t &pm = SafeProcMaps.Cached.at((*pm_it).second);

      nm = pm.nm;
      pm_off = pm.off;

      pm.beg;
    });

    if (nm.empty()) {
      std::string extra = (unlikely(ForceVerbose) || IsVeryVerbose())
                              ? (" (" + taddr2str(pc) + ")")
                              : "";

      return taddr2str(pm_beg) + '+' + taddr2str(pc - pm_beg) + extra;
    }

    if (boost::algorithm::starts_with(nm, "[anon:")) {
      nm.resize(2 * PATH_MAX);

      ssize_t len = ({
        int the_fd;
        std::tie(the_fd, pm_off) = wine::fd_and_off_of_anon_name(nm);

        char buff[1024];
        snprintf(buff, sizeof(buff), "/proc/%u/fd/%d", static_cast<unsigned>(pid), the_fd);
        ::readlink(buff, &nm[0], nm.size());
      });

      aassert(len != nm.size() && len != -1);
      nm.resize(len);
    }

    const taddr_t the_off = (pc - pm_beg) + pm_off;

    if (likely(!DoNotSymbolize) && ShouldSymbolize()) {
      const binary_index_t BIdx = ({
        auto s_lck = SafeAddressSpace.shared_access<MT>();
        auto it = intvl_map_find(SafeAddressSpace.Map, pc);
        it == SafeAddressSpace.Map.end() ? invalid_binary_index : (*it).second;
      });

      if (is_binary_index_valid(BIdx)) {
        binary_t &b = jv.Binaries.at(BIdx);
        auto &x = state.template for_binary<decltype(*this)>(b);

        assert(x.Loaded());

        const taddr_t Addr = B::cached::va_of_offset(x.cb, the_off);

        //
        // pc is in binary that's been "loaded"
        //
        if (ShouldSymbolize()) {
          std::string res;
          std::string emsg;
          if (handle_exceptions([&](void) -> void { res = symbolizer.addr2line(b, Enhanced ? representative_addr : Addr); }, emsg)) {
#if 0
            if (IsVerbose())
              houts() << emsg << '\n';
#endif
          } else {
            if (!res.empty()) {
              std::string extra;
              if (unlikely(ForceVerbose) || IsVeryVerbose()) {
                extra.append(" (");
                extra.append(taddr2str(Addr));
                extra.push_back(')');
              }

              return res + extra;
            }
          }
        }

        return x.filename + ':' + taddr2str(Addr);
      }
    }

    return nm + ':' + taddr2str(the_off, false);
  }

  std::string enhanced_description_of_program_counter(taddr_t pc,
                                                      taddr_t representative_addr,
                                                      bool ForceVerbose = false,
                                                      bool DoNotSymbolize = false) {
    return this->description_of_program_counter<true>(
        pc, ForceVerbose, DoNotSymbolize, representative_addr);
  }

  bool control_flow(taddr_t src,
                    taddr_t dst,
                    const trapped_t::essential_t &essential) {
    const pid_t pid = this->the_pid;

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
      auto s_lck = SafeAddressSpace.shared_access<MT>();

      auto it = intvl_map_find(SafeAddressSpace.Map, dst);
      likely(it != SafeAddressSpace.Map.end()) ? (*it).second : invalid_binary_index;
    });

    struct {
      bool IsGoto = false;
    } ControlFlow;

    auto do_print_thing =
        [&](const char *termdesc,
            std::optional<std::pair<binary_t &, bb_t>> MaybeTargetPair = std::nullopt) -> void {
      auto &src_bbstate = state.for_basic_block(b, basic_block_of_index(BBIdx, ICFG));

      const auto SrcRepresentativeAddress = src_bbstate.RepresentativeAddress;

      std::string &src_desc = src_bbstate.desc;
      if (src_desc.empty())
        src_desc = enhanced_description_of_program_counter(src, SrcRepresentativeAddress);

      taddr_t TargetRepresentativeAddr = invalid_taddr;
      std::string target_desc_;
      std::string *ptarget_desc = &target_desc_;
      if (MaybeTargetPair) {
        std::pair<binary_t &, bb_t> &TargetPair = *MaybeTargetPair;
        auto &target_bbstate = state.for_basic_block(TargetPair.first, TargetPair.second);
        TargetRepresentativeAddr = target_bbstate.RepresentativeAddress;
        ptarget_desc = &target_bbstate.desc;
      }

      std::string &target_desc = *ptarget_desc;
      if (target_desc.empty())
        target_desc = is_taddr_valid(TargetRepresentativeAddr)
                          ? enhanced_description_of_program_counter(dst, TargetRepresentativeAddr)
                          : description_of_program_counter(dst);

      outs<false>() << (Consumer ? "(bpf)" : "")
                    << (ControlFlow.IsGoto
                            ? (IsLj ? __ANSI_MAGENTA : __ANSI_GREEN)
                            : __ANSI_CYAN)
                    << '[' << pid << "] (" << termdesc << ") " << src_desc
                    << target_desc << (__ANSI_NORMAL_COLOR "\n");
    };

    auto print_thing = [&](auto &&...xs) -> void {
      /* FIXME */
#if 0
      {
        auto s_lck = SafeDoNotShow.shared_access();
        auto &_ = SafeDoNotShow.x;
        if (Target.BIdx < _.size() && _.test(Target.BIdx))
          return; /* gtfo */
      }

      const bool ShowA = __atomic_load_n(&ShowMeA, __ATOMIC_RELAXED);
      if (unlikely(!opts.Quiet && !ShowMeN && (ShowA || (ShowMeS && Target.isNew))))
#endif
        do_print_thing(std::forward<decltype(xs)>(xs)...);
    };

    if (unlikely(!is_binary_index_valid(Target.BIdx))) {
      aassert(has_ProcMapQuery);
      Target.BIdx = binary_at_program_counter(dst);

      if (!is_binary_index_valid(Target.BIdx)) {
        UpdateProcMaps(pid);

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

    auto &x = state.template for_binary<decltype(*this)>(TargetBinary);
    aassert_msg(x.Loaded(), [&](void) -> std::string { return TargetBinary.Name.c_str(); }); /* XXX this is important */
  //aassert_msg(x.HasLoadAddr(), [&](void) -> std::string { return TargetBinary.Name.c_str(); }); /* XXX this is important */

    try {
      if (TermType == TERMINATOR::RETURN) {
        const taddr_t PCOfRet = src;
        const taddr_t RetPC = dst;

        on_return(BIdx, PCOfRet, RetPC);
      } else if (TermType == TERMINATOR::INDIRECT_CALL) {
        function_index_t FIdx = this->explorer.explore_function(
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
          auto s_lck = SafeTrapped.shared_access<MT>();
          SafeTrapped.Map.at(src).essential.DT = 1;
        }
      } else if (TermType == TERMINATOR::INDIRECT_JUMP) {
        if (unlikely(IsLj)) {
          //
          // non-local goto (aka "long jump")
          //
          const basic_block_index_t BBIdx = this->explorer.explore_basic_block(
              TargetBinary, x.cb, va_of_pc(dst, TargetBinary));

          assert(is_basic_block_index_valid(BBIdx));

          ControlFlow.IsGoto = true;
#if 0
          Target.isNew = opts.Longjmps;
#endif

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
            function_index_t FIdx = this->explorer.explore_function(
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
              auto s_lck = SafeTrapped.shared_access<MT>();
              SafeTrapped.Map.at(src).essential.DT = 1;
            }

            print_thing("tailcall", std::pair<binary_t &, bb_t>(TargetBinary, TargetEntryBB));
          } else {
            const basic_block_index_t TargetBBIdx = this->explorer.explore_basic_block(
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

      StandardError() << llvm::formatv(
          "on_breakpoint failed: {0} [target: {1}+{2:x} ({3:x}) b.LoadAddr: {4:x}]\n",
          what, boost::filesystem::path(TargetBinary.Name.c_str()).filename().string(),
          va_of_pc(dst, TargetBinary), dst,
          x.LoadAddr).str();
#if 0
      if (IsVerbose())
        StandardError() << ProcMapsForPid(pid);
#endif
    }

    return false;
  }

  void on_return(binary_index_t RetBIdx,
                 taddr_t AddrOfRet,
                 taddr_t RetAddr) {
    const pid_t pid = this->the_pid;

    std::string *pdesc_of_src = nullptr;
    std::string *pdesc_of_dst = nullptr;

    /* FIXME no bbmap locking */
#if 0
    const bool ShowA = __atomic_load_n(&ShowMeA, __ATOMIC_RELAXED);

    if (unlikely(!opts.Quiet && !ShowMeN && ShowA)) {
      const bool Should = ({
        auto s_lck = SafeDoNotShow.shared_access();
        auto &_ = SafeDoNotShow.x;

        !(RetBIdx < _.size() && _.test(RetBIdx));
      });

      if (Should)
#endif
#if 0
    }
#endif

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
      std::tie(BIdx, BBIdx) = this->existing_block_at_program_counter(pc);
      if (unlikely(!is_basic_block_index_valid(BBIdx))) {
        if (IsVerbose())
          StandardError() << llvm::formatv("on_return: unknown AddrOfRet @ {0}",
                                           description_of_program_counter(pc, true)).str();
        return;
      }

      assert(BIdx == RetBIdx);

      auto &ICFG = b.Analysis.ICFG;
      bb_t bb = basic_block_of_index(BBIdx, ICFG);

      aassert(ICFG[bb].Term.Type == TERMINATOR::RETURN);

      ICFG[bb].Term._return.Returns = true; /* witnessed */

      pdesc_of_src = &state.for_basic_block(b, bb).desc;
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

      aassert(is_basic_block_index_valid(BBIdx));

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

      pdesc_of_dst = &state.for_basic_block(b, before_bb).desc;
    }

    std::string &desc_of_src = *pdesc_of_src;
    std::string &desc_of_dst = *pdesc_of_dst;

    if (desc_of_src.empty())
      desc_of_src = description_of_program_counter(AddrOfRet);
    if (desc_of_dst.empty())
      desc_of_dst = description_of_program_counter(RetAddr);

    outs<false>() << (Consumer ? "(bpf)" : "") << (__ANSI_YELLOW "[") << pid
                  << "] (ret) " << desc_of_dst
                  << " <-- " << desc_of_src
                  << (__ANSI_NORMAL_COLOR "\n");
  }

  int maps_for_child(void) const {
    if constexpr (Tracer) {
      ProcFdMM **const ppentry = this->_tracer.the_ppentry;
      if (likely(ppentry)) {
        ProcFdMM *const pentry = *ppentry;
        if (likely(pentry))
          return pentry->maps_fd();
      }
    }

    auto s_lck = this->SafeProcFdMM.shared_access<false /* MT */>();
    return this->SafeProcFdMM.Entry(the_pid).maps_fd();
  }

  int mem_for_child(void) const  {
    if constexpr (Tracer) {
      ProcFdMM **const ppentry = this->_tracer.the_ppentry;
      if (likely(ppentry)) {
        ProcFdMM *const pentry = *ppentry;
        if (likely(pentry))
          return pentry->mem_fd();
      }
    }

    auto s_lck = this->SafeProcFdMM.shared_access<false /* MT */>();
    return this->SafeProcFdMM.Entry(the_pid).mem_fd();
  }

  binary_index_t binary_at_program_counter(taddr_t pc) {
    {
      auto s_lck = SafeAddressSpace.shared_access<MT>();

      auto it = intvl_map_find(SafeAddressSpace.Map, pc);
      if (likely(it != SafeAddressSpace.Map.end()))
        return (*it).second;
    }

    const pid_t pid = this->the_pid;

    aassert(has_ProcMapQuery);
    {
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

      int ret = ProcMapQuery::get(maps_for_child(), q);
      if (likely(ret == 0)) {
        if (q.vma_name_size) {
          const taddr_t the_start = q.vma_start;
          const taddr_t the_end = q.vma_end;
          const taddr_t the_off = (pc - q.vma_start) + q.vma_offset;
          auto the_binary = [&](binary_index_t BIdx) -> binary_index_t {
            if (!is_binary_index_valid(BIdx)) {
              StandardError() << (name + std::string(" is unrecognized"));
              return invalid_binary_index;
            }

            const binary_t &b = jv.Binaries.at(BIdx);
            binary_state_t &x = state.template for_binary<decltype(*this)>(b);
            if (x.Loaded()) {
              vvmsg(name + std::string(" is already loaded"));
              return index_of_binary(b, jv);
            }

            if (!x.HasLoadAddr())
              x.LoadAddr = this->compute_load_address(b, x, the_off, pc);

            vvmsg(std::string("found binary ") + name);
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
                std::tie(the_fd, the_off) = wine::fd_and_off_of_anon_name(name);

                char buff[1024];
                snprintf(buff, sizeof(buff), "/proc/%u/fd/%u",
                         static_cast<unsigned>(pid),
                         static_cast<unsigned>(the_fd));
                ::readlink(buff, &name[0], sizeof(name));
              });

              q.vma_offset = the_off;
              break;
            }

            binary_index_set BIdxSet;
            if (jv.LookupByName(name, BIdxSet)) {
              aassert(!BIdxSet.empty());
              return the_binary(*BIdxSet.begin());
            }

            vvmsg("unrecognized vma: " + std::string(name));
            return invalid_binary_index;
          }

          default:
            vvmsg("unknown vma: " + std::string(name));
            return invalid_binary_index;
          }

          return the_binary(jv.template AddFromPath<false>(this->explorer, name).first);
        } else {
          // anonymous. period. TODO?
          vvmsg("anon");
          return invalid_binary_index;
        }
      } else {
        vvmsg(std::string("ProcMapQuery::get() failed: ") + strerror(-ret));
        return invalid_binary_index;
      }
      __compiletime_unreachable();
    }
  }

  /* bbmap lock already held */
  template <bool CheckBBBMap = true, bool LockBBMap = false>
  std::pair<binary_index_t, basic_block_index_t>
  existing_block_at_program_counter(taddr_t pc) {
    binary_index_t BIdx = this->binary_at_program_counter(pc);
    if (unlikely(!is_binary_index_valid(BIdx)))
      return std::make_pair(invalid_binary_index, invalid_basic_block_index);

    binary_t &b = jv.Binaries.at(BIdx);
    taddr_t rva = va_of_pc(pc, b);

#if 0
    if constexpr (!MT && CheckBBBMap) {
      auto it = b.bbbmap.find(rva);
      if (it != b.bbbmap.end())
        return std::make_pair(BIdx, static_cast<basic_block_index_t>((*it).second));
    }
#endif

    basic_block_index_t BBIdx = ({
      typename BBMap_t<MT && LockBBMap>::shared_lock_guard s_lck_bbmap(
          b.BBMap.mtx);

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

  block_t block_at_program_counter(taddr_t pc) {
    binary_index_t BIdx = this->binary_at_program_counter(pc);
    if (unlikely(!is_binary_index_valid(BIdx)))
      return invalid_block;

    binary_t &b = jv.Binaries.at(BIdx);
    binary_state_t &x = state.template for_binary<decltype(*this)>(b);

    basic_block_index_t BBIdx =
        this->explorer.explore_basic_block(b, x.cb, va_of_pc(pc, b));

    return std::make_pair(BIdx, BBIdx);
  }

  std::pair<binary_index_t, function_index_t>
  function_at_program_counter(taddr_t pc) {
    binary_index_t BIdx = this->binary_at_program_counter(pc);
    if (unlikely(!is_binary_index_valid(BIdx)))
      return std::make_pair(invalid_binary_index, invalid_function_index);

    binary_t &b = jv.Binaries.at(BIdx);
    binary_state_t &x = state.template for_binary<decltype(*this)>(b);

    basic_block_index_t BBIdx =
        this->explorer.explore_basic_block(b, x.cb, va_of_pc(pc, b));
    if (unlikely(!is_basic_block_index_valid(BBIdx)))
      return std::make_pair(BIdx, invalid_function_index);

    function_index_t FIdx = this->explorer.explore_function(b, x.cb, va_of_pc(pc, b));

    /* FIXME is new? */
    eager_invalidate_block(b.Analysis.ICFG[basic_block_of_index(b.Analysis.Functions.at(FIdx).EntryIdx, b)], b);

    return std::make_pair(BIdx, FIdx);
  }

  //
  // loads the section(s), and (maybe) loads the binary.
  //
  // assumes load address is known.
  //
  binary_index_t found_binary(const binary_t &b, binary_state_t &x) {
    assert(x.HasLoadAddr());

    if (unlikely(x.Skip))
      return invalid_binary_index;

    //
    // it may be only half-loaded. nevertheless, we want to be eager about placing
    // breakpoints. there may already be other mappings that have been created.
    //
    struct JustLoadedSectionMap_t : public ip_base_rw_accessible_spin<true> {
      boost::container::flat_map<addr_intvl, unsigned, addr_intvl_cmp> m;
    } JustLoadedSectionMap;

    std::atomic<unsigned> &NumSectionsLoaded = x.NumSectionsLoaded;
    NumSectionsLoaded.store(0, std::memory_order_relaxed);

    assert(has_ProcMapQuery);

    const binary_index_t BIdx = index_of_binary(b, jv);

    auto &svec = x.cb.second.svec;
    auto sorted_sr = x.cb.second.sorted_by_addr();
    const int map_fd = maps_for_child();
    aassert(maybe_par_unseq_for_each(
        sorted_sr.begin(),
        sorted_sr.end(),
                [&](auto &section, std::ostream &out) {
                  const taddr_t pc = pc_of_va(section.addr(), b);

                  if (section.extra.Loaded) {
                    NumSectionsLoaded.fetch_add(1, std::memory_order_relaxed);

                    assert(({
                      auto s_lck = this->SafeAddressSpace.shared_access<true>();
                      intvl_map_find(SafeAddressSpace.Map, pc) != SafeAddressSpace.Map.end();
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

                  int ret = ProcMapQuery::get(map_fd, q);
                  if (likely(ret == 0)) {
                    if (IsVerbose())
                      StandardError()
                          << "found section \"" << section.Name.str()
                          << "\" @ [" << taddr2str(q.vma_start) << ", "
                          << taddr2str(q.vma_end) << " for " << name << '\n';

                    {
                      auto e_lck = SafeAddressSpace.exclusive_access<true>();

                      intvl_map_add<false>(
                          SafeAddressSpace.Map,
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

    const int mem_fd = mem_for_child();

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
        auto e_lck = SafeTrapped.exclusive_access<MT>();

        struct {
          pid_t pid = 0;
          bool bpfbrk = false;
          ptrace_emulator_t *pemu = nullptr;
        } _tracer;

        if constexpr (Tracer) {
          _tracer.pid = the_pid;
          _tracer.bpfbrk = this->BpfBreakpoints;
          _tracer.pemu = &this->_tracer.emulator;
        }

        const void *Ptr = B::cached::toMappedAddr(x.cb, TermAddr);
        auto trapped_pair = SafeTrapped.Map.try_emplace(termpc,
            explorer.disas, termpc, TermAddr, Ptr, mem_fd,
            Tracer, _tracer.pid,
                    _tracer.bpfbrk,
                    _tracer.pemu);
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
        (void)essential.IL;

#if 0
        iouring.prep_pwrite(...);
#else
        /* FIXME (mips32/mips64, since we do differently for returns) */
        if constexpr (Tracer)
          aassert(robust::pwrite(mem_fd, TheTargetBrkpt(), TargetBpfBrkptLen, termpc) == TargetBpfBrkptLen);
#endif
      } catch (...) {}
    });

    if (x.Loaded())
      on_binary_loaded(b);

    return BIdx;
  }


  void on_new_basic_block(binary_t &b,
                          bbprop_t &bbprop,
                          basic_block_index_t BBIdx) { /* called with bb's lock held */
    if (!ShouldTrapTerminator(bbprop.Term.Type))
      return; /* N/A */

    this->place_breakpoint_in_block(b, bbprop, BBIdx);
  }

  template <bool Write = true>
  void place_breakpoint_in_block(binary_t &b,
                                 bbprop_t &bbprop,
                                 basic_block_index_t BBIdx) {
    if constexpr (Tracer) {
      auto &ICFG = b.Analysis.ICFG;
      auto &x = state.template for_binary<decltype(*this)>(b);

      assert(!x.Skip);

      const binary_index_t BIdx = index_of_binary(b, jv);

      assert(x.HasLoadAddr());

      const auto TermType = bbprop.Term.Type;
      assert(ShouldTrapTerminator(TermType));

      const taddr_t TermAddr = bbprop.Term.Addr;
      const taddr_t termpc = this->pc_of_va(TermAddr, b);

      const bool IC = IsTerminatorCall(TermType);
      const bool Lj = bbprop.Analysis.Lj();
      const bool NonZeroOutDegree =
          ICFG.template out_degree<false>(basic_block_of_index(BBIdx, b)) != 0;
      const bool HasDynTarget = bbprop.hasDynTarget();

      {
        auto e_lck = SafeTrapped.exclusive_access<MT>();

        struct {
          pid_t pid = 0;
          bool bpfbrk = false;
          ptrace_emulator_t *pemu = nullptr;
        } _tracer;

        if constexpr (Tracer) {
          _tracer.pid = the_pid;
          _tracer.bpfbrk = Write && this->BpfBreakpoints;
          _tracer.pemu = &this->_tracer.emulator;
        }

        const void *Ptr = B::cached::toMappedAddr(x.cb, TermAddr);
        auto trapped_pair = SafeTrapped.Map.try_emplace(termpc,
            explorer.disas, termpc, TermAddr, Ptr, mem_for_child(),
            Tracer, _tracer.pid,
                    _tracer.bpfbrk,
                    _tracer.pemu);
        aassert(trapped_pair.second);

        trapped_t::essential_t &essential = (*trapped_pair.first).second.essential;

        essential.BBIdx = BBIdx;
        essential.BIdx = BIdx;
        essential.TT = static_cast<unsigned>(TermType);
        essential.IC = static_cast<unsigned>(IC);
        essential.LJ = static_cast<unsigned>(Lj);
        essential.OD = static_cast<unsigned>(NonZeroOutDegree);
        essential.DT = static_cast<unsigned>(HasDynTarget);
        (void)essential.IL;
      };

      if constexpr (Write) {
#if 0
        /* FIXME (mips32/mips64, since we do differently for returns) */
        if (TermType == TERMINATOR::RETURN)
          place_breakpoint_at_return(_child, termpc, trapped);
        else
          place_breakpoint_at_indirect_branch(_child, termpc, trapped);
#endif

#if 0
        iouring.prep_pwrite(...);
#else
        aassert(robust::pwrite(mem_for_child(), TheTargetBrkpt(),
                               TargetBrkptLen, termpc) == TargetBrkptLen);
#endif
      }
    }
  }

  const uint8_t *TheTargetBrkpt(void) const {
    return this->BpfBreakpoints ? TargetBpfBrkpt : TargetBrkpt;
  }

  void on_section_loaded(auto &section) {
    section.extra.Loaded = true;
  }

  void on_binary_loaded(const binary_t &b) {
    auto &ICFG = b.Analysis.ICFG;
    auto &x = state.template for_binary<decltype(*this)>(b);

    aassert(x.Loaded());
    aassert(this->Loaded.insert(index_of_binary(b, jv)).second);

    //
    // if it's the dynamic linker, we need to set a breakpoint on the address of a
    // function internal to the run-time linker, that will always be called when
    // the linker begins to map in a library or unmap it, and again when the
    // mapping change is complete.
    //
    if (b.IsDynamicLinker)
      on_dynamic_linker_loaded(b, x);
    else if (b.IsVDSO)
      on_vdso_loaded(b, x);
  }

  void on_vdso_loaded(const binary_t &b, const binary_state_t &x) {
    assert(b.IsVDSO);

    if constexpr (Tracer) {
      auto &emu = this->_tracer.emulator;

      // FIXME confirm that there's empty space at the end
      aassert(!emu.ExecutableRegionAddress);

      taddr_t ExecutableRegionAddress =
          align_up<taddr_t>(pc_of_va(x.bounds.second - 1, b), JOVE_PAGE_SIZE) - (emu.N + 1);
      ExecutableRegionAddress &= ~3UL;
      emu.ExecutableRegionAddress = ExecutableRegionAddress;

      aassert(robust::pwrite(mem_for_child(),
                             &ParkingInsn[0], ParkingInsnLen,
                             ExecutableRegionAddress) == ParkingInsnLen);

      vvmsg("ExecutableRegionAddress = " + taddr2str(ExecutableRegionAddress));
    }
  }

  void on_dynamic_linker_loaded(const binary_t &b, const binary_state_t &x) {
    assert(b.IsDynamicLinker);

    if constexpr (Tracer) {
      auto &OptionalDynSymRegion = x._elf._tracer.OptionalDynSymRegion;
      if (!OptionalDynSymRegion)
        return;

      auto DynSyms = OptionalDynSymRegion->template getAsArrayRef<Elf_Sym>();

      auto &r_debug = this->_tracer.r_debug;
      for (const Elf_Sym &Sym : DynSyms) {
        if (Sym.isUndefined())
          continue;

        llvm::Expected<llvm::StringRef> ExpectedSymName = Sym.getName(x._elf._tracer.DynamicStringTable);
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
          const int fd = mem_for_child();
          aassert(robust::pwrite(fd, TargetBrkpt, TargetBrkptLen, pc) == TargetBrkptLen);

          r_debug.brk_pc = pc;
        } else if (SymName == "_r_debug" ||
                   SymName == "_dl_debug_addr") {
          if (Sym.getType() != llvm::ELF::STT_OBJECT)
            continue;

          const taddr_t addr = Sym.st_value; /* FIXME? va vs. off */
          const taddr_t pc = pc_of_va(addr, b);

          if (IsVerbose())
            msg(llvm::formatv("_r_debug @ {0}:{1}", b.Name.c_str(), taddr2str(pc)).str());

          r_debug.Found = true;
          r_debug.va = pc;
        }
      }

      if (!r_debug.Found)
        msg(llvm::formatv("{0}: could not find _r_debug", __PRETTY_FUNCTION__).str());
    }
  }
};

}
