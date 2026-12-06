#include "tool.h"

#include <boost/filesystem.hpp>
#include <boost/format.hpp>

#include <llvm/Support/WithColor.h>
#include <llvm/Support/FormatVariadic.h>

namespace cl = llvm::cl;
namespace fs = boost::filesystem;

using llvm::WithColor;

namespace jove {

class NumbersTool : public JVTool<ToolKind::CopyOnWrite> {
  struct Cmdline {
    cl::opt<std::string> Binary;
    cl::alias BinaryAlias;
    cl::opt<bool> Functions;
    cl::alias FunctionsAlias;
    cl::opt<bool> BasicBlocks;
    cl::alias BasicBlocksAlias;
    cl::opt<bool> Parents;
    cl::alias ParentsAlias;
    cl::opt<bool> PrintParents;
    cl::alias PrintParentsAlias;
    cl::opt<bool> DynTargets;
    cl::alias DynTargetsAlias;
    cl::opt<bool> PrintDynTargets;
    cl::alias PrintDynTargetsAlias;

    Cmdline(llvm::cl::OptionCategory &JoveCategory)
        : Binary("binary", cl::desc("Operate on single given binary"),
                 cl::value_desc("path"), cl::cat(JoveCategory)),

          BinaryAlias("b", cl::desc("Alias for -binary."), cl::aliasopt(Binary),
                      cl::cat(JoveCategory)),

          Functions("functions",
                    cl::desc("Number of functions for each binary"),
                    cl::cat(JoveCategory)),

          FunctionsAlias("f", cl::desc("Alias for -functions."),
                         cl::aliasopt(Functions), cl::cat(JoveCategory)),

          BasicBlocks("basic-blocks", cl::desc("Number of basic blocks"),
                      cl::cat(JoveCategory)),

          BasicBlocksAlias("bb", cl::desc("Alias for -basic-blocks."),
                           cl::aliasopt(BasicBlocks), cl::cat(JoveCategory)),

          Parents("parents", cl::desc("Number of parents for each basic block"),
                  cl::cat(JoveCategory)),

          ParentsAlias("p", cl::desc("Alias for -parents."),
                       cl::aliasopt(Parents), cl::cat(JoveCategory)),

          PrintParents("print-parents",
                       cl::desc("Print the parent function indices"),
                       cl::cat(JoveCategory)),

          PrintParentsAlias("pp", cl::desc("Alias for -print-parents."),
                            cl::aliasopt(PrintParents), cl::cat(JoveCategory)),

          DynTargets(
              "dyn-targets",
              cl::desc("Print dynamic target count for each basic block"),
              cl::cat(JoveCategory)),

          DynTargetsAlias("dt", cl::desc("Alias for -dyn-targets."),
                          cl::aliasopt(DynTargets), cl::cat(JoveCategory)),

          PrintDynTargets(
              "print-dyn-targets",
              cl::desc("Print dynamic target index pairs for each basic block"),
              cl::cat(JoveCategory)),

          PrintDynTargetsAlias("pdt", cl::desc("Alias for -print-dyn-targets."),
                               cl::aliasopt(PrintDynTargets),
                               cl::cat(JoveCategory)) {}
  } opts;

  struct function_state_t {
    binary_t::bb_vec_t bbvec;
    binary_t::bb_vec_t exit_bbvec;

    function_state_t(const function_t &f, const binary_t &b) {
      basic_blocks_of_function(f, b, bbvec);
      exit_basic_blocks_of_function(f, b, bbvec, exit_bbvec);
    }
  };

  jv_state_t<void, function_state_t, void,
             IsToolMT, IsToolMinSize,
             DefaultLvl0StateOpts,
             DefaultLvl1StateOpts> state;

  binary_index_t SingleBinaryIndex = invalid_binary_index;

public:
  NumbersTool() : opts(JoveCategory), state(jv) {}

  int Run(void) override;
};

JOVE_REGISTER_TOOL("numbers", NumbersTool);

typedef boost::format fmt;

int NumbersTool::Run(void) {
  //
  // operate on single binary? (cmdline)
  //
  if (!opts.Binary.empty()) { /* FIXME style (refactor) */
    binary_index_t BinaryIndex = invalid_binary_index;

    for (binary_index_t BIdx = 0; BIdx < jv.Binaries.size(); ++BIdx) {
      const binary_t &binary = jv.Binaries.at(BIdx);
      if (binary.name_str().find(opts.Binary) == std::string::npos)
        continue;

      BinaryIndex = BIdx;
      break;
    }

    if (!is_binary_index_valid(BinaryIndex)) {
      WithColor::error() << llvm::formatv("failed to find binary \"{0}\"\n",
                                          opts.Binary);
      return 1;
    }

    SingleBinaryIndex = BinaryIndex;
  }

  boost::optional<binary_t &> theb = boost::none;
  if (is_binary_index_valid(SingleBinaryIndex))
    theb.emplace(jv.Binaries.at(SingleBinaryIndex));

#if 0
  auto count_blocks = (binary_t &b) -> uint32_t {
    auto &ICFG = b.Analysis.ICFG;

    return std::accumulate(
        ICFG.vertices().begin(),
        ICFG.vertices().end(), 0u,
        [&](uint32_t n, bb_t bb) -> uint32_t {
          return n + (1u - static_cast<unsigned>(ICFG[bb].Speculative()));
        });
  };
#endif

#define MAKE_SELECTOR(F, B, P)                                                 \
  ((static_cast<unsigned>(F) << 0) |                                           \
   (static_cast<unsigned>(B) << 1) |                                           \
   (static_cast<unsigned>(P) << 2))

#define F 1
#define BB 1
#define P 1

  switch (MAKE_SELECTOR(opts.Functions, opts.BasicBlocks, opts.Parents)) {
  case MAKE_SELECTOR(0,0,0):
    if (theb) {
      WithColor::warning() << "binary specified but no counts requested\n";
    } else {
      llvm::outs() << (fmt("%u\n") % jv.Binaries.size()).str();
    }
    break;

  case MAKE_SELECTOR(F,0,0):
    if (theb)
      llvm::outs() << (fmt("%u\n") % theb->Analysis.Functions.size()).str();
    else
      for_each_binary(jv, [&](binary_t &b) {
          llvm::outs() << (fmt("%s %u\n")
                           % b.Name.c_str()
                           % b.Analysis.Functions.size()).str();
      });
    break;

  case MAKE_SELECTOR(F,BB,0):
    if (theb) {
      binary_t &b = *theb;
      for_each_function_in_binary(b, [&](function_t &f) {
        llvm::outs() << (fmt("%u\n") % state.for_function(f).bbvec.size()).str();
      });
    } else {
      for_each_binary(jv, [&](binary_t &b) {
        llvm::outs() << (fmt("%s\n") % b.Name.c_str()).str();
        for_each_function_in_binary(b, [&](function_t &f) {
          llvm::outs() << (fmt("\t%u\n") % state.for_function(f).bbvec.size()).str();
        });
      });
    }
    break;

  case MAKE_SELECTOR(F,BB,P):
    if (theb) {
      binary_t &b = *theb;
      auto &ICFG = b.Analysis.ICFG;

      for_each_function_in_binary(b, [&](function_t &f) {
        llvm::outs() << (fmt("%s\t%u\n") %
                         taddr2str(entry_address_of_function(f, b), true) %
                         state.for_function(f).bbvec.size()).str();

        for (bb_t bb : state.for_function(f).bbvec) { /* FIXME style (for_each_nonspec_basic_block) */
          bbprop_t &bbprop = ICFG[bb];
          if (bbprop.Speculative)
            continue;

            std::stringstream ss;
            if (opts.PrintParents) {
              for (function_index_t FIdx : bbprop.Parents.get<IsToolMT>())
                ss << FIdx << ", ";
            }
            std::string pps = ss.str();
            if (!pps.empty()) {
              assert(pps.size() >= (sizeof(", ")-1));
              pps.resize(pps.size() - (sizeof(", ")-1));

              pps.insert(pps.begin(), '{');
              pps.push_back('}');
            }

            llvm::outs() << (fmt("\t%s\t%u%s\n") %
                             taddr2str(bbprop.Addr(), true) %
                             bbprop.Parents.get<IsToolMT>().size() %
                             pps).str();
        }
      });
    } else {
      for_each_binary(jv, [&](binary_t &b) {
        auto &ICFG = b.Analysis.ICFG;

        for_each_function_in_binary(b, [&](function_t &f) {
          llvm::outs() << (fmt("%s\t%u\n") %
                           taddr2str(entry_address_of_function(f, b), true) %
                           state.for_function(f).bbvec.size()).str();

          for (bb_t bb : state.for_function(f).bbvec) { /* FIXME style (for_each_nonspec_basic_block) */
            bbprop_t &bbprop = ICFG[bb];
            if (bbprop.Speculative)
              continue;

            std::stringstream ss;
            if (opts.PrintParents) {
              for (function_index_t FIdx : bbprop.Parents.get<IsToolMT>())
                ss << FIdx << ", ";
            }
            std::string pps = ss.str();
            if (!pps.empty()) {
              assert(pps.size() >= (sizeof(", ")-1));
              pps.resize(pps.size() - (sizeof(", ")-1));

              pps.insert(pps.begin(), '{');
              pps.push_back('}');
            }

            llvm::outs() << (fmt("\t%s\t%u%s\n") %
                             taddr2str(bbprop.Addr(), true) %
                             bbprop.Parents.get<IsToolMT>().size() %
                             pps).str();
          }
        });
      });
    }
    break;

  default:
    throw std::runtime_error("unhandled");
  }

  return 0;
}

}
