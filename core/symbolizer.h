#pragma once
#include "jove/jove.h"
#include "locator.h"
#include "B.h"

#include <memory>

#include <llvm/DebugInfo/Symbolize/Symbolize.h>

namespace jove {

template <bool MT, bool MinSize>
class symbolizer_base_t {
  using jv_t = jv_base_t<MT, MinSize>;

  locator_t &locator;
  bool Addr2Line = false;

  struct binary_state_t {
    B::cached::type<> cb;
    std::string shortnm;

    binary_state_t(const auto &b) {
      B::cached::create(cb, b.data());
    }
  };

  jv_state_t<binary_state_t, void, void, MT, MinSize> state;

  llvm::symbolize::LLVMSymbolizer::Options SymbolizerOpts;

  struct SafeSymbolizer_t : public ip_base_rw_accessible_nospin<MT> {
    llvm::symbolize::LLVMSymbolizer x;

    SafeSymbolizer_t(llvm::symbolize::LLVMSymbolizer::Options &Opts) : x(Opts) {}
  } SafeSymbolizer;

public:
  symbolizer_base_t(const jv_t &, locator_t &, bool Addr2Line = false);
  ~symbolizer_base_t();

  std::string addr2line(const binary_base_t<MT, MinSize> &, uint64_t Addr);
  std::string addr2desc(const binary_base_t<MT, MinSize> &, uint64_t Addr);
};

}
