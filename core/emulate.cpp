#if (defined(__x86_64__)  && defined(TARGET_X86_64))  || \
    (defined(__x86_64__)  && defined(TARGET_I386))    || \
    (defined(__i386__)    && defined(TARGET_I386))    || \
    (defined(__aarch64__) && defined(TARGET_AARCH64)) || \
    (defined(__mips64)    && defined(TARGET_MIPS64))  || \
    (defined(__mips64)    && defined(TARGET_MIPS32))  || \
    (defined(__mips__)    && defined(TARGET_MIPS32))
#include "emulate.h"
#include "ptrace.h"
#include "bootstrap.h"
#include "tcg.h"
#include "symbolizer.h"
#include "explore.h"
#include "brkpt.h"
#include "jove.skel.h"

#include <vector>

#include <boost/format.hpp>
#include <boost/preprocessor/cat.hpp>
#include <boost/preprocessor/repetition/repeat.hpp>
#include <boost/preprocessor/repetition/repeat_from_to.hpp>
#include <boost/preprocessor/seq/elem.hpp>
#include <boost/preprocessor/seq/enum.hpp>
#include <boost/preprocessor/seq/for_each_i.hpp>
#include <boost/preprocessor/seq/for_each_product.hpp>
#include <boost/preprocessor/seq/seq.hpp>
#include <boost/preprocessor/tuple/elem.hpp>

#include <llvm/MC/MCInst.h>
#include <llvm/MC/MCInstPrinter.h>
#include <llvm/MC/MCDisassembler/MCDisassembler.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Support/WithColor.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define GET_INSTRINFO_ENUM
#include "LLVMGenInstrInfo.hpp"

#define GET_REGINFO_ENUM
#include "LLVMGenRegisterInfo.hpp"

#define WARN_ON(...)                                                           \
  do {                                                                         \
  } while (false)

using llvm::WithColor;

namespace jove {

typedef boost::format fmt;

ptrace_emulator_t::ptrace_emulator_t(BootstrapTool &tool, disas_t &disas)
    : tool(tool), disas(disas), pbpf(jove_bpf::open()) {
  aassert(pbpf);
  aassert(pbpf->obj);

  struct bpf_program *prog;

  bpf_object__for_each_program(prog, pbpf->obj) {
    int ret = bpf_program__set_expected_attach_type(
        prog, (enum bpf_attach_type)62 /* BPF_TRACE_PTRACE_BREAKPOINT */);
    aassert(ret == 0);
  }

  int ret = jove_bpf::load(pbpf);
  aassert(ret == 0);

  bpf_object__for_each_program(prog, pbpf->obj) {
    const int fd = bpf_program__fd(prog);
    aassert(fd >= 0);

    BPFProgramFDs.emplace(bpf_program__name(prog), fd);
  }

  aassert(!BPFProgramFDs.empty());
}

static std::string StringOfMCInst(disas_t &disas, const llvm::MCInst &Inst) {
  std::string res;

  {
    llvm::raw_string_ostream ss(res);

    disas.IP->printInst(&Inst, 0x0 /* XXX */, "", *disas.STI, ss);

#if 1
    ss << '\n';
    ss << "[opcode: " << Inst.getOpcode() << ']';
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

    ss << '\n';
#endif
  }

  return res;
}

trapped_t::trapped_t(disas_t &disas,
                     const taddr_t termpc,
                     const taddr_t TermAddr,
                     const void *Ptr,
                     const int mem_fd,
                     const bool Tracer,
                     pid_t      _tracer_pid,
                     const bool _tracer_bpfbrk,
             ptrace_emulator_t *_tracer_pemu) {
  this->essential.TermAddr = TermAddr;

#if 0
#if defined(__mips64) || defined(__mips__)
#define THE_N 8
#else
#define THE_N JOVE_INST_MAX_LEN
#endif


  size_t N = THE_N;
  while(unlikely(!B::toMappedAddr(Bin, TermAddr + (N-1)))) { /* partially exceeding end of section FIXME */

#define N_CASE(n, i, data)                            \
  --N;                                                \
  if (B::toMappedAddr(Bin, TermAddr + (N-1))) \
    break;

  BOOST_PP_REPEAT(THE_N, N_CASE, void)

#undef N_CASE

  throw std::runtime_error((fmt("no data at address 0x%lx in %s\n") %
                            this->essential.TermAddr % b.Name.c_str()).str());
  }

  aassert(N >= TargetBrkptLen);

#undef THE_N
#endif

  std::vector<uint8_t> InstBytes;
  InstBytes.resize(MaxInstLen);

  aassert(robust::pread(mem_fd, &InstBytes[0], InstBytes.size(), termpc) == InstBytes.size());

  // FIXME (.text relocations)
  __builtin_memcpy_inline(&InstBytes[0], Ptr, TargetBrkptLen);

  llvm::MCInst Inst;
  uint64_t InstLen;
  aassert_msg(disas.DisAsm->getInstruction(Inst, InstLen, InstBytes, TermAddr, llvm::nulls()),
    [&](void) -> std::string {
      std::string bytes;
      for (uint8_t byte : InstBytes)
        bytes.append((fmt(" %02lx") % byte).str());

      return "failed to disassemble instruction at " + taddr2str(termpc) +
             " (" + taddr2str(TermAddr) + "), bytes:" + bytes;
    });

  aassert(InstLen <= MaxInstLen);

  this->essential.IL = InstLen;

#if 0
  llvm::outs() << StringOfMCInst(emu.disas, Inst) << '\n';
#endif

#if defined(__mips64) || defined(__mips__)
  aassert(InstBytes.size() >= 8);
  llvm::MCInst DelaySlotInst;

  uint64_t DelaySlotInstLen;
  aassert(emu.disas.DisAsm->getInstruction(
      DelaySlotInst, DelaySlotInstLen,
      llvm::ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(&InstBytes[4]), 4), TermAddr + 4, llvm::nulls()));
  __builtin_memcpy_inline(&this->DelaySlotInsn, &InstBytes[4], sizeof(this->DelaySlotInsn));
#endif

  struct {
    const char *bpf_sym = nullptr;
  } _tracer;

  try {
    std::tie(this->essential.single_step_proc, _tracer.bpf_sym) =
        ptrace_emulation::load_single_step_proc(this->essential, Inst
#if defined(__mips64) || defined(__mips__)
                                              , DelaySlotInst
#endif
        );
    ;

    if (Tracer && _tracer_bpfbrk) {
      auto &emu = *_tracer_pemu;

      auto it = emu.BPFProgramFDs.find(_tracer.bpf_sym);
      aassert(it != emu.BPFProgramFDs.end());

      ptrace_bpf_config config = {
          .prog_fd = static_cast<uint32_t>((*it).second),
          .flags = 0,
          .cookie = *((const uint64_t *)&this->essential.cookie)};

      int ret = _jove_sys_ptrace(PTRACE_BPF_REGISTER, _tracer_pid, termpc, &config);

      aassert_msg(ret == 0 || ret == -EBUSY, [&](void) -> std::string { return strerror(-ret); });
      if (ret == -EBUSY)
        WithColor::warning()
            << llvm::formatv("{0}: PTRACE_BPF_REGISTER failed: {1}\n",
                             __PRETTY_FUNCTION__, taddr2str(termpc));
    }

    return;
  } catch (unsupported_opcode_exception &) {
    WithColor::error() << llvm::formatv("{0}: <unsupported> {1}\n",
                                        __PRETTY_FUNCTION__,
                                        StringOfMCInst(disas, Inst));
  } catch (std::out_of_range &) {
    WithColor::error() << llvm::formatv("{0}: <out-of-range> {1}\n",
                                        __PRETTY_FUNCTION__,
                                        StringOfMCInst(disas, Inst));
  }

  std::abort();
}

template <typename... Args>
using single_step_map_t =
    boost::unordered::unordered_flat_map<std::tuple<Args...>,
                                         std::pair<single_step_proc_t, const char *>>;

__attribute__((unused)) static const unsigned Reg0 = 0;
__attribute__((unused)) static const unsigned Reg1 = 0;
__attribute__((unused)) static const unsigned Reg2 = 0;
__attribute__((unused)) static const unsigned Reg3 = 0;
__attribute__((unused)) static const unsigned Reg4 = 0;
__attribute__((unused)) static const unsigned RetReg0 = 0;
__attribute__((unused)) static const unsigned DelaySlotOpcode = 0;

#include "emulate.cpp.inc"

#if defined(__mips64) || defined(__mips__)

uint32_t code_cave_idx_of_reg(unsigned r) {
  switch (r) {
    case llvm::Mips::ZERO: return 0;
    case llvm::Mips::AT:   return 1;
    case llvm::Mips::V0:   return 2;
    case llvm::Mips::V1:   return 3;
    case llvm::Mips::A0:   return 4;
    case llvm::Mips::A1:   return 5;
    case llvm::Mips::A2:   return 6;
    case llvm::Mips::A3:   return 7;
    case llvm::Mips::T0:   return 8;
    case llvm::Mips::T1:   return 9;
    case llvm::Mips::T2:   return 10;
    case llvm::Mips::T3:   return 11;
    case llvm::Mips::T4:   return 12;
    case llvm::Mips::T5:   return 13;
    case llvm::Mips::T6:   return 14;
    case llvm::Mips::T7:   return 15;
    case llvm::Mips::S0:   return 16;
    case llvm::Mips::S1:   return 17;
    case llvm::Mips::S2:   return 18;
    case llvm::Mips::S3:   return 19;
    case llvm::Mips::S4:   return 20;
    case llvm::Mips::S5:   return 21;
    case llvm::Mips::S6:   return 22;
    case llvm::Mips::S7:   return 23;
    case llvm::Mips::T8:   return 24;
    case llvm::Mips::T9:   return 25;
    case llvm::Mips::K0:   return 26;
    case llvm::Mips::K1:   return 27;
    case llvm::Mips::GP:   return 28;
    case llvm::Mips::SP:   return 29;
    case llvm::Mips::FP:   return 30;
    case llvm::Mips::RA:   return 31;

    default:
      __builtin_trap();
      __builtin_unreachable();
  }
}

unsigned reg_of_idx(unsigned idx) {
  switch (idx) {
    case 0:    return llvm::Mips::ZERO;
    case 1:    return llvm::Mips::AT;
    case 2:    return llvm::Mips::V0;
    case 3:    return llvm::Mips::V1;
    case 4:    return llvm::Mips::A0;
    case 5:    return llvm::Mips::A1;
    case 6:    return llvm::Mips::A2;
    case 7:    return llvm::Mips::A3;
    case 8:    return llvm::Mips::T0;
    case 9:    return llvm::Mips::T1;
    case 10:   return llvm::Mips::T2;
    case 11:   return llvm::Mips::T3;
    case 12:   return llvm::Mips::T4;
    case 13:   return llvm::Mips::T5;
    case 14:   return llvm::Mips::T6;
    case 15:   return llvm::Mips::T7;
    case 16:   return llvm::Mips::S0;
    case 17:   return llvm::Mips::S1;
    case 18:   return llvm::Mips::S2;
    case 19:   return llvm::Mips::S3;
    case 20:   return llvm::Mips::S4;
    case 21:   return llvm::Mips::S5;
    case 22:   return llvm::Mips::S6;
    case 23:   return llvm::Mips::S7;
    case 24:   return llvm::Mips::T8;
    case 25:   return llvm::Mips::T9;
    case 26:   return llvm::Mips::K0;
    case 27:   return llvm::Mips::K1;
    case 28:   return llvm::Mips::GP;
    case 29:   return llvm::Mips::SP;
    case 30:   return llvm::Mips::FP;
    case 31:   return llvm::Mips::RA;

    default:
      __builtin_trap();
      __builtin_unreachable();
  }
}

uint32_t encoding_of_jump_to_reg(unsigned r) {
  switch (r) {
   case llvm::Mips::ZERO: return 0x00000008;
   case llvm::Mips::AT:   return 0x00200008;
   case llvm::Mips::V0:   return 0x00400008;
   case llvm::Mips::V1:   return 0x00600008;
   case llvm::Mips::A0:   return 0x00800008;
   case llvm::Mips::A1:   return 0x00a00008;
   case llvm::Mips::A2:   return 0x00c00008;
   case llvm::Mips::A3:   return 0x00e00008;
   case llvm::Mips::T0:   return 0x01000008;
   case llvm::Mips::T1:   return 0x01200008;
   case llvm::Mips::T2:   return 0x01400008;
   case llvm::Mips::T3:   return 0x01600008;
   case llvm::Mips::T4:   return 0x01800008;
   case llvm::Mips::T5:   return 0x01a00008;
   case llvm::Mips::T6:   return 0x01c00008;
   case llvm::Mips::T7:   return 0x01e00008;
   case llvm::Mips::S0:   return 0x02000008;
   case llvm::Mips::S1:   return 0x02200008;
   case llvm::Mips::S2:   return 0x02400008;
   case llvm::Mips::S3:   return 0x02600008;
   case llvm::Mips::S4:   return 0x02800008;
   case llvm::Mips::S5:   return 0x02a00008;
   case llvm::Mips::S6:   return 0x02c00008;
   case llvm::Mips::S7:   return 0x02e00008;
   case llvm::Mips::T8:   return 0x03000008;
   case llvm::Mips::T9:   return 0x03200008;
   case llvm::Mips::K0:   return 0x03400008;
   case llvm::Mips::K1:   return 0x03600008;
   case llvm::Mips::GP:   return 0x03800008;
   case llvm::Mips::SP:   return 0x03a00008;
   case llvm::Mips::FP:   return 0x03c00008;
   case llvm::Mips::RA:   return 0x03e00008;
   default:
                          __builtin_trap();
                          __builtin_unreachable();
  }
}

#endif

}

#endif
