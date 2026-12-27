using RegValue_t = unsigned long long;

using llvm::AArch64::NoRegister;
using llvm::AArch64::X0;
using llvm::AArch64::X1;
using llvm::AArch64::X2;
using llvm::AArch64::X3;
using llvm::AArch64::X4;
using llvm::AArch64::X5;
using llvm::AArch64::X6;
using llvm::AArch64::X7;
using llvm::AArch64::X8;
using llvm::AArch64::X9;
using llvm::AArch64::X10;
using llvm::AArch64::X11;
using llvm::AArch64::X12;
using llvm::AArch64::X13;
using llvm::AArch64::X14;
using llvm::AArch64::X15;
using llvm::AArch64::X16;
using llvm::AArch64::X17;
using llvm::AArch64::X18;
using llvm::AArch64::X19;
using llvm::AArch64::X20;
using llvm::AArch64::X21;
using llvm::AArch64::X22;
using llvm::AArch64::X23;
using llvm::AArch64::X24;
using llvm::AArch64::X25;
using llvm::AArch64::X26;
using llvm::AArch64::X27;
using llvm::AArch64::X28;
using llvm::AArch64::FP;
using llvm::AArch64::LR;
using llvm::AArch64::SP;

#ifdef JOVE_BPF
#define __program_counter() regs.pc
#define __stack_pointer() regs.sp
#endif

#define REG_POSSIBILITIES \
    (NoRegister) \
    (X0)  \
    (X1)  \
    (X2)  \
    (X3)  \
    (X4)  \
    (X5)  \
    (X6)  \
    (X7)  \
    (X8)  \
    (X9)  \
    (X10) \
    (X11) \
    (X12) \
    (X13) \
    (X14) \
    (X15) \
    (X16) \
    (X17) \
    (X18) \
    (X19) \
    (X20) \
    (X21) \
    (X22) \
    (X23) \
    (X24) \
    (X25) \
    (X26) \
    (X27) \
    (X28) \
    (FP)  \
    (LR)  \
    (SP)

#define JOVE_PARAM_DOMAIN_RetReg0 REG_POSSIBILITIES
#define JOVE_PARAM_DOMAIN_Reg0 REG_POSSIBILITIES

#define JOVE_SINGLESTEP_OPCODE BR
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, Reg0))
#include "single_step.cpp.inc"

#define JOVE_SINGLESTEP_OPCODE BLR
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, Reg0))
#include "single_step.cpp.inc"

#define JOVE_SINGLESTEP_OPCODE RET
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, RetReg0))
#include "single_step.cpp.inc"

#define JOVE_SINGLESTEP_OPCODE BL
#define JOVE_SINGLESTEP_NO_PARAMS
#include "single_step.cpp.inc"

#ifndef JOVE_BPF

std::pair<single_step_proc_t, const char *>
ptrace_emulation::load_single_step_proc(trapped_t::essential_t &essential,
                                        llvm::MCInst &Inst) {
  switch (Inst.getOpcode()) {
#define JOVE_SINGLESTEP_OPCODE BR
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, Reg0))
  case llvm::AArch64::JOVE_SINGLESTEP_OPCODE:
      assert(Inst.getNumOperands() == 1);
      assert(Inst.getOperand(0).isReg());

#include "load_single_step.cpp.inc"
      return JOVE_SINGLESTEP_MAP.at(JOVE_SINGLESTEP_MAP_KEY_TYPE(
                                    Inst.getOperand(0).getReg()
      ));
#undef JOVE_SINGLESTEP_OPCODE

#define JOVE_SINGLESTEP_OPCODE BLR
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, Reg0))
  case llvm::AArch64::JOVE_SINGLESTEP_OPCODE:
      assert(Inst.getNumOperands() == 1);
      assert(Inst.getOperand(0).isReg());

#include "load_single_step.cpp.inc"
      return JOVE_SINGLESTEP_MAP.at(JOVE_SINGLESTEP_MAP_KEY_TYPE(
                                    Inst.getOperand(0).getReg()
      ));
#undef JOVE_SINGLESTEP_OPCODE

#define JOVE_SINGLESTEP_OPCODE RET
#define JOVE_SINGLESTEP_PARAMETERS \
  ((unsigned, RetReg0))
  case llvm::AArch64::JOVE_SINGLESTEP_OPCODE:
      assert(Inst.getNumOperands() == 0 ||
             (Inst.getNumOperands() == 1 &&
              Inst.getOperand(0).isReg()));

#include "load_single_step.cpp.inc"
      return JOVE_SINGLESTEP_MAP.at(JOVE_SINGLESTEP_MAP_KEY_TYPE(
          Inst.getNumOperands() == 0 ? llvm::AArch64::LR
                                     : Inst.getOperand(0).getReg()
      ));
#undef JOVE_SINGLESTEP_OPCODE

#define JOVE_SINGLESTEP_OPCODE BL
#define JOVE_SINGLESTEP_NO_PARAMS
  case llvm::AArch64::JOVE_SINGLESTEP_OPCODE: {
    assert(Inst.getNumOperands() == 1);
    assert(Inst.getOperand(0).isImm());

    essential.cookie.PCOff = Inst.getOperand(0).getImm();
    return std::make_pair(&single_step_BL_proc<llvm::AArch64::BL>, "single_step_BL");
  }
#undef JOVE_SINGLESTEP_OPCODE
  }

  throw unsupported_opcode_exception();
}

#endif
