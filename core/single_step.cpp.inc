#if !defined(JOVE_SINGLESTEP_OPCODE) ||                                        \
    (!defined(JOVE_SINGLESTEP_PARAMETERS) &&                                   \
     !defined(JOVE_SINGLESTEP_NO_PARAMS))
#error
#endif

#define JOVE_PARAM_DECL(r, data, i, elem)                                      \
  BOOST_PP_COMMA_IF(i)                                                         \
  BOOST_PP_TUPLE_ELEM(2, 0, elem) /* Type */                                   \
  /* space */                                                                  \
  BOOST_PP_TUPLE_ELEM(2, 1, elem) /* Name */

#define JOVE_SINGLESTEP_PARAMS_DECL                                            \
  BOOST_PP_SEQ_FOR_EACH_I(JOVE_PARAM_DECL, _, JOVE_SINGLESTEP_PARAMETERS)

#ifndef JOVE_BPF
#define __program_counter() tracee_state.program_counter()
#define __stack_pointer() regs.stack_pointer()
#else
#define poke(...) /* TODO */
#endif

#ifdef JOVE_SINGLESTEP_NO_PARAMS
template <unsigned Opcode>
#else
template <unsigned Opcode, JOVE_SINGLESTEP_PARAMS_DECL>
#endif
__attribute__((flatten))
#if !defined(__x86_64__) && defined(__i386__)
__attribute__((regparm(3)))
#endif
static taddr_t BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_proc)(
#ifdef JOVE_BPF
    struct pt_regs *pregs
#else
    ptrace::target_tracee_state_t &tracee_state,
    trapped_t::essential_t &essential,
    ptrace_emulator_t &emu
#endif
) noexcept {
#ifdef JOVE_BPF
  jove::bootstrap_bpf_event *pe =
      (jove::bootstrap_bpf_event *)bpf_mm_ringbuf_reserve(
          sizeof(jove::bootstrap_bpf_event), 0);
  if (!pe)
    return 1;
  jove::bootstrap_bpf_event &e = *pe;

  const __u64 the_cookie = bpf_get_attach_cookie(pregs);
#endif

  auto &regs =
#ifdef JOVE_BPF
      *pregs
#else
      tracee_state
#endif
      ;

  const jove::cookie_t &cookie =
#ifdef JOVE_BPF
      *((jove::cookie_t *)&the_cookie);
#else
      essential.cookie
#endif
  ;

  unsigned IL =
#if JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH == 0
      JOVE_INST_MAX_LEN
#else
      essential.IL
#endif
      ;

  const taddr_t savedpc = __program_counter();

#ifdef JOVE_BPF
  e.src = savedpc;
#endif

  const taddr_t nextpc = savedpc + static_cast<taddr_t>(IL);
#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
  const taddr_t nextnextpc = nextpc + 4;
#endif

#if !defined(TARGET_AARCH64)
  auto LoadAddr = [&](taddr_t addr) -> taddr_t {
    try {
      taddr_t res = 0;
      ssize_t got = emu.tool.peek(addr, (uint8_t *)&res, sizeof(res));
      assert(got == sizeof(res));
      return res;
    } catch (const ptrace::tracer_exception &x) {}
    abort();
  };
#endif

  auto RegValue = [&](unsigned llreg) -> taddr_t {
    switch (llreg) {
#if defined(TARGET_X86_64)
    case llvm::X86::RAX:
      return regs.rax;
    case llvm::X86::RBP:
      return regs.rbp;
    case llvm::X86::RBX:
      return regs.rbx;
    case llvm::X86::RCX:
      return regs.rcx;
    case llvm::X86::RDI:
      return regs.rdi;
    case llvm::X86::RDX:
      return regs.rdx;
    case llvm::X86::RIP:
      return nextpc;
    case llvm::X86::RSI:
      return regs.rsi;
    case llvm::X86::RSP:
      return regs.rsp;

#define __REG_CASE(n, i, data)                                                 \
  case BOOST_PP_CAT(llvm::X86::R, i):                                          \
    return BOOST_PP_CAT(regs.r, i);

BOOST_PP_REPEAT_FROM_TO(8, 16, __REG_CASE, void)

#undef __REG_CASE

#elif defined(TARGET_I386)

    case llvm::X86::EAX:
      return regs.eax;
    case llvm::X86::EBP:
      return regs.ebp;
    case llvm::X86::EBX:
      return regs.ebx;
    case llvm::X86::ECX:
      return regs.ecx;
    case llvm::X86::EDI:
      return regs.edi;
    case llvm::X86::EDX:
      return regs.edx;
    case llvm::X86::EIP:
      return nextpc;
    case llvm::X86::ESI:
      return regs.esi;
    case llvm::X86::ESP:
      return regs.esp;

    //
    // for segment registers, return the base address of the segment descriptor
    // which they reference (bits 15-3)
    //
#define SEGREG_CASE(name, ucname)                                              \
  case llvm::X86::ucname: {                                                    \
    taddr_t base = emu.BOOST_PP_CAT(name,_base);                               \
    if (unlikely(!(~base)))                                                    \
      emu.BOOST_PP_CAT(name,_base) = base =                                    \
          ptrace::segment_address_of_selector(emu.tool._child,                 \
                                              regs.BOOST_PP_CAT(x,name));       \
    return base;                                                               \
  }

    SEGREG_CASE(ss, SS)
    SEGREG_CASE(cs, CS)
    SEGREG_CASE(ds, DS)
    SEGREG_CASE(es, ES)
    SEGREG_CASE(fs, FS)
    SEGREG_CASE(gs, GS)

#undef SEGREG_CASE

#elif defined(TARGET_AARCH64)

#define __REG_CASE(n, i, data)                                                 \
  case BOOST_PP_CAT(llvm::AArch64::X, i):                                      \
    return regs.regs[i];

BOOST_PP_REPEAT(29, __REG_CASE, void)

#undef __REG_CASE

    case llvm::AArch64::FP:
      return regs.regs[29];
    case llvm::AArch64::LR:
      return regs.regs[30];
    case llvm::AArch64::SP:
      return regs.sp;

#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)

    case llvm::Mips::ZERO: assert(regs.regs[0] == 0); return regs.regs[0];
    case llvm::Mips::AT: return regs.regs[1];
    case llvm::Mips::V0: return regs.regs[2];
    case llvm::Mips::V1: return regs.regs[3];
    case llvm::Mips::A0: return regs.regs[4];
    case llvm::Mips::A1: return regs.regs[5];
    case llvm::Mips::A2: return regs.regs[6];
    case llvm::Mips::A3: return regs.regs[7];
    case llvm::Mips::T0: return regs.regs[8];
    case llvm::Mips::T1: return regs.regs[9];
    case llvm::Mips::T2: return regs.regs[10];
    case llvm::Mips::T3: return regs.regs[11];
    case llvm::Mips::T4: return regs.regs[12];
    case llvm::Mips::T5: return regs.regs[13];
    case llvm::Mips::T6: return regs.regs[14];
    case llvm::Mips::T7: return regs.regs[15];
    case llvm::Mips::S0: return regs.regs[16];
    case llvm::Mips::S1: return regs.regs[17];
    case llvm::Mips::S2: return regs.regs[18];
    case llvm::Mips::S3: return regs.regs[19];
    case llvm::Mips::S4: return regs.regs[20];
    case llvm::Mips::S5: return regs.regs[21];
    case llvm::Mips::S6: return regs.regs[22];
    case llvm::Mips::S7: return regs.regs[23];
    case llvm::Mips::T8: return regs.regs[24];
    case llvm::Mips::T9: return regs.regs[25];


    case llvm::Mips::GP: return regs.regs[28];
    case llvm::Mips::SP: return regs.regs[29];
    case llvm::Mips::FP: return regs.regs[30];
    case llvm::Mips::RA: return regs.regs[31];

#else
#error
#endif

    default:
#ifdef JOVE_BPF
      return ~0UL;
#else
      __builtin_trap();
      __builtin_unreachable();
#endif
    }
  };

#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
  auto emulate_delay_slot = [&](const unsigned r) -> taddr_t {
    if constexpr (DelaySlotOpcode == llvm::Mips::INSTRUCTION_LIST_END) {
      unsigned idx = code_cave_idx_of_reg(r);
      uintptr_t jumpr_insn_addr = emu.ExecutableRegionAddress +
                                  idx * (2 * sizeof(ptrace::word));
      uintptr_t delay_slot_addr = jumpr_insn_addr + 4;

      if (sizeof(ptrace::word) == 8) {
        uint32_t insns[2] = {encoding_of_jump_to_reg(reg_of_idx(idx)),
                             cookie.DelaySlotInsn};

        static_assert(sizeof(insns) == 8);

        ptrace::word the_poke;
        __builtin_memcpy_inline(&the_poke, &insns[0], sizeof(the_poke));
        ptrace::pokedata(emu.tool._child, jumpr_insn_addr, the_poke);
      } else if constexpr (sizeof(ptrace::word) == 4) {
        ptrace::pokedata(emu.tool._child, delay_slot_addr,
                         cookie.DelaySlotInsn);
      } else {
        __compiletime_unreachable();
      }

      return jumpr_insn_addr;
    }

    __compiletime_unreachable();
  };

#else

  auto emulate = [&](void) -> taddr_t {
#if defined(TARGET_X86_64)
    if constexpr (Opcode == llvm::X86::JMP64r ||
                  Opcode == llvm::X86::CALL64r) {
      return RegValue(Reg0);
    }

    if constexpr (Opcode == llvm::X86::JMP64m ||
                  Opcode == llvm::X86::CALL64m) {
      unsigned x_r = Reg0;
      unsigned y_r = Reg2;

      long x = x_r == llvm::X86::NoRegister ? 0L : RegValue(x_r);
      long A = cookie.Scale;
      long y = y_r == llvm::X86::NoRegister ? 0L : RegValue(y_r);
      long B = cookie.Disp;

      return LoadAddr(x + A * y + B);
    }

    if constexpr (Opcode == llvm::X86::RET64) {
      uintptr_t res = LoadAddr(RegValue(RetReg0));
      regs.rsp += (8 + cookie.Disp);
      return res;
    }

#elif defined(TARGET_I386)
    if constexpr (Opcode == llvm::X86::JMP32r ||
                  Opcode == llvm::X86::CALL32r) {
      return RegValue(Reg0);
    }

    if constexpr (Opcode == llvm::X86::JMP32m ||
                  Opcode == llvm::X86::CALL32m) {
      if (Reg0 == llvm::X86::NoRegister &&
          Reg2 == llvm::X86::NoRegister &&
          Reg4 == llvm::X86::NoRegister) {
        return LoadAddr(static_cast<uint32_t>(cookie.Disp));
      }

      uint32_t disp   = static_cast<uint32_t>(static_cast<uint64_t>(cookie.Disp));
      uint32_t base  = Reg0 == llvm::X86::NoRegister ? UINT32_C(0) : static_cast<uint32_t>(RegValue(Reg0));
      uint32_t index = Reg2 == llvm::X86::NoRegister ? UINT32_C(0) : static_cast<uint32_t>(RegValue(Reg2));
      uint32_t scale = static_cast<uint32_t>(static_cast<int32_t>(cookie.Scale));
      uint32_t seg = Reg4 == llvm::X86::NoRegister ? UINT32_C(0) : static_cast<uint32_t>(RegValue(Reg4));

      uint32_t ea = static_cast<uint32_t>(base + scale * index + disp);

      return LoadAddr(ea + seg);
    }

    if constexpr (Opcode == llvm::X86::RET32) {
      const uint32_t sp = regs.esp;

      uint32_t res = LoadAddr(sp);
      *reinterpret_cast<uint32_t *>(&regs.esp) = sp + 4u;
      return res;
    }

    if constexpr (Opcode == llvm::X86::RETI32) {
      const uint32_t sp = regs.esp;

      uint32_t res = LoadAddr(sp);
      *reinterpret_cast<uint32_t *>(&regs.esp) = sp + 4u + static_cast<uint32_t>(static_cast<int32_t>(cookie.Disp));
      return res;
    }

#elif defined(TARGET_AARCH64)

    if constexpr (Opcode == llvm::AArch64::BR ||
                  Opcode == llvm::AArch64::BLR)
      return RegValue(Reg0);

    if constexpr (Opcode == llvm::AArch64::BL)
      return savedpc + static_cast<int64_t>(cookie.PCOff)*INT64_C(4);

    if constexpr (Opcode == llvm::AArch64::RET)
      return RegValue(RetReg0 == llvm::AArch64::NoRegister ? llvm::AArch64::LR
                                                           : RetReg0);

#else
#error
#endif

    __compiletime_unreachable();
  };
#endif

#if 1
  auto emulate_call = [&](void) -> void {
#if defined(TARGET_X86_64) || defined(TARGET_I386)
    const taddr_t newsp =
        static_cast<taddr_t>(__stack_pointer()) - sizeof(taddr_t);
    __stack_pointer() = newsp;
    try {
      auto wrote = emu.tool.poke(
          newsp, reinterpret_cast<const uint8_t *>(&nextpc), sizeof(nextpc));
      assert(wrote == sizeof(nextpc));
      return;
    } catch (const ptrace::tracer_exception &) {
    }
    abort();
#elif defined(TARGET_AARCH64)
    regs.regs[30 /* lr */] = nextpc;
#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
    regs.regs[31 /* ra */] = nextnextpc;
#else
#error
#endif
  };
#endif

  //
  // determine the target address of the indirect control transfer and update
  // program counter accordingly
  //
  const taddr_t TargetAddr = ({
#if defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
    const unsigned r = Reg0;
    const taddr_t TheTargetAddr = RegValue(r) & ~1UL;
    __program_counter() = emulate_delay_slot(r);
    TheTargetAddr;
#else
    emulate();
#endif
  });

#ifdef JOVE_BPF
  __program_counter() = TargetAddr;
  e.dst = TargetAddr;
#endif

#if 1
  switch (Opcode) {
  default:
    break;
#if defined(TARGET_X86_64)
  case llvm::X86::CALL64m:
  case llvm::X86::CALL64r:
#elif defined(TARGET_I386)
  case llvm::X86::CALL32m:
  case llvm::X86::CALL32r:
#elif defined(TARGET_AARCH64)
  case llvm::AArch64::BLR:
  case llvm::AArch64::BL:
#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
  case llvm::Mips::JALR:
#else
#error
#endif
//  assert(cookie.IC);
    emulate_call();
    break;
  }
#endif

#ifdef JOVE_BPF
  bpf_ringbuf_submit(&e, BPF_RB_FORCE_WAKEUP);
  return 0;
#endif

  return TargetAddr;
}

#ifdef JOVE_BPF
#include "load_single_step.cpp.inc"
#endif

#undef JOVE_SINGLESTEP_OPCODE
#undef JOVE_SINGLESTEP_PARAMETERS
#undef JOVE_SINGLESTEP_NO_PARAMS
