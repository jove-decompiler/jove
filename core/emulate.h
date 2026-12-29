#pragma once
#include "jove/jove.h"
#include "emulate.bpf.h"
#include "ptrace.h"
#include "parking.h"
#include "disas.h"
#include "tool.h"
#include "B.h"

#include <boost/unordered/unordered_flat_map.hpp>

#if 1
#include <llvm/MC/MCInst.h>
#else
namespace llvm {
class MCInst;
}
#endif

struct jove_bpf;

// FIXME
struct ptrace_bpf_config {
    __u32 prog_fd;
    __u32 flags;
    __u64 cookie;
};
#define PTRACE_BPF_REGISTER   0x4213
#define PTRACE_BPF_UNREGISTER 0x4214
#define PTRACE_BPF_SET_RINGBUF 0x4215

namespace jove {

struct BootstrapTool;

struct essential_t;
struct ptrace_emulator_t;

using single_step_proc_t = uintptr_t
#if !defined(__x86_64__) && defined(__i386__)
    __attribute__((regparm(3)))
#endif
    (*)(ptrace::target_tracee_state_t &,
        essential_t &,
        ptrace_emulator_t &);

struct __attribute__((packed)) essential_t {
  single_step_proc_t single_step_proc;
  basic_block_index_t BBIdx = invalid_basic_block_index;
  taddr_t TermAddr;

  //
  // the following variables are cached for performance reasons.
  //
  unsigned BIdx : 19;
  unsigned TT   : 3; /* terminator type */
  unsigned IC   : 1; /* is call? */
  unsigned LJ   : 1; /* longjmp? */
  unsigned OD   : 1; /* (nonzero) out degree? */
  unsigned DT   : 1; /* (has) dynamic target? */
  unsigned IL   : 6; /* instruction length */

  cookie_t cookie;
};

struct unsupported_opcode_exception {};

struct ptrace_emulation {
  [[noinline]]
  static std::pair<single_step_proc_t, const char *>
  load_single_step_proc(essential_t &,
                        llvm::MCInst &
#if defined(__mips64) || defined(__mips__)
                       ,llvm::MCInst &
#endif
  );
};

struct ptrace_emulator_t : public VerboseThing {
  BootstrapTool &tool;
  disas_t &disas;
  struct jove_bpf *pbpf = nullptr;

  boost::unordered_flat_map<std::string_view, int> BPFProgramFDs;

  //
  // code cave size
  //
  static constexpr unsigned N =
#if 0
#if defined(__x86_64__) || defined(__i386__)
      16
#elif defined(__aarch64__)
      4
#elif defined(__mips64) || defined(__mips__)
      32 * 2 * sizeof(ptrace::word)
#else
#error
#endif
#else
      ARRAY_SIZE(ParkingInsn)
#endif
      ;

  uintptr_t ExecutableRegionAddress = 0;

#if defined(TARGET_I386)
  uint32_t ss_base = ~0u;
  uint32_t cs_base = ~0u;
  uint32_t ds_base = ~0u;
  uint32_t es_base = ~0u;
  uint32_t fs_base = ~0u;
  uint32_t gs_base = ~0u;
#endif

  ptrace_emulator_t(BootstrapTool &, disas_t &);

  void Reset(void) {
    this->ExecutableRegionAddress = 0x0;

#if defined(TARGET_I386)
    this->ss_base = ~0u;
    this->cs_base = ~0u;
    this->ds_base = ~0u;
    this->es_base = ~0u;
    this->fs_base = ~0u;
    this->gs_base = ~0u;
#endif
  }
};

struct __attribute__((packed)) trapped_t {
  using essential_t = essential_t;
  essential_t essential;

  trapped_t(disas_t &disas,
            const taddr_t termpc,
            const taddr_t TermAddr,
            const void *Ptr,
            const int mem_fd,
            const bool Tracer,
            const pid_t _tracer_pid,
            const bool  _tracer_bpfbrk,
    ptrace_emulator_t * _tracer_pemu) noexcept(false);

  trapped_t(const trapped_t &) = delete;
  trapped_t(trapped_t &&other) : essential(other.essential) {}

  trapped_t &operator=(const trapped_t &) = delete;
  trapped_t &operator=(trapped_t &&other) {
    this->essential = other.essential;
    return *this;
  }
};

#if defined(__mips64) || defined(__mips__)
uint32_t code_cave_idx_of_reg(unsigned);
unsigned reg_of_idx(unsigned);
uint32_t encoding_of_jump_to_reg(unsigned);
#endif

}
