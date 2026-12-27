#pragma once
#include "jove/jove.h"
#include <stdint.h>

namespace jove {

// because the ringbuffer is per mm_struct, we can get away without storing the
// thread ID for the samples.
struct bootstrap_bpf_event {
  uint64_t src, dst;
};

struct __attribute__((packed)) cookie_t {
#if defined(TARGET_X86_64) || defined(TARGET_I386)
  int32_t Disp;
  int32_t Scale;
#elif defined(TARGET_AARCH64)
  int32_t PCOff;
#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
  uint32_t DelaySlotInsn;
#endif
};

static_assert(sizeof(cookie_t) <= sizeof(uint64_t));

}
