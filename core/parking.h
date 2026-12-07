#pragma once
#include "jove/jove.h"

namespace jove {

static const uint8_t ParkingInsn[] = {
#if defined(TARGET_MIPS32) || defined(TARGET_MIPS64)
#ifdef TARGET_WORDS_BIGENDIAN
    0x10, 0x00, 0xff, 0xff, /* b . */
#else
    0xff, 0xff, 0x00, 0x10, /* b . */
#endif
    0x00, 0x00, 0x00, 0x00  /* nop (delay slot) */
#elif defined(TARGET_X86_64) || defined(TARGET_I386)
    0xeb, 0xfe              /* jmp . */
#elif defined(TARGET_AARCH64)
    0x00, 0x00, 0x00, 0x14  /* b . */
#else
#error Unsupported architecture
#endif
};

constexpr unsigned ParkingInsnLen = ARRAY_SIZE(ParkingInsn);

}
