#pragma once

#if defined(TARGET_X86_64)
#define TARGET_SHORT_NAME "x64"
#elif defined(TARGET_I386)
#define TARGET_SHORT_NAME "x86"
#elif defined(TARGET_AARCH64)
#define TARGET_SHORT_NAME "arm64"
#elif defined(TARGET_MIPS64)
#define TARGET_SHORT_NAME "mips64el"
#elif defined(TARGET_MIPS32) && defined(TARGET_MIPSEL)
#define TARGET_SHORT_NAME "mipsel"
#elif defined(TARGET_MIPS32) && defined(TARGET_MIPS)
#define TARGET_SHORT_NAME "mips"
#else
#error
#endif

#if defined(TARGET_X86_64)
#define JOVE_LLVMINST_TARGET X86
#elif defined(TARGET_I386)
#define JOVE_LLVMINST_TARGET X86
#elif defined(TARGET_AARCH64)
#define JOVE_LLVMINST_TARGET AArch64
#elif defined(TARGET_MIPS64)
#define JOVE_LLVMINST_TARGET Mips
#elif defined(TARGET_MIPS32)
#define JOVE_LLVMINST_TARGET Mips
#else
#error
#endif

#if defined(TARGET_X86_64)
#define JOVE_INST_MAX_LEN 16
#elif defined(TARGET_I386)
#define JOVE_INST_MAX_LEN 16
#elif defined(TARGET_AARCH64)
#define JOVE_INST_MAX_LEN 4
#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
#define JOVE_INST_MAX_LEN 4
#else
#error
#endif

#if defined(TARGET_X86_64)
#define JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH 1
#elif defined(TARGET_I386)
#define JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH 1
#elif defined(TARGET_AARCH64)
#define JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH 0
#elif defined(TARGET_MIPS64) || defined(TARGET_MIPS32)
#define JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH 0
#else
#error
#endif

#if defined(TARGET_X86_64)
#define JOVE_IS_TARGET_32 0
#elif defined(TARGET_I386)
#define JOVE_IS_TARGET_32 1
#elif defined(TARGET_AARCH64)
#define JOVE_IS_TARGET_32 0
#elif defined(TARGET_MIPS64)
#define JOVE_IS_TARGET_32 0
#elif defined(TARGET_MIPS32)
#define JOVE_IS_TARGET_32 1
#else
#error
#endif

#ifdef __cplusplus
constexpr unsigned IsMIPSTarget =
#if defined(TARGET_MIPS32) || defined(TARGET_MIPS64)
    1
#else
    0
#endif
    ;

constexpr unsigned IsMips64elTarget =
#if defined(TARGET_MIPS64)
    1
#else
    0
#endif
    ;

constexpr unsigned IsX86Target =
#if defined(TARGET_I386) || defined(TARGET_X86_64)
    1
#else
    0
#endif
    ;

constexpr unsigned IsAArch64Target =
#if defined(TARGET_AARCH64)
    1
#else
    0
#endif
    ;

constexpr bool IsTarget32 = JOVE_IS_TARGET_32 == 1;
constexpr bool IsTarget64 = JOVE_IS_TARGET_32 == 0;

static_assert(IsTarget32 || IsTarget64);
constexpr bool IsTargetLittleEndian =
#if defined(TARGET_MIPS32) && defined(TARGET_MIPS)
    false
#else
    true
#endif
    ;

constexpr bool AreTargetInsnsVariableLength =
    JOVE_ARE_TARGET_INSNS_VARIABLE_LENGTH == 1;

constexpr unsigned MaxInstLen = JOVE_INST_MAX_LEN;

constexpr const char *TargetStaticLinkerEmulation(bool IsCOFF) {
  if (IsCOFF) {
    return
#if defined(TARGET_X86_64)
        "i386pep"
#elif defined(TARGET_I386)
        "i386pe"
#else
        ""
#endif
        ;
  } else {
    return
#if defined(TARGET_X86_64)
        "elf_x86_64"
#elif defined(TARGET_I386)
        "elf_i386"
#elif defined(TARGET_AARCH64)
        "aarch64linux"
#elif defined(TARGET_MIPS64)
        "elf64ltsmip"
#elif defined(TARGET_MIPS32) && defined(TARGET_MIPSEL)
        "elf32ltsmip"
#elif defined(TARGET_MIPS32) && defined(TARGET_MIPS)
        "elf32btsmip"
#else
#error
#endif
        ;
  }
}
#endif

#ifdef JOVE_BPF
typedef
#if JOVE_IS_TARGET_32 == 1
    unsigned int
#else
    unsigned long long
#endif
        taddr_t;

#if JOVE_IS_TARGET_32 == 1
static_assert(sizeof(taddr_t) == 4);
#else
static_assert(sizeof(taddr_t) == 8);
#endif
#endif
