#define JOVE_BPF

#include "emulate.bpf.h"
#include "jove/jove.h"
#include "jove/macros.h"

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#if 0
//#include "vmlinux.h"
#else
//typedef uint64_t __u64;
typedef __u64 u64;
typedef uint32_t __u32;
typedef int32_t s32;
typedef uint32_t u32;
//typedef __32 u32;

struct user_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};

typedef struct user_pt_regs bpf_user_pt_regs_t;

struct frame_record {
    u64 fp;
    u64 lr;
};

struct frame_record_meta {
    struct frame_record record;
    u64 type;
};

struct pt_regs {
    union {
        struct user_pt_regs user_regs;
        struct {
            u64 regs[31];
            u64 sp;
            u64 pc;
            u64 pstate;
        };
    };
    u64 orig_x0;
    s32 syscallno;
    u32 pmr;
    u64 sdei_ttbr1;
    struct frame_record_meta stackframe;
};
#endif

#include <boost/preprocessor.hpp>
#include <boost/preprocessor/cat.hpp>
#include <boost/preprocessor/repetition/repeat.hpp>
#include <boost/preprocessor/repetition/repeat_from_to.hpp>
#include <boost/preprocessor/seq/elem.hpp>
#include <boost/preprocessor/seq/enum.hpp>
#include <boost/preprocessor/seq/for_each_i.hpp>
#include <boost/preprocessor/seq/for_each_product.hpp>
#include <boost/preprocessor/seq/seq.hpp>
#include <boost/preprocessor/tuple/elem.hpp>

#define GET_INSTRINFO_ENUM
#include "LLVMGenInstrInfo.hpp"

#define GET_REGINFO_ENUM
#include "LLVMGenRegisterInfo.hpp"

__attribute__((unused)) static const unsigned Reg0 = 0;
__attribute__((unused)) static const unsigned Reg1 = 0;
__attribute__((unused)) static const unsigned Reg2 = 0;
__attribute__((unused)) static const unsigned Reg3 = 0;
__attribute__((unused)) static const unsigned Reg4 = 0;
__attribute__((unused)) static const unsigned RetReg0 = 0;
__attribute__((unused)) static const unsigned DelaySlotOpcode = 0;

#include "emulate.cpp.inc"

char LICENSE[] SEC("license") = "GPL";

#undef JOVE_BPF
