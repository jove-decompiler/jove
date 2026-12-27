#include "jove/jove.h"

namespace jove {

struct link_map {
  /* These first few members are part of the protocol with the debugger.
     This is the same format used in SVR4.  */

  taddr_t l_addr; /* Difference between the address in the ELF file and
                           the addresses in memory.  */
  taddr_t l_name;         /* Absolute file name object was found in.  */
  taddr_t l_ld;  /* Dynamic section of the shared object.  */
  taddr_t l_next, l_prev; /* Chain of loaded objects.  */
};

struct r_debug {
  int r_version; /* Version number for this protocol.  */

  taddr_t r_map; /* Head of the chain of loaded objects.  */

  /* This is the address of a function internal to the run-time linker,
     that will always be called when the linker begins to map in a
     library or unmap it, and again when the mapping change is complete.
     The debugger can set a breakpoint at this address if it wants to
     notice shared object mapping changes.  */
  taddr_t r_brk;
  enum {
    /* This state value describes the mapping change taking place when
       the `r_brk' address is called.  */
    RT_CONSISTENT, /* Mapping change is complete.  */
    RT_ADD,        /* Beginning to add a new object.  */
    RT_DELETE      /* Beginning to remove an object mapping.  */
  } r_state;

  taddr_t r_ldbase; /* Base address the linker is loaded at.  */
};

static inline const char *description_of_rstate(unsigned state) {
  static const char *const lookup_table[3] = {
    "RT_CONSISTENT",
    "RT_ADD",
    "RT_DELETE"
  };

  state &= 3u;

  return lookup_table[state];
}

}
