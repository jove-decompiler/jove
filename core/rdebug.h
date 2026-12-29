#pragma once
#include "jove/jove.h"

namespace jove {

struct r_debug_t {
  bool Found = false;

  taddr_t va = 0;
  taddr_t brk_pc = 0;
  int last_state = -1;

  void Reset(void) {
    Found = false;

    va = 0;
    brk_pc = 0;
    last_state = -1;
  }
};

}
