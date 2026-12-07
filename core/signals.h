#pragma once
#include <boost/scope/defer.hpp>

#include <functional>
#include <algorithm>

#include <signal.h>

namespace jove {

static inline void block_signals(std::function<void(void)> f) {
  sigset_t sigmask, oldmask;

  ::sigfillset(&sigmask);
  ::sigprocmask(SIG_BLOCK, &sigmask, &oldmask); /* block em */

  BOOST_SCOPE_DEFER [&] { 
    ::sigprocmask(SIG_SETMASK, &oldmask, nullptr); /* unblock em */
  };

  f();
}

static bool is_stopping_signal(int sig) {
  static constexpr unsigned M = std::max<unsigned>({0u
#define STOPSIG(s) ,s
#include "stopping_signals.h.inc"
                                         });
  static const bool lookup_arr[M+1] = {
    [0 ... M] = false,

#define STOPSIG(s) [s] = true,
#include "stopping_signals.h.inc"
  };

  return sig < ARRAY_SIZE(lookup_arr) && lookup_arr[sig];
}

}
