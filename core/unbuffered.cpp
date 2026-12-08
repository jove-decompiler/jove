#include "unbuffered.h"
#include "robust.h"

#include <unistd.h>

namespace jove {

UnbufferedOutput::~UnbufferedOutput() noexcept {
  const int saved_errno = errno;
  auto s = view();

  robust::write(STDOUT_FILENO, s.data(), s.size());
}

}
