#include "cstd_output.h"
#define NO_JOVE_ASSERT
#include "jove/assert.h"

namespace jove {

CStdOutput::~CStdOutput() noexcept {
  FILE *filep = this->filep;
  assert(filep);

  const int saved_errno = errno;
  auto s = view();

  fwrite(s.data(), s.size(), 1, filep);
}

}
