#include "cstd_output.h"
#define NO_JOVE_ASSERT
#include "jove/assert.h"

namespace jove {

template <bool MT>
CStdOutput<MT>::~CStdOutput() noexcept {
  FILE *const filep = this->filep;
  if (!filep)
    return;

  const int saved_errno = errno;
  auto s = view();

  if constexpr (MT)
    fwrite(s.data(), s.size(), 1, filep);
  else
    fwrite_unlocked(s.data(), s.size(), 1, filep);
}

template class CStdOutput<false>;
template class CStdOutput<true>;

}
