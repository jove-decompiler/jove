#pragma once
#include <sstream>

namespace jove {

template <bool MT = true>
class CStdOutput final : public std::ostringstream {
  FILE *const filep = nullptr;
public:
  CStdOutput(FILE *filep) : filep(filep) {}

  CStdOutput(const CStdOutput &) = delete;
  CStdOutput(CStdOutput &&) = delete;

  CStdOutput &operator=(const CStdOutput &) = delete;
  CStdOutput &operator=(CStdOutput &&) = delete;

  ~CStdOutput() noexcept override;
};

}
