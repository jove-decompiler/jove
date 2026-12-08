#pragma once
#include <sstream>

namespace jove {

class UnbufferedOutput final : public std::ostringstream {
public:
  UnbufferedOutput() = default;

  UnbufferedOutput(const UnbufferedOutput &) = delete;
  UnbufferedOutput(UnbufferedOutput &&) = delete;

  UnbufferedOutput &operator=(const UnbufferedOutput &) = delete;
  UnbufferedOutput &operator=(UnbufferedOutput &&) = delete;

  ~UnbufferedOutput() noexcept override;
};

}
