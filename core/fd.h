#pragma once
#include "jove/assert.h"
#include "likely.h"
#include "eintr.h"

#include <unistd.h>

namespace jove {

template <bool ConsecutivePair = false>
class _scoped_fd {
  static constexpr unsigned invalid_fd = 0x7fffffffu;

  unsigned fd   : 31 = invalid_fd;
  unsigned flag :  1 = 0;

public:
  _scoped_fd() noexcept = default;

  explicit _scoped_fd(int fd, bool flag = false) noexcept
      : fd(fd < 0 ? invalid_fd : static_cast<unsigned>(fd)),
        flag(flag) {}

  explicit _scoped_fd(_scoped_fd &&other) noexcept
      : fd(other.fd), flag(other.flag) {
    other.fd = invalid_fd;
    other.flag = 0;
  }

  _scoped_fd &operator=(_scoped_fd &&other) noexcept {
    if (this == &other)
      return *this;

    this->close();

    fd = other.fd;
    flag = other.flag;

    other.fd = invalid_fd;
    other.flag = 0;

    return *this;
  }

  _scoped_fd &operator=(int fd_) noexcept {
    this->close();

    fd = fd_ < 0 ? invalid_fd : static_cast<unsigned>(fd_);

    return *this;
  }

  _scoped_fd(const _scoped_fd &) = delete;
  _scoped_fd &operator=(const _scoped_fd &) = delete;

  ~_scoped_fd() noexcept { this->close(); }

  [[clang::always_inline]] explicit operator bool(void) const noexcept {
    return likely(fd != invalid_fd);
  }

  [[clang::always_inline]] bool get_flag(void) const noexcept {
    return flag;
  }

  [[clang::always_inline]] void set_flag(bool value = true) noexcept {
    flag = value;
  }

  template <bool Check = true>
  [[clang::always_inline]] int get(void) const noexcept(false) {
    const unsigned res = fd;

    if constexpr (Check) {
      aassert(res != invalid_fd);
      __builtin_assume(res != invalid_fd);
    } else {
      if (res == invalid_fd)
        return -1;
    }

    return static_cast<int>(res);
  }

  [[nodiscard, clang::always_inline]] int release(void) noexcept {
    const int res = get<false>();

    fd = invalid_fd;
//  flag = 0;

    return res;
  }

  [[clang::always_inline]] void close(void) noexcept {
    if (*this) {
      //
      // "Retrying the close() after a failure return is the wrong thing to do,
      // since this may cause a reused file descriptor from another thread to be
      // closed." - close(2)
      //
      if constexpr (ConsecutivePair)
        (void)::close(static_cast<int>(fd) + 1);

      (void)::close(static_cast<int>(fd));
    }

    fd = invalid_fd;
    flag = 0;
  }

  std::string readlink_path(void) const noexcept(false);
};

using scoped_fd2 = _scoped_fd<true>;
using scoped_fd = _scoped_fd<false>;

static_assert(sizeof(scoped_fd) == 4 && sizeof(scoped_fd2) == 4);

}
