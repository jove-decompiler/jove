#pragma once
#include "jove/assert.h"

#include <string>
#include <string_view>
#include <vector>
#include <cstdint>

namespace jove {
namespace wine {

std::string convert_to_linux_path(std::string path);
std::string get_prefix(void);

struct stderr_parser {
  const std::string &contents;

  stderr_parser(const std::string &contents) : contents(contents) {}

  long tid_of_NtCreateUserProcess(const char *prog);
  long tid_of_loaddll_exe(const char *prog);

  void
  loaddll_loaded_for_tid(unsigned long tid,
                         std::vector<std::pair<std::string, uint64_t>> &out);
};

inline std::pair<int, int> fd_and_off_of_anon_name(std::string_view s) {
  // looks like "[anon:%d:%u]"
  auto first = s.find(':') ;
  auto second = s.find(':', first + 1);
  auto ending = s.find(']', second + 1);

  const auto first_it = std::next(s.begin(), first);
  const auto second_it = std::next(s.begin(), first);
  const auto ending_it = std::next(s.begin(), first);

  aassert(first != std::string::npos &&
          second != std::string::npos &&
          ending != std::string::npos &&
          ending == (s.size()-1) &&
          std::distance(first_it, second_it) > 0 &&
          std::distance(second_it, ending_it) > 0);

  int a = std::stoi(std::string(s.substr(first + 1, second - first - 1)));
  int b = std::stoi(std::string(s.substr(second + 1, ending - second - 1)));

  return {a, b};
}

}
}
