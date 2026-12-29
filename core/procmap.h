#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include <unistd.h>

namespace jove {

struct proc_map_t {
  uint64_t beg = ~0ul;
  uint64_t end = ~0ul;
  uint64_t off = ~0ul;

  bool r, w, x; /* unix permissions */
  bool p;       /* private memory? (i.e. not shared) */

  std::string nm;

  bool operator==(const proc_map_t &pm) const { return beg == pm.beg && end == pm.end; }
  bool operator<(const proc_map_t &pm) const { return beg < pm.beg; }
};

using proc_map_table_t = std::vector<struct proc_map_t>;

bool load_proc_maps(pid_t child, proc_map_table_t &out, std::string &maps);

}
