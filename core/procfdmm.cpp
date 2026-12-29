#include "dynamic_tracer.h"
#define NO_JOVE_ASSERT
#include "jove/assert.h"
#include <asm/auxvec.h>

namespace jove {

ProcFdMM &SafeProcFdMM_t::Entry(pid_t pid) {
  auto it = this->Map.find(pid);
  if (it == this->Map.end()) {
    const std::string base_of_path = "/proc/" + std::to_string(pid) + '/';

    //
    // compat
    //
    bool is_target = true;

#if defined(TARGET_X86_64) || defined(TARGET_AARCH64) || defined(TARGET_MIPS64)
    static_assert(sizeof(void *) == 8);

    std::array<uint32_t, 2> words;

    std::string path_to_auxv = base_of_path + "auxv";
    scoped_fd auxv_fd(sys::retry_eintr(::open, path_to_auxv.c_str(), O_RDONLY | O_CLOEXEC));
    aassert(robust::read(auxv_fd.get(), &words[0], 8) == 8);

    bool Match = false;
#if !defined(AT_SYSINFO) && !defined(AT_SYSINFO_EHDR)
#error
#endif

#ifdef AT_SYSINFO
    Match = Match || (words[0] == AT_SYSINFO);
#endif
#ifdef AT_SYSINFO_EHDR
    Match = Match || (words[0] == AT_SYSINFO_EHDR);
#endif
    aassert(Match);

    const bool compat = words[1] != 0;
    is_target = !compat;
#else
#if !(defined(TARGET_I386) || defined(TARGET_MIPS32))
#error
#endif
#endif

    //
    // maps
    //
    std::string path_to_maps = base_of_path + "maps";
    scoped_fd maps(sys::retry_eintr(::open, path_to_maps.c_str(), O_RDONLY | O_CLOEXEC));
    aassert(maps);

    //
    // mem
    //
    std::string path_to_mem = base_of_path + "mem";
    scoped_fd mem(sys::retry_eintr(::open, path_to_mem.c_str(), O_RDWR | O_CLOEXEC));
    aassert(mem);

    while (mem.get() != maps.get() + 1) {
      scoped_fd next(::fcntl(maps.get(), F_DUPFD_CLOEXEC, maps.get() + 1));

      if (!next)
        throw std::system_error(errno, std::generic_category());

      if (next.get() == maps.get() + 1) {
        if (::dup3(mem.get(), next.get(), O_CLOEXEC) < 0)
          throw std::system_error(errno, std::generic_category());

        mem = std::move(next);
        break;
      }

      maps = std::move(next);
    }

    const int fd = maps.release();
    (void)mem.release();

    bool isNewEntry;
    std::tie(it, isNewEntry) =
        this->Map.emplace(pid, ProcFdMM{scoped_fd2(fd, is_target)});

    aassert(isNewEntry);
  }

  assert(it != this->Map.end());
  return (*it).second;
}

}
