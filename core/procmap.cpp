#include "jove/jove.h"
#include "procmap.h"
#include "util.h"

#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string.hpp>

namespace jove {

// FIXME (style)
typedef struct jove_saved_char_t {
  char *p;
  char ch;
} jove_saved_char_t;

static jove_saved_char_t _jove_save_and_set_char(char *const p, const char ch) {
  jove_saved_char_t sav;

  aassert(p);

  /* save */
  sav.ch = *p;

  /* set */
  *p = ch;

  sav.p = p;
  return sav;
}

static void _jove_restore_char(const jove_saved_char_t *sav) {
  *sav->p = sav->ch;
}

#define ___set_restore_char___(p, ch)                                          \
  const jove_saved_char_t UNIQUE_VAR_NAME(__set_restore)                       \
      __attribute__((cleanup(_jove_restore_char))) = _jove_save_and_set_char(p, ch)

#define ___set_restore_char_safe___(p, ch, expected)                           \
  aassert(*((const char *)(p)) == expected);                                   \
  ___set_restore_char___(p, ch)

bool load_proc_maps(pid_t pid, proc_map_table_t &out, std::string &maps) {
  std::string path = "/proc/" + std::to_string(pid) + "/maps";

  maps = read_file_into_string(path.c_str());

  if (maps.empty())
    return false;

  out.clear();

  unsigned n = maps.size();
  char *const beg = &maps[0];
  char *const end = &maps[n];

  char *eol;
  for (char *line = beg; line != end; line = eol + 1) {
    {
      unsigned left = n - (line - beg);

      //
      // find the end of the current line
      //
      eol = (char *)memchr(line, '\n', left);
    }

    assert(eol);

    unsigned left = eol - line;

#if 0
    *eol = '\0';
    llvm::errs() << line << '\n';
#endif

    proc_map_t &proc_map = out.emplace_back();

    char *const dash = (char *)memchr(line, '-', left);
    assert(dash);

    char *const space = (char *)memchr(line, ' ', left);
    assert(space);

    {
      ___set_restore_char_safe___(dash, '\0', '-');
      proc_map.beg = strtoul(line, nullptr, 0x10);
    }

    {
      ___set_restore_char_safe___(space, '\0', ' ');
      proc_map.end = strtoul(dash + 1, nullptr, 0x10);
    }

    proc_map.r = space[1] == 'r';
    proc_map.w = space[2] == 'w';
    proc_map.x = space[3] == 'x';
    proc_map.p = space[4] == 'p';

    char *const space2 = space + 5;
    assert(*space2 == ' ');

    char *const space3 = (char *)memchr(space2 + 1, ' ', eol - (space2 + 1));
    assert(space3);

    {
      ___set_restore_char_safe___(space3, '\0', ' ');
      proc_map.off = strtoul(space2 + 1, nullptr, 0x10);
    }

    char *const space4 = (char *)memchr(space3 + 1, ' ', eol - (space3 + 1));
    assert(space4);

    char *const space5 = (char *)memchr(space4 + 1, ' ', eol - (space4 + 1));
    assert(space5);

    std::string &nm = proc_map.nm;

    {
      ___set_restore_char_safe___(eol, '\0', '\n');
      nm = space5;
    }

    boost::trim_left(nm);

#ifdef JOVE_HAVE_MEMFD
    //
    // XXX memfd cover-up
    //
    if (boost::algorithm::starts_with(nm, "/memfd:jove/bootstrap")) {
      nm = nm.substr(sizeof("/memfd:jove/bootstrap") - 1); /* chop it off */

      if (boost::algorithm::ends_with(nm, " (deleted)"))
        nm = nm.substr(0, nm.size() - sizeof(" (deleted)") + 1); /* chop it off */
    }
#endif
  }

  return true;
}

}
