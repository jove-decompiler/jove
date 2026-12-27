#ifndef __cplusplus
#error
#endif

#include <version>

#if defined(_LIBCPP_VERSION)
#define JOVE_LIBCPP
#elif defined(__GLIBCXX__)
#define JOVE_LIBSTDCPP
#else
#error
#endif
