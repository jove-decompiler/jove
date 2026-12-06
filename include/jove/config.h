#pragma once

#define JOVE_ICFG_IS_BIDIRECTIONAL
#define JOVE_CG_IS_BIDIRECTIONAL
//#define JOVE_BOOTSTRAP_EAGER_INVALIDATION
//#define JOVE_HAVE_MEMFD

#ifdef __cplusplus
#include <version>

#if defined(_LIBCPP_VERSION)
#define JOVE_LIBCPP
#elif defined(__GLIBCXX__)
#define JOVE_LIBSTDCPP
#else
#error
#endif
#endif
