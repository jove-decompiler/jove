#ifndef JOVE_SINGLESTEP_OPCODE
#error
#endif

#define SEQ_ENUM_UNDERSCORE_OP(s, state, elem) \
  BOOST_PP_CAT(BOOST_PP_CAT(state, _), elem)

#define SEQ_ENUM_UNDERSCORE_IMPL(seq) \
  BOOST_PP_SEQ_FOLD_LEFT(SEQ_ENUM_UNDERSCORE_OP, \
                        BOOST_PP_SEQ_HEAD(seq), \
                        BOOST_PP_SEQ_TAIL(seq))

#define SEQ_ENUM_UNDERSCORE(seq) \
  BOOST_PP_IF(BOOST_PP_DEC(BOOST_PP_SEQ_SIZE(seq)), \
              SEQ_ENUM_UNDERSCORE_IMPL, \
              BOOST_PP_SEQ_HEAD)(seq)

#ifdef JOVE_BPF

#ifdef JOVE_SINGLESTEP_NO_PARAMS

#ifdef JOVE_SINGLESTEP_PARAMETERS
#error
#endif

SEC("uprobe")
extern "C" int BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE)(struct pt_regs *pregs) {
  return BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_proc)<llvm::JOVE_LLVMINST_TARGET::JOVE_SINGLESTEP_OPCODE>(pregs);
}

#else /* JOVE_SINGLESTEP_NO_PARAMS */

#ifndef JOVE_SINGLESTEP_PARAMETERS
#error
#endif

#define JOVE_PARAM_TYPE(r, data, i, elem)                                      \
  BOOST_PP_COMMA_IF(i)                                                         \
  BOOST_PP_TUPLE_ELEM(2, 0, elem)

#define JOVE_SINGLESTEP_PARAMS_TYPES                                           \
  BOOST_PP_SEQ_FOR_EACH_I(JOVE_PARAM_TYPE, _, JOVE_SINGLESTEP_PARAMETERS)

#define JOVE_BPF_PROGRAM(r, product)                                      \
SEC("uprobe")\
extern "C" int BOOST_PP_CAT(BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_),SEQ_ENUM_UNDERSCORE(product))(struct pt_regs *pregs) { \
  return BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_proc)<llvm::JOVE_LLVMINST_TARGET::JOVE_SINGLESTEP_OPCODE,BOOST_PP_SEQ_ENUM(product)>(pregs);\
}

#define JOVE_PARAM_DOMAIN_FROM_ELEM(r, data, i, elem)                          \
  (BOOST_PP_CAT(JOVE_PARAM_DOMAIN_, BOOST_PP_TUPLE_ELEM(2, 1, elem)))

#define JOVE_SINGLESTEP_PARAM_DOMAINS                                          \
  BOOST_PP_SEQ_FOR_EACH_I(JOVE_PARAM_DOMAIN_FROM_ELEM, _, JOVE_SINGLESTEP_PARAMETERS)

#define JOVE_STRINGIZE_IMPL(...) #__VA_ARGS__
#define JOVE_STRINGIZE(...) JOVE_STRINGIZE_IMPL(__VA_ARGS__)

#pragma message("Opcode: " \
    JOVE_STRINGIZE(JOVE_SINGLESTEP_OPCODE))

#pragma message("Domains: " \
    JOVE_STRINGIZE(JOVE_SINGLESTEP_PARAM_DOMAINS))
BOOST_PP_SEQ_FOR_EACH_PRODUCT(JOVE_BPF_PROGRAM, JOVE_SINGLESTEP_PARAM_DOMAINS)

#endif /* JOVE_SINGLESTEP_NO_PARAMS */

#else /* JOVE_BPF */

#undef JOVE_SINGLESTEP_MAP
#undef JOVE_SINGLESTEP_MAP_KEY_TYPE

#define JOVE_SINGLESTEP_MAP BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_map)

#define JOVE_PARAM_TYPE(r, data, i, elem)                                      \
  BOOST_PP_COMMA_IF(i)                                                         \
  BOOST_PP_TUPLE_ELEM(2, 0, elem)

#define JOVE_SINGLESTEP_PARAMS_TYPES                                           \
  BOOST_PP_SEQ_FOR_EACH_I(JOVE_PARAM_TYPE, _, JOVE_SINGLESTEP_PARAMETERS)

#define JOVE_SINGLESTEP_MAP BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_map)

using BOOST_PP_CAT(JOVE_SINGLESTEP_MAP,_t) = single_step_map_t<JOVE_SINGLESTEP_PARAMS_TYPES>;
#define JOVE_SINGLESTEP_MAP_KEY_TYPE BOOST_PP_CAT(JOVE_SINGLESTEP_MAP,_t)::key_type
#define JOVE_SINGLESTEP_MAP_MAPPED_TYPE BOOST_PP_CAT(JOVE_SINGLESTEP_MAP,_t)::mapped_type
#define JOVE_SINGLESTEP_MAP_VALUE_TYPE BOOST_PP_CAT(JOVE_SINGLESTEP_MAP,_t)::value_type

#define JOVE_PARAM_DOMAIN_FROM_ELEM(r, data, i, elem)                          \
  (BOOST_PP_CAT(JOVE_PARAM_DOMAIN_, BOOST_PP_TUPLE_ELEM(2, 1, elem)))

#define JOVE_SINGLESTEP_PARAM_DOMAINS                                          \
  BOOST_PP_SEQ_FOR_EACH_I(JOVE_PARAM_DOMAIN_FROM_ELEM, _, JOVE_SINGLESTEP_PARAMETERS)

#define JOVE_MAP_ENTRY(r, product)                                             \
  JOVE_SINGLESTEP_MAP_VALUE_TYPE(\
    JOVE_SINGLESTEP_MAP_KEY_TYPE(BOOST_PP_SEQ_ENUM(product)),                  \
    JOVE_SINGLESTEP_MAP_MAPPED_TYPE(                                                                          \
      &BOOST_PP_CAT(BOOST_PP_CAT(single_step_,JOVE_SINGLESTEP_OPCODE),_proc)<llvm::JOVE_LLVMINST_TARGET::JOVE_SINGLESTEP_OPCODE,BOOST_PP_SEQ_ENUM(product)>, \
      "single_step_" BOOST_PP_STRINGIZE(JOVE_SINGLESTEP_OPCODE) "_" BOOST_PP_STRINGIZE(SEQ_ENUM_UNDERSCORE(product))                                         \
    )\
  ),

static BOOST_PP_CAT(JOVE_SINGLESTEP_MAP,_t)
                    JOVE_SINGLESTEP_MAP = {
BOOST_PP_SEQ_FOR_EACH_PRODUCT(JOVE_MAP_ENTRY, JOVE_SINGLESTEP_PARAM_DOMAINS)
};

#endif
