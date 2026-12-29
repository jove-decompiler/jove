#ifndef IN_JOVE_H
#error "only to be included inline in jove/jove.h"
#endif

// deques have a very important property for multi-threaded programming, namely
// that references to elements are never invalidated. 
template <typename T, typename Alloc,
          bool MT = true,
          bool Spin = true,
          bool PointUnique = false>
struct ip_deque : public ip_base_rw_accessible<MT, Spin> {
  typedef boost::container::segtor_options<
      boost::container::stored_size<uint32_t>>::type DequeOptions;

  using type = boost::container::segtor<T, Alloc, DequeOptions>;

  std::conditional_t<PointUnique, boost::interprocess::offset_ptr<type>, type> _deque;

  const type &container(void) const {
    if constexpr (PointUnique)
      return *_deque;
    else
      return _deque;
  }
  type &container(void) {
    if constexpr (PointUnique)
      return *_deque;
    else
      return _deque;
  }

  ip_deque() = delete;

  ip_deque(segment_manager_t &sm)
    requires(PointUnique)
      : _deque(ip_construct<type>(sm, &sm)) {}

  ip_deque(segment_manager_t &sm)
    requires(!PointUnique)
      : _deque(&sm) {}

  ip_deque(ip_deque &&other)
    requires(PointUnique)
      : _deque(other._deque) {
    other._deque = nullptr;
  }

  ~ip_deque() {
    if constexpr (PointUnique)
      destroy_owned_deque();
  }

  template <bool MT2, bool Spin2>
  ip_deque(ip_deque<T, Alloc, MT2, Spin2, PointUnique> &&other) noexcept
      : _deque(std::move(other._deque)) {
    if constexpr (PointUnique)
      other._deque = nullptr;
  }

  template <bool MT2, bool Spin2>
  ip_deque &operator=(ip_deque<T, Alloc, MT2, Spin2, PointUnique> &&other) noexcept {
    if constexpr (MT == MT2) {
      if (this == &other)
        return *this;
    }

    if constexpr (PointUnique) {
      this->destroy_owned_deque();
      _deque = std::exchange(other._deque, nullptr);
    } else {
      _deque = std::move(other._deque);
    }

    return *this;
  }

  void destroy_owned_deque(void) requires(PointUnique) {
    if (!_deque)
      return;

    ip_destroy(*container().get_stored_allocator().get_segment_manager(), _deque.get());
    _deque = nullptr;
  }

  unsigned size(void) const {
    auto s_lck = this->shared_access();
    return container().size();
  }

  bool empty(void) const { return size() == 0; }

  T &at(unsigned idx) {
    auto s_lck = this->shared_access();
    aassert(idx < container().size());

    return container()[idx];
  }

  const T &at(unsigned idx) const {
    auto s_lck = this->shared_access();
    aassert(idx < container().size());

    return container()[idx];
  }

  void clear(void) {
    auto e_lck = this->exclusive_access();

    container().clear();
  }

  /* FIXME */
  typename type::const_iterator cbegin(void) const { return container().cbegin(); }
  typename type::const_iterator cend(void) const { return container().cend(); }

  typename type::const_iterator begin(void) const { return cbegin(); }
  typename type::const_iterator end(void) const { return cend(); }

  typename type::iterator begin(void) { return container().begin(); }
  typename type::iterator end(void) { return container().end(); }
};


