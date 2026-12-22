#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include <sys/random.h>

namespace pam_konami {

/* Fills a block with random bytes. Returns false if the kernel gave none. */
inline bool fill_random(void *ptr, size_t len) noexcept {
  auto *bytes = static_cast<uint8_t *>(ptr);
  size_t done = 0;
  while (done < len) {
    const ssize_t got = getrandom(bytes + done, len - done, 0);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    done += static_cast<size_t>(got);
  }
  return true;
}

/* Overwrites a block with random bytes. Zeros are the fallback. */
inline void randomize_memory(void *ptr, size_t len) noexcept {
  if (!fill_random(ptr, len)) {
    explicit_bzero(ptr, len);
  }
}

/* Randomizes the whole block, unused capacity included, before it is freed.
 * A vector that grows also wipes its old buffer. */
template <typename T> struct secure_allocator {
  using value_type = T;

  secure_allocator() noexcept = default;
  template <typename U>
  constexpr secure_allocator(const secure_allocator<U> &) noexcept {}

  [[nodiscard]] T *allocate(size_t count) {
    return std::allocator<T>{}.allocate(count);
  }

  void deallocate(T *ptr, size_t count) noexcept {
    randomize_memory(ptr, count * sizeof(T));
    std::allocator<T>{}.deallocate(ptr, count);
  }

  template <typename U>
  constexpr bool operator==(const secure_allocator<U> &) const noexcept {
    return true;
  }
};

template <typename T> using secure_vector = std::vector<T, secure_allocator<T>>;

} // namespace pam_konami
