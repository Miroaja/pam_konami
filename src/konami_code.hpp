#pragma once

#include "secure_memory.hpp"

#include <array>
#include <cstdint>
#include <expected>
#include <optional>

#include <argon2.h>
#include <security/pam_modules.h>

namespace pam_konami {

constexpr uint32_t t_cost = 2;
constexpr uint32_t m_cost = 19 * 1024;
constexpr uint32_t parallelism = 1;
constexpr size_t salt_len = 16;
constexpr size_t hash_len = 32;

/* The error side holds a PAM status code. */
template <typename T> using konami_return_t = std::expected<T, int>;
template <typename T>
using konami_return_maybe_t = std::expected<std::optional<T>, int>;

using konami_code_t = uint16_t;

/* One step of a code: a button goes down (value 1) or up (value 0).
 * The struct has no padding, so equal steps have equal bytes. */
struct konami_event {
  konami_code_t code;
  uint16_t value;

  bool operator==(const konami_event &) const = default;
};
static_assert(std::has_unique_object_representations_v<konami_event>);

using konami = secure_vector<konami_event>;

/* The null terminated argon2 string. */
using konami_hash = secure_vector<char>;

inline konami_return_t<konami_hash> _make_hash(const konami &code) {
  if (code.empty()) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  std::array<uint8_t, salt_len> salt{};
  if (!fill_random(salt.data(), salt.size())) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  const size_t encoded_len = argon2_encodedlen(t_cost, m_cost, parallelism,
                                               salt_len, hash_len, Argon2_id);
  konami_hash hash(encoded_len, '\0');
  const int rc =
      argon2id_hash_encoded(t_cost, m_cost, parallelism, code.data(),
                            code.size() * sizeof(konami_event), salt.data(),
                            salt.size(), hash_len, hash.data(), encoded_len);
  if (rc != ARGON2_OK) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }
  return hash;
}

inline bool _pam_konami_verify_code(const konami &code,
                                    const konami_hash &stored_hash) {
  if (stored_hash.empty() || stored_hash.back() != '\0') {
    return false;
  }
  return argon2id_verify(stored_hash.data(), code.data(),
                         code.size() * sizeof(konami_event)) == ARGON2_OK;
}

} // namespace pam_konami
