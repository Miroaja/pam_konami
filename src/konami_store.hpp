#pragma once

#include "konami_code.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace pam_konami {

#ifndef KONAMI_DB_PATH
#define KONAMI_DB_PATH "/etc/konami_shadow"
#endif

/* The database has one line for each user: "name:argon2_hash".
 * It follows the rules of /etc/shadow. The owner is the user of the process,
 * and nobody else has access. */
constexpr const char *db_path = KONAMI_DB_PATH;
constexpr size_t max_db_size = 1 << 20;

class fd_guard {
public:
  explicit fd_guard(int fd) : _fd(fd) {}
  fd_guard(const fd_guard &) = delete;
  fd_guard &operator=(const fd_guard &) = delete;
  ~fd_guard() {
    if (_fd >= 0) {
      close(_fd);
    }
  }

  int get() const { return _fd; }

private:
  int _fd;
};

/* A name must fit in one line of the database, and must not look like a NIS
 * entry. */
inline bool valid_user_name(std::string_view name) {
  return !name.empty() && name.front() != '-' && name.front() != '+' &&
         name.find_first_of(":\n") == std::string_view::npos;
}

/* Reads the whole database. Nothing means that the file does not exist. The
 * file must belong to the user of the process, and nobody else may have
 * access, or the read fails. */
inline konami_return_maybe_t<secure_vector<char>> _read_db() {
  fd_guard fd(open(db_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (fd.get() < 0) {
    if (errno == ENOENT) {
      return std::nullopt;
    }
    return std::unexpected(PAM_AUTHINFO_UNAVAIL);
  }

  struct stat info{};
  if (fstat(fd.get(), &info) < 0 || !S_ISREG(info.st_mode) ||
      info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0 ||
      static_cast<size_t>(info.st_size) > max_db_size) {
    return std::unexpected(PAM_AUTHINFO_UNAVAIL);
  }

  secure_vector<char> data;
  std::array<char, 4096> chunk{};
  while (true) {
    const ssize_t got = read(fd.get(), chunk.data(), chunk.size());
    if (got < 0 && errno == EINTR) {
      continue;
    }
    if (got < 0) {
      randomize_memory(chunk.data(), chunk.size());
      return std::unexpected(PAM_AUTHINFO_UNAVAIL);
    }
    if (got == 0) {
      break;
    }
    data.insert(data.end(), chunk.data(), chunk.data() + got);
  }
  randomize_memory(chunk.data(), chunk.size());
  return data;
}

/* Calls fn(user, hash) for each line. Lines without a colon are skipped. */
template <typename Fn>
inline void _for_each_entry(const secure_vector<char> &data, Fn fn) {
  const std::string_view text(data.data(), data.size());
  size_t begin = 0;
  while (begin < text.size()) {
    size_t end = text.find('\n', begin);
    if (end == std::string_view::npos) {
      end = text.size();
    }
    const std::string_view line = text.substr(begin, end - begin);
    const size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      fn(line.substr(0, colon), line.substr(colon + 1));
    }
    begin = end + 1;
  }
}

/* Gets the hash of a user. Nothing means that the user has no code. */
inline konami_return_maybe_t<konami_hash>
_pam_konami_get_code(const std::string &user) {
  if (!valid_user_name(user)) {
    return std::nullopt;
  }
  const auto db = _read_db();
  if (!db) {
    return std::unexpected(db.error());
  }
  if (!db->has_value()) {
    return std::nullopt;
  }

  std::optional<konami_hash> found;
  _for_each_entry(**db, [&](std::string_view name, std::string_view hash) {
    if (name == user && !found.has_value()) {
      konami_hash copy(hash.begin(), hash.end());
      copy.push_back('\0');
      found = std::move(copy);
    }
  });
  if (found.has_value() && found->size() < 2) {
    return std::unexpected(PAM_AUTHINFO_UNAVAIL);
  }
  return found;
}

inline bool _write_all(int fd, const char *data, size_t len) {
  while (len > 0) {
    const ssize_t put = write(fd, data, len);
    if (put < 0 && errno == EINTR) {
      continue;
    }
    if (put <= 0) {
      return false;
    }
    data += put;
    len -= static_cast<size_t>(put);
  }
  return true;
}

/* Makes the change last, also if the system crashes now. */
inline bool _sync_directory_of_db() {
  std::string dir = db_path;
  const size_t slash = dir.rfind('/');
  dir =
      slash == std::string::npos ? "." : dir.substr(0, slash == 0 ? 1 : slash);
  fd_guard fd(open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  return fd.get() >= 0 && fsync(fd.get()) == 0;
}

/* Replaces the entry of the user, or adds one. The new file is complete
 * before it replaces the old one, so a crash cannot leave half a file. A lock
 * file stops two changes at the same time. */
inline konami_return_t<void> _pam_konami_store_code(const std::string &user,
                                                    const konami_hash &hash) {
  if (!valid_user_name(user) || hash.size() < 2 || hash.back() != '\0') {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  const std::string lock_path = std::string(db_path) + ".lock";
  fd_guard lock(
      open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (lock.get() < 0 || flock(lock.get(), LOCK_EX) < 0) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  const auto old_db = _read_db();
  if (!old_db) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  secure_vector<char> content;
  const auto append = [&content](std::string_view part) {
    content.insert(content.end(), part.begin(), part.end());
  };
  if (old_db->has_value()) {
    _for_each_entry(**old_db, [&](std::string_view name, std::string_view h) {
      if (name != user) {
        append(name);
        append(":");
        append(h);
        append("\n");
      }
    });
  }
  append(user);
  append(":");
  append(std::string_view(hash.data(), hash.size() - 1));
  append("\n");

  std::string temp_path = std::string(db_path) + ".XXXXXX";
  const int temp_fd = mkstemp(temp_path.data());
  if (temp_fd < 0) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }
  fd_guard temp(temp_fd);
  if (fchmod(temp.get(), S_IRUSR | S_IWUSR) < 0 ||
      !_write_all(temp.get(), content.data(), content.size()) ||
      fsync(temp.get()) < 0 || rename(temp_path.c_str(), db_path) < 0) {
    unlink(temp_path.c_str());
    return std::unexpected(PAM_SYSTEM_ERR);
  }
  _sync_directory_of_db();
  return {};
}

} // namespace pam_konami
