#pragma once

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <libudev.h>
#include <linux/input.h>
#include <security/pam_ext.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <syslog.h>
#include <unistd.h>

namespace pam_konami {

/* An open file of another process. */
struct file_holder {
  pid_t pid;
  int fd;
};

/* Finds the open files of other processes that point to the path. */
inline std::vector<file_holder> find_file_holders(const std::string &path) {
  namespace fs = std::filesystem;
  std::vector<file_holder> holders;

  std::error_code ec;
  for (fs::directory_iterator proc("/proc", ec), end; !ec && proc != end;
       proc.increment(ec)) {
    const std::string name = proc->path().filename().string();
    if (name.empty() ||
        name.find_first_not_of("0123456789") != std::string::npos) {
      continue;
    }
    const auto pid = static_cast<pid_t>(std::strtol(name.c_str(), nullptr, 10));
    if (pid == getpid()) {
      continue;
    }

    std::error_code fd_ec;
    for (fs::directory_iterator item(proc->path() / "fd", fd_ec), fd_end;
         !fd_ec && item != fd_end; item.increment(fd_ec)) {
      std::error_code link_ec;
      const fs::path target = fs::read_symlink(item->path(), link_ec);
      if (!link_ec && target == path) {
        const std::string fd_name = item->path().filename().string();
        holders.push_back(
            {pid, static_cast<int>(std::strtol(fd_name.c_str(), nullptr, 10))});
      }
    }
  }
  return holders;
}

inline std::string process_name(pid_t pid) {
  std::string name;
  std::ifstream file("/proc/" + std::to_string(pid) + "/comm");
  std::getline(file, name);
  return name;
}

/* Takes the evdev grab from the process that holds it. Returns a copy of the
 * descriptor of that process, to give the grab back later, or -1.
 *
 * The ungrab call works only on the descriptor that holds the grab, so other
 * readers of the device are not touched. A copy counts only if it is the same
 * character device as device_fd. This needs the right to use pidfd_getfd,
 * which normally means root. */
inline int steal_grab(pam_handle_t *pamh, const std::string &devnode,
                      int device_fd) {
  struct stat ours{};
  if (fstat(device_fd, &ours) < 0) {
    return -1;
  }

  for (const auto &holder : find_file_holders(devnode)) {
    const int pidfd = static_cast<int>(syscall(SYS_pidfd_open, holder.pid, 0));
    if (pidfd < 0) {
      continue;
    }
    const int copy =
        static_cast<int>(syscall(SYS_pidfd_getfd, pidfd, holder.fd, 0));
    close(pidfd);
    if (copy < 0) {
      continue;
    }

    struct stat theirs{};
    const bool same_device = fstat(copy, &theirs) == 0 &&
                             S_ISCHR(theirs.st_mode) &&
                             theirs.st_rdev == ours.st_rdev;
    if (same_device && ioctl(copy, EVIOCGRAB, 0) == 0) {
      pam_syslog(pamh, LOG_WARNING,
                 "controller [%s] was grabbed by process %d [%s]; its grab is "
                 "taken for the code entry and given back after",
                 devnode.c_str(), static_cast<int>(holder.pid),
                 process_name(holder.pid).c_str());
      return copy;
    }
    close(copy);
  }
  return -1;
}

inline void give_back_grab(int stolen_fd) {
  if (stolen_fd >= 0) {
    ioctl(stolen_fd, EVIOCGRAB, 1);
    close(stolen_fd);
  }
}

inline std::string hid_syspath_of(udev_device *device) {
  udev_device *parent =
      udev_device_get_parent_with_subsystem_devtype(device, "hid", nullptr);
  const char *path =
      parent != nullptr ? udev_device_get_syspath(parent) : nullptr;
  return path != nullptr ? path : "";
}

/* The raw HID nodes of the same device. The kernel has no grab for them. */
inline std::vector<std::string> hidraw_nodes(const std::string &hid_syspath) {
  std::vector<std::string> nodes;
  if (hid_syspath.empty()) {
    return nodes;
  }
  std::error_code ec;
  for (std::filesystem::directory_iterator item(hid_syspath + "/hidraw", ec),
       end;
       !ec && item != end; item.increment(ec)) {
    nodes.push_back("/dev/" + item->path().filename().string());
  }
  return nodes;
}

/* Logs each other process that has a raw HID node of the controller open.
 * Such a process can read the buttons, and the evdev grab cannot stop it. This
 * only warns, because tools like Steam keep these nodes open all the time. */
inline void warn_if_raw_hid_open(pam_handle_t *pamh, const char *devnode,
                                 const std::string &hid_syspath) {
  for (const auto &node : hidraw_nodes(hid_syspath)) {
    for (const auto &holder : find_file_holders(node)) {
      pam_syslog(pamh, LOG_WARNING,
                 "controller [%s] is open as raw HID [%s] by process %d [%s], "
                 "which can read the code",
                 devnode, node.c_str(), static_cast<int>(holder.pid),
                 process_name(holder.pid).c_str());
    }
  }
}

} // namespace pam_konami
