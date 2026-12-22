#pragma once

#include "button_events.hpp"
#include "grab.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <memory>
#include <string>
#include <system_error>
#include <unordered_map>

#include <fcntl.h>
#include <libudev.h>
#include <security/pam_modules.h>
#include <sys/epoll.h>
#include <unistd.h>

namespace pam_konami {

inline bool is_game_controller(udev_device *udev_dev) {
  const char *val =
      udev_device_get_property_value(udev_dev, "ID_INPUT_JOYSTICK");
  return val != nullptr && std::strcmp(val, "1") == 0;
}

/* Opens a controller and grabs it. While the grab is held, the kernel sends
 * the events of the controller to this module only. A controller that cannot
 * be grabbed is not used, because another process could read the code from
 * it. */
inline void add_controller(pam_handle_t *pamh, const char *devnode,
                           const std::string &hid_syspath, int epoll_fd,
                           std::unordered_map<int, controller> &controllers) {
  if (devnode == nullptr ||
      std::strncmp(devnode, "/dev/input/event", 16) != 0) {
    return;
  }
  for (const auto &item : controllers) {
    if (item.second.node == devnode) {
      return;
    }
  }

  warn_if_raw_hid_open(pamh, devnode, hid_syspath);

  const int fd = open(devnode, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    return;
  }
  libevdev *dev = nullptr;
  if (libevdev_new_from_fd(fd, &dev) < 0) {
    close(fd);
    return;
  }

  int stolen_fd = -1;
  int grab_rc = libevdev_grab(dev, LIBEVDEV_GRAB);
  if (grab_rc == -EBUSY) {
    stolen_fd = steal_grab(pamh, devnode, fd);
    if (stolen_fd >= 0) {
      grab_rc = libevdev_grab(dev, LIBEVDEV_GRAB);
    }
  }
  if (grab_rc < 0) {
    pam_syslog(
        pamh, LOG_WARNING, "cannot grab controller [%s], so it is not used: %s",
        devnode,
        std::error_code(-grab_rc, std::generic_category()).message().c_str());
    give_back_grab(stolen_fd);
    libevdev_free(dev);
    close(fd);
    return;
  }

  epoll_event watch{};
  watch.events = EPOLLIN;
  watch.data.fd = fd;
  if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &watch) < 0) {
    libevdev_grab(dev, LIBEVDEV_UNGRAB);
    give_back_grab(stolen_fd);
    libevdev_free(dev);
    close(fd);
    return;
  }

  controllers.emplace(fd, controller{fd, dev, devnode, {}, 0, 0, stolen_fd});
}

inline void
remove_controller(int fd, int epoll_fd,
                  std::unordered_map<int, controller> &controllers) {
  const auto found = controllers.find(fd);
  if (found == controllers.end()) {
    return;
  }

  epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
  libevdev_grab(found->second.dev, LIBEVDEV_UNGRAB);
  give_back_grab(found->second.stolen_fd);
  libevdev_free(found->second.dev);
  close(fd);
  controllers.erase(found);
}

/* All game controllers that are present, with their grabs. New controllers
 * join the set when they are plugged in. The grabs end when the set ends. */
class controller_set {
public:
  explicit controller_set(pam_handle_t *pamh)
      : _pamh(pamh), _epoll_fd(epoll_create1(EPOLL_CLOEXEC)) {}
  controller_set(const controller_set &) = delete;
  controller_set &operator=(const controller_set &) = delete;

  ~controller_set() {
    while (!_controllers.empty()) {
      remove_controller(_controllers.begin()->first, _epoll_fd, _controllers);
    }
    if (_epoll_fd >= 0) {
      close(_epoll_fd);
    }
  }

  bool valid() const { return _epoll_fd >= 0; }
  bool empty() const { return _controllers.empty(); }

  /* Opens every game controller that is present now, and starts to watch for
   * new ones. The watch starts first, so no controller is missed. */
  bool start() {
    _udev.reset(udev_new());
    if (!_udev) {
      return false;
    }

    _monitor.reset(udev_monitor_new_from_netlink(_udev.get(), "udev"));
    if (!_monitor ||
        udev_monitor_filter_add_match_subsystem_devtype(_monitor.get(), "input",
                                                        nullptr) < 0 ||
        udev_monitor_enable_receiving(_monitor.get()) < 0) {
      return false;
    }
    _monitor_fd = udev_monitor_get_fd(_monitor.get());
    epoll_event watch{};
    watch.events = EPOLLIN;
    watch.data.fd = _monitor_fd;
    if (epoll_ctl(_epoll_fd, EPOLL_CTL_ADD, _monitor_fd, &watch) < 0) {
      return false;
    }

    std::unique_ptr<udev_enumerate, udev_deleter> enumerate(
        udev_enumerate_new(_udev.get()));
    if (!enumerate ||
        udev_enumerate_add_match_subsystem(enumerate.get(), "input") < 0 ||
        udev_enumerate_add_match_property(enumerate.get(), "ID_INPUT_JOYSTICK",
                                          "1") < 0 ||
        udev_enumerate_scan_devices(enumerate.get()) < 0) {
      return false;
    }

    for (udev_list_entry *entry =
             udev_enumerate_get_list_entry(enumerate.get());
         entry != nullptr; entry = udev_list_entry_get_next(entry)) {
      std::unique_ptr<udev_device, udev_deleter> device(
          udev_device_new_from_syspath(_udev.get(),
                                       udev_list_entry_get_name(entry)));
      if (device && is_game_controller(device.get())) {
        add_controller(_pamh, udev_device_get_devnode(device.get()),
                       hid_syspath_of(device.get()), _epoll_fd, _controllers);
      }
    }
    return true;
  }

  /* Blocks until an event is ready or the time is over. The result holds the
   * button events of all controllers, sorted by time. It can be empty. */
  konami_return_t<secure_vector<button_event>> wait_events(int timeout_ms) {
    std::array<epoll_event, 16> ready{};
    const int count = epoll_wait(_epoll_fd, ready.data(),
                                 static_cast<int>(ready.size()), timeout_ms);
    if (count < 0) {
      if (errno == EINTR) {
        return secure_vector<button_event>{};
      }
      return std::unexpected(PAM_SYSTEM_ERR);
    }

    secure_vector<button_event> events;
    for (int i = 0; i < count; ++i) {
      const auto &entry = ready[static_cast<size_t>(i)];
      const int fd = entry.data.fd;
      if (fd == _monitor_fd) {
        add_new_controllers();
        continue;
      }
      const auto found = _controllers.find(fd);
      if (found == _controllers.end()) {
        continue;
      }
      const bool alive = (entry.events & EPOLLIN) == 0 ||
                         drain_controller(found->second, events);
      if (!alive || (entry.events & (EPOLLHUP | EPOLLERR)) != 0) {
        remove_controller(fd, _epoll_fd, _controllers);
      }
    }

    std::stable_sort(events.begin(), events.end(),
                     [](const button_event &a, const button_event &b) {
                       return a.sec != b.sec ? a.sec < b.sec : a.usec < b.usec;
                     });
    return events;
  }

  /* Reads and drops what the controllers sent since the last read. */
  void discard_pending() { (void)wait_events(0); }

  /* Forgets which buttons are held, so a new entry starts clean. */
  void reset_state() {
    for (auto &item : _controllers) {
      item.second.down.clear();
      item.second.hat_x = 0;
      item.second.hat_y = 0;
    }
  }

private:
  struct udev_deleter {
    void operator()(udev *ptr) const { udev_unref(ptr); }
    void operator()(udev_monitor *ptr) const { udev_monitor_unref(ptr); }
    void operator()(udev_enumerate *ptr) const { udev_enumerate_unref(ptr); }
    void operator()(udev_device *ptr) const { udev_device_unref(ptr); }
  };

  void add_new_controllers() {
    while (true) {
      std::unique_ptr<udev_device, udev_deleter> device(
          udev_monitor_receive_device(_monitor.get()));
      if (!device) {
        return;
      }
      const char *action = udev_device_get_action(device.get());
      if (action != nullptr && std::strcmp(action, "add") == 0 &&
          is_game_controller(device.get())) {
        add_controller(_pamh, udev_device_get_devnode(device.get()),
                       hid_syspath_of(device.get()), _epoll_fd, _controllers);
      }
    }
  }

  pam_handle_t *_pamh;
  int _epoll_fd;
  int _monitor_fd = -1;
  std::unordered_map<int, controller> _controllers;
  std::unique_ptr<udev, udev_deleter> _udev;
  std::unique_ptr<udev_monitor, udev_deleter> _monitor;
};

} // namespace pam_konami
