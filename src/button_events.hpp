#pragma once

#include "konami_code.hpp"

#include <cerrno>
#include <cstdint>
#include <string>
#include <unordered_set>

#include <libevdev/libevdev.h>
#include <linux/input-event-codes.h>
#include <linux/input.h>

namespace pam_konami {

/* This button ends the code. It is never part of a code. */
constexpr konami_code_t confirm_button = BTN_START;

/* One open game controller. */
struct controller {
  int fd;
  libevdev *dev;
  std::string node;
  /* Buttons that this module saw go down and not up yet. */
  std::unordered_set<konami_code_t> down{};
  /* Last direction of each hat axis: -1, 0 or 1. */
  int hat_x = 0;
  int hat_y = 0;
  /* Copy of the file descriptor of the process that held the grab before us. */
  int stolen_fd = -1;
};

struct button_event {
  int64_t sec;
  int64_t usec;
  konami_event event;
};

/* True for game buttons and d-pad buttons. False for keys, mouse buttons and
 * other kinds of input. */
inline bool is_button_code(int code) {
  return (code >= BTN_JOYSTICK && code < BTN_DIGI) ||
         (code >= BTN_DPAD_UP && code <= BTN_DPAD_RIGHT) ||
         (code >= BTN_TRIGGER_HAPPY1 && code <= BTN_TRIGGER_HAPPY40);
}

/* Records a press or a release. A release counts only after its press was
 * seen on the same controller, so a button held before the start gives
 * nothing. The confirm button is recorded on press only. */
inline void record_button(controller &ctrl, const input_event &ev,
                          konami_code_t code, bool pressed,
                          secure_vector<button_event> &out) {
  bool changed;
  if (code == confirm_button) {
    changed = pressed;
  } else if (pressed) {
    changed = ctrl.down.insert(code).second;
  } else {
    changed = ctrl.down.erase(code) > 0;
  }
  if (!changed) {
    return;
  }
  out.push_back({static_cast<int64_t>(ev.input_event_sec),
                 static_cast<int64_t>(ev.input_event_usec),
                 {code, static_cast<uint16_t>(pressed ? 1 : 0)}});
}

/* The digital hat is a d-pad. A change of direction is a release of the old
 * direction and a press of the new one. */
inline void record_hat(controller &ctrl, const input_event &ev,
                       secure_vector<button_event> &out) {
  const bool is_x = ev.code == ABS_HAT0X;
  int &state = is_x ? ctrl.hat_x : ctrl.hat_y;
  const auto negative =
      static_cast<konami_code_t>(is_x ? BTN_DPAD_LEFT : BTN_DPAD_UP);
  const auto positive =
      static_cast<konami_code_t>(is_x ? BTN_DPAD_RIGHT : BTN_DPAD_DOWN);

  const int next = ev.value < 0 ? -1 : (ev.value > 0 ? 1 : 0);
  if (next == state) {
    return;
  }
  if (state != 0) {
    record_button(ctrl, ev, state < 0 ? negative : positive, false, out);
  }
  if (next != 0) {
    record_button(ctrl, ev, next < 0 ? negative : positive, true, out);
  }
  state = next;
}

/* Keeps button presses and releases and the d-pad hat. Analog sticks, key
 * repeats and all other events give nothing. */
inline void record_event(controller &ctrl, const input_event &ev,
                         secure_vector<button_event> &out) {
  if (ev.type == EV_KEY) {
    if (ev.value <= 1 && is_button_code(ev.code)) {
      record_button(ctrl, ev, static_cast<konami_code_t>(ev.code),
                    ev.value == 1, out);
    }
  } else if (ev.type == EV_ABS &&
             (ev.code == ABS_HAT0X || ev.code == ABS_HAT0Y)) {
    record_hat(ctrl, ev, out);
  }
}

/* Reads all pending events of one controller. False means it is gone. */
inline bool drain_controller(controller &ctrl,
                             secure_vector<button_event> &out) {
  int flag = LIBEVDEV_READ_FLAG_NORMAL;
  input_event ev{};
  while (true) {
    const int rc = libevdev_next_event(ctrl.dev, flag, &ev);
    if (rc == LIBEVDEV_READ_STATUS_SUCCESS) {
      record_event(ctrl, ev, out);
    } else if (rc == LIBEVDEV_READ_STATUS_SYNC) {
      /* The kernel dropped events. Read the sync events, and ignore them. */
      flag = LIBEVDEV_READ_FLAG_SYNC;
    } else if (rc == -EAGAIN) {
      if (flag == LIBEVDEV_READ_FLAG_NORMAL) {
        return true;
      }
      flag = LIBEVDEV_READ_FLAG_NORMAL;
    } else {
      return false;
    }
  }
}

} // namespace pam_konami
