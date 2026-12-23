#pragma once

#include "controller_set.hpp"
#include "konami_code.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <optional>
#include <string_view>

#include <security/pam_ext.h>
#include <syslog.h>

namespace pam_konami {

constexpr size_t max_code_len = 128;
constexpr int input_timeout_ms = 60'000;
constexpr int max_connect_timeout_s = 3600;
constexpr std::string_view connect_timeout_key = "connect_timeout=";
constexpr std::string_view ask_argument = "ask";

struct konami_options {
  /* How long to wait for a controller when none is connected. */
  int connect_timeout_ms = 0;
  /* In a password stack: ask if the user wants to change the code or the
   * password. */
  bool ask = false;
};

/* Reads a whole number of seconds. Nothing means the text is not valid. */
inline std::optional<int> parse_seconds(std::string_view text) {
  int seconds = 0;
  const char *end = text.data() + text.size();
  const auto [stop, ec] = std::from_chars(text.data(), end, seconds);
  if (ec != std::errc{} || stop != end || seconds < 0 ||
      seconds > max_connect_timeout_s) {
    return std::nullopt;
  }
  return seconds;
}

/* Reads the module arguments. Bad arguments are logged and ignored. */
inline konami_options parse_options(pam_handle_t *pamh, int argc,
                                    const char **argv) {
  konami_options options{};
  for (int i = 0; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == ask_argument) {
      options.ask = true;
      continue;
    }
    if (!arg.starts_with(connect_timeout_key)) {
      pam_syslog(pamh, LOG_ERR, "unknown argument [%s]", argv[i]);
      continue;
    }
    const auto seconds = parse_seconds(arg.substr(connect_timeout_key.size()));
    if (!seconds) {
      pam_syslog(pamh, LOG_ERR, "bad value in argument [%s]", argv[i]);
      continue;
    }
    options.connect_timeout_ms = *seconds * 1000;
  }
  return options;
}

using steady_clock = std::chrono::steady_clock;

inline int ms_until(steady_clock::time_point deadline) {
  const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
      deadline - steady_clock::now());
  return static_cast<int>(std::max<int64_t>(left.count(), 0));
}

/* Gives the user time to connect a controller when none is present. */
inline bool wait_for_controller(controller_set &controllers,
                                pam_handle_t *const &pamh,
                                int connect_timeout_ms) {
  if (!controllers.empty()) {
    return true;
  }
  if (connect_timeout_ms <= 0) {
    return false;
  }
  pam_info(pamh, "[No controller found. Connect one within %d seconds]",
           (connect_timeout_ms + 999) / 1000);

  const auto deadline =
      steady_clock::now() + std::chrono::milliseconds(connect_timeout_ms);
  while (controllers.empty()) {
    const int left = ms_until(deadline);
    if (left <= 0 || !controllers.wait_events(left)) {
      return false;
    }
  }
  return true;
}

/* Blocks until the user presses the confirm button on any controller. The
 * events of all controllers join into one code, in time order.
 *
 * The messages are prompts, not chatter, so PAM_SILENT does not hide them.
 * Without them the user would not know that the module waits for buttons.
 * sudo sets PAM_SILENT.
 *
 * PAM_CRED_UNAVAIL means that no controller was there to use.
 *
 * The grabs last as long as the set. Several prompts on one set leave no gap
 * for other programs. */
inline konami_return_t<konami>
_pam_konami_ask_code(controller_set &controllers, pam_handle_t *const &pamh,
                     const konami_options &options, const char *prompt) {
  if (!wait_for_controller(controllers, pamh, options.connect_timeout_ms)) {
    return std::unexpected(PAM_CRED_UNAVAIL);
  }
  controllers.discard_pending();
  controllers.reset_state();

  pam_info(pamh, "%s", prompt);

  const auto deadline =
      steady_clock::now() + std::chrono::milliseconds(input_timeout_ms);

  konami code{};
  while (true) {
    const int left = ms_until(deadline);
    if (left <= 0) {
      return std::unexpected(PAM_AUTH_ERR);
    }

    auto events = controllers.wait_events(left);
    if (!events) {
      return std::unexpected(events.error());
    }

    for (const auto &item : *events) {
      if (item.event.code == confirm_button) {
        if (!code.empty()) {
          return code;
        }
        continue;
      }
      if (code.size() >= max_code_len) {
        return std::unexpected(PAM_AUTH_ERR);
      }
      code.push_back(item.event);
    }

    if (controllers.empty()) {
      return std::unexpected(PAM_CRED_UNAVAIL);
    }
  }
}

/* One prompt with its own grab session. */
inline konami_return_t<konami>
_pam_konami_ask_code(pam_handle_t *const &pamh, const konami_options &options,
                     const char *prompt = "[Please input your konami code, "
                                          "then press START]") {
  controller_set controllers(pamh);
  if (!controllers.valid() || !controllers.start()) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }
  return _pam_konami_ask_code(controllers, pamh, options, prompt);
}

} // namespace pam_konami
