#include "code_input.hpp"
#include "konami_code.hpp"
#include "konami_store.hpp"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <syslog.h>

using namespace pam_konami;

namespace {

constexpr const char *controllers_key = "pam_konami_controllers";
constexpr const char *target_key = "pam_konami_target";

enum class change_target { password, code };

/* The answer is kept in the PAM handle as the address of one of these. */
char code_marker;
char password_marker;

konami_return_t<std::string> get_user_name(pam_handle_t *pamh) {
  const char *name_ptr = nullptr;
  const int rc = pam_get_user(pamh, &name_ptr, nullptr);
  if (rc == PAM_CONV_AGAIN) {
    return std::unexpected(PAM_INCOMPLETE);
  }
  if (rc != PAM_SUCCESS) {
    return std::unexpected(rc);
  }
  if (name_ptr == nullptr) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }

  std::string name{name_ptr};
  if (!valid_user_name(name)) {
    pam_syslog(pamh, LOG_NOTICE, "bad username [%s]", name.c_str());
    return std::unexpected(PAM_USER_UNKNOWN);
  }
  return name;
}

/* Asks which secret to change. If the question cannot be asked, the answer is
 * "password", so the normal password change goes on. */
change_target ask_target(pam_handle_t *pamh) {
  char *answer = nullptr;
  const int rc =
      pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &answer,
                 "Change your konami code instead of your password? [y/N] ");
  const bool wants_code = rc == PAM_SUCCESS && answer != nullptr &&
                          (answer[0] == 'y' || answer[0] == 'Y');
  if (answer != nullptr) {
    explicit_bzero(answer, std::strlen(answer));
    free(answer);
  }
  return wants_code ? change_target::code : change_target::password;
}

/* PAM calls the module twice. The question is asked only once. */
change_target chosen_target(pam_handle_t *pamh) {
  const void *saved = nullptr;
  if (pam_get_data(pamh, target_key, &saved) == PAM_SUCCESS &&
      saved != nullptr) {
    return saved == &code_marker ? change_target::code
                                 : change_target::password;
  }
  const change_target target = ask_target(pamh);
  pam_set_data(pamh, target_key,
               target == change_target::code ? &code_marker : &password_marker,
               nullptr);
  return target;
}

void drop_controllers(pam_handle_t *, void *data, int) {
  delete static_cast<controller_set *>(data);
}

/* The grab session lives in the PAM handle. It lasts from the check phase to
 * the update phase, and over every prompt in them. */
konami_return_t<controller_set *> shared_controllers(pam_handle_t *pamh) {
  const void *existing = nullptr;
  if (pam_get_data(pamh, controllers_key, &existing) == PAM_SUCCESS &&
      existing != nullptr) {
    return const_cast<controller_set *>(
        static_cast<const controller_set *>(existing));
  }

  auto fresh = std::make_unique<controller_set>(pamh);
  if (!fresh->valid() || !fresh->start() ||
      pam_set_data(pamh, controllers_key, fresh.get(), drop_controllers) !=
          PAM_SUCCESS) {
    return std::unexpected(PAM_SYSTEM_ERR);
  }
  return fresh.release();
}

void release_controllers(pam_handle_t *pamh) {
  pam_set_data(pamh, controllers_key, nullptr, nullptr);
}

struct release_guard {
  pam_handle_t *pamh;
  ~release_guard() { release_controllers(pamh); }
};

} // namespace

/* Checks the code of the user against the stored hash. */
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc,
                                   const char **argv) {
  const konami_options options = parse_options(pamh, argc, argv);
  const bool silent = (flags & PAM_SILENT) != 0;

  const auto name = get_user_name(pamh);
  if (!name) {
    return name.error();
  }

  const auto stored = _pam_konami_get_code(*name);
  if (!stored) {
    return stored.error();
  }
  if (!stored->has_value()) {
    pam_syslog(pamh, LOG_WARNING,
               "user [%s] has no konami code; a code cannot be empty, so the "
               "entry or the database is missing",
               name->c_str());
    return PAM_AUTHINFO_UNAVAIL;
  }

  const auto code = _pam_konami_ask_code(silent, pamh, options);
  if (!code) {
    return code.error();
  }
  return _pam_konami_verify_code(*code, **stored) ? PAM_SUCCESS : PAM_AUTH_ERR;
}

/* This module has no credentials to set. */
PAM_EXTERN int pam_sm_setcred([[maybe_unused]] pam_handle_t *pamh,
                              [[maybe_unused]] int flags,
                              [[maybe_unused]] int argc,
                              [[maybe_unused]] const char **argv) {
  return PAM_SUCCESS;
}

/* Changes the code of the user. PAM calls this twice: first with
 * PAM_PRELIM_CHECK, then with PAM_UPDATE_AUTHTOK.
 *
 * With the "ask" argument, the user can choose the password instead. The
 * module then returns PAM_IGNORE, and the next module changes the password. */
PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc,
                                const char **argv) {
  const konami_options options = parse_options(pamh, argc, argv);
  const bool silent = (flags & PAM_SILENT) != 0;

  const auto name = get_user_name(pamh);
  if (!name) {
    return name.error();
  }

  if (options.ask && chosen_target(pamh) == change_target::password) {
    return PAM_IGNORE;
  }

  if (flags & PAM_PRELIM_CHECK) {
    const auto stored = _pam_konami_get_code(*name);
    if (!stored) {
      return stored.error();
    }
    if (!stored->has_value() || getuid() == 0) {
      return PAM_SUCCESS;
    }

    const auto controllers = shared_controllers(pamh);
    if (!controllers) {
      return controllers.error();
    }
    const auto old_code = _pam_konami_ask_code(
        **controllers, silent, pamh, options,
        "[Please input your current konami code, then press START]");
    if (!old_code) {
      release_controllers(pamh);
      return old_code.error();
    }
    if (!_pam_konami_verify_code(*old_code, **stored)) {
      release_controllers(pamh);
      return PAM_AUTH_ERR;
    }
    return PAM_SUCCESS;
  }

  if (flags & PAM_UPDATE_AUTHTOK) {
    const release_guard guard{pamh};

    const auto controllers = shared_controllers(pamh);
    if (!controllers) {
      return controllers.error();
    }
    const auto first = _pam_konami_ask_code(
        **controllers, silent, pamh, options,
        "[Please input your new konami code, then press START]");
    if (!first) {
      return first.error();
    }
    const auto second = _pam_konami_ask_code(
        **controllers, silent, pamh, options,
        "[Please input the new konami code again, then press START]");
    if (!second) {
      return second.error();
    }
    if (*first != *second) {
      pam_error(pamh, "[The codes do not match]");
      return PAM_AUTHTOK_ERR;
    }

    const auto hash = _make_hash(*first);
    if (!hash) {
      return hash.error();
    }
    if (!_pam_konami_store_code(*name, *hash)) {
      return PAM_AUTHTOK_ERR;
    }
  }

  return PAM_SUCCESS;
}
