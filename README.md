# pam_konami

Log in with a code on your game controller. Press some buttons, press START, done.

The module keeps the presses *and* the releases. "hold A, tap B" is a different code than
"tap A, tap B". It listens to all connected controllers at once, and it keeps
the input to itself while you type it (aside from hidraw, more bellow)

## Install

    make
    sudo make install

On Arch Linux the package will be `pam_konami-git` on the AUR.

## Set up

Add the module as 'sufficient' in your pam config

    auth  sufficient  pam_konami.so
    auth  required    pam_unix.so

To set your code, use `passwd`. Put the module above your password module
in `/etc/pam.d/passwd`, with the `ask` argument:

    password  [success=done ignore=ignore default=die]  pam_konami.so ask
    password  required                                  pam_unix.so

`passwd` then asks "Change your konami code instead of your password? [y/N]".

Options: `connect_timeout=N` waits up to N seconds for you to plug in a
controller (the default is to not wait, so no controller counts as "no credentials could be gotten").
`ask` is for the password stack, see above.

## Good to know

- A user with no code gets skipped
- It needs root. Programs that run as a normal user, like some screen lockers,
  will fall through to the password, idk if there's a good way around this aside from udev rules, or group magic
- If a remapper already grabbed the controller, the module takes the grab for
  a moment and gives it back. That needs root too
- Programs that read the raw HID device (steam does) can still see your
  buttons, so the module writes a warning to syslog when it finds one
  (unfortunately the kernel is hard to convince to silence that while you
  input, so don't have a keylogger installed I guess lol)
- This is a convenience, not a replacement for a strong password. A random code
  of about 10 presses is roughly as strong as a short PIN, so make it long, and
  don't use the real Konami code lol. Keep your password as the fallback.
