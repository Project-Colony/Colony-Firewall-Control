# Preferences

Click **Colony Firewall** at the top of the app's sidebar to open
Preferences; click it again, press Esc or use **Close** to go back. Every
change applies at once and is saved at once: there is no Save button.

## What you can set

| Category | Section | What it does |
|---|---|---|
| General | Language | English, French, or the system language (`LC_ALL`, then `LC_MESSAGES`, then `LANG`). The window switches at once; the tray follows the next time it starts. `cfc` stays in English. |
| Appearance | Theme, Colors, Typography, Effects, Preview | The shared Colony themes and accents, the text size, and visual effects. Parchment is the default theme. |
| Accessibility | Vision, Motion, Reading | High contrast, the OpenDyslexic font, reduced motion, and a text scale on top of the Typography size. |
| Prompts | When a prompt arrives | **Bring the window forward**: the first prompt of a burst shows the Prompts tab and raises the window. Off, only the sidebar badge counts it. It stays where it is while the tray asks in the prompt window. |
| Prompts | Unanswered prompts | Shows what the daemon does with a prompt nobody answers. It is set in `/etc/colony-firewall/daemon.toml`, not here. |
| Notifications | How to ask | **Show prompts**: in [a window of their own](#the-prompt-window) (the default), as [desktop notifications](#notifications), or only in this app. With the last one the tray does not subscribe to prompts, so with no app window open the daemon applies its policy at once. |
| About | | The app and daemon versions, whether the daemon accepts changes from this copy of the app, and the paths below. |

With reduced motion on (or effects off), prompts have no countdown bar, only the
seconds left in text.

## The prompt window

When a program asks, the tray opens a small window in the bottom right corner
of the screen in use. It shows one prompt at a time, the oldest first, with
"1 of 3" when others wait. Allow and Block store a lasting rule for the program.
"Not now" is the app's "Block for now", with the time it lasts beside it.
"Details" opens the app, where Customize is. An app that is open already comes
forward on its Prompts tab, as it does for a click on the tray icon and for a
second start from the application menu. Where the desktop does not let a program
raise its window, the app closes it and opens it again where you are, with
everything as it was. An open app that does not answer within 3 seconds, or that
an upgrade has replaced, stays where it is and a new one opens.

When another machine connects to a program of yours, the card names the program,
the address and the port. Allow is for the local network then, and a third
button above it and Block is "Allow from anywhere". "Not now" lasts until the
program restarts.
[Incoming connections](incoming.md#the-question) says what each one stores.

Two programs get other buttons when they ask for an outgoing connection:

- One whose file could not be identified gets "Allow once" in place of Allow,
  for the connection shown. No lasting Allow can be stored for it.
- One that no rule can name gets "Allow once" and "Not now", which then holds
  for the destination shown.

The window never takes the keyboard, so typing in another window cannot answer
a prompt. The buttons are pale and do nothing for a second after a card appears
or takes the place of another. That second starts over when the machine has
slept and, on Wayland, when the compositor reports that the card was hidden
until then, as behind a lock screen or on a screen that is off. A click is
refused, once, when the card came under the pointer less than a second before
and the pointer is still within 10 px of where it was then.

When an answer fails, the card says why and can be answered again; if the prompt
is over by then, the window says so for 5 seconds. It uses the theme, the
language and the text size chosen here, read each time it starts. It leaves 30
seconds after its last prompt.

Where the window can be shown:

| Session | |
|---|---|
| Wayland with `wlr-layer-shell` (Hyprland, sway, KDE Plasma) | in front of every window, full screen ones included |
| X11 | in the corner of the primary screen; a window raised later can cover it |
| GNOME on Wayland | not at all: a window of ours would take the keyboard there |

Where it cannot be shown, the tray uses notifications until it is started again.
After three windows in a row that failed it uses them for a minute, then tries
the window again. A prompt the window does not show within 3 seconds, or stops
showing, goes to a notification; the tray ends the window first, so no prompt is
asked twice. Where no notification can be answered, because no server runs or it
draws no buttons, the tray starts the window again instead. After the third
failure it does not ask for a minute.

While the tray asks in this window, the app does not come forward for a prompt.
It does when no tray is running, and within 2 seconds when the tray stops asking
with a prompt open. While the app has the focus on its Prompts tab, this window
steps back. It is there again a second after you go to another window or tab, or
close the app, if a prompt is still open.

## Notifications

The tray asks the session's notification server for its capabilities at startup,
and again every 3 seconds until one answers, since at login the tray often
starts before the notification server. Bubbles need a server that supports
actions. With one that answers without actions, and no prompt window, the tray
only shows how many prompts wait, for the rest of the run.

Each prompt, and so each program, has one bubble. Allow and Block store a
lasting rule for the program. "Not now" is the app's "Block for now": it refuses
what waits and does not ask about the program again for the time the bubble
gives. For a process the daemon could not identify, that holds for the
destination shown, and the bubble says so. When no lasting Allow can be stored
for the program, Allow is replaced by "Allow once", which covers the connection
shown. A bubble about an incoming connection has "Allow local network", "Allow
from anywhere", "Block" and "Not now", in that order, because some desktops draw
only the first three. When the firewall refuses an answer or does not confirm
it, a notification says so.

The number of waiting connections changes in place, and the bubble closes when
the prompt is answered elsewhere or times out. At most 3 bubbles are up at
once; the overflow bubble ("N more prompts waiting") counts the rest, and each
of those takes a place that comes free while its deadline allows.

"Details" on a bubble, a click on the bubble itself and "Open Colony Firewall" on
the overflow bubble open the app window, which lists the prompts still waiting.
None of them answers a prompt. On servers that
broadcast button clicks (mako, for one), the buttons that allow or store a
rule open the app window instead of answering, and "Not now" still answers.
The last entry of the tray's menu, "Quit and stop asking", ends the questions
and leaves the firewall running; a last notification says so. To put the app
away, close its window instead.
The tray's menu shows how many programs are blocked without a rule, and that
line opens the app too. It has another line when something is wrong with
[incoming connections](incoming.md): they are not filtered although the filter is
on, the installation left them unfiltered, SSH was in use then and its port was
not found, all of them are dropped, or no rule lets in a port that `sshd` listens
on. That line opens the app on their tab.
Bubbles still on screen when the connection to the
daemon drops are closed, and the prompts still pending are shown again once it
is back. In a bubble's headline, `<`, `>` and `&` in a program name are shown
as `\u{3c}`, `\u{3e}` and `\u{26}`, so a notification server that renders the
headline as markup cannot hide part of the name.

## Where they are saved

One JSON file, written whole through a temporary file and a rename, so a crash
never leaves half of it:

```
$XDG_CONFIG_HOME/Colony/Colony Firewall Control/preferences.json
```

`~/.config` stands in for `$XDG_CONFIG_HOME` when that is unset. The file holds
only these settings. Nothing in it leaves the machine, and the daemon never
reads it.

The tray reads two keys from the same file when it starts, `language` and
`ask_with` (`"window"`, `"notification"` or `"app"`); quit it from its menu and
start it again after changing either. It never writes the file.

Up to 0.10 the file had `tray_notifications` instead. While there is no
`ask_with`, `false` there still means `"app"`; `true` was written at every save
and means nothing. The app drops the old key the next time it saves.

A value that is missing, unknown or of the wrong type falls back to its default
and the rest of the file is kept, so a file from a newer or older version, or
one edited by hand, never stops the app from starting. Deleting the file
resets every preference.

```json
{
  "selected_theme": "parchment",
  "selected_variant": "light",
  "auto_accent": false,
  "font_size": "default",
  "animations": true,
  "high_contrast": false,
  "dyslexia_font": false,
  "reduce_motion": false,
  "text_size_a11y": "default",
  "language": "system",
  "raise_on_prompt": true,
  "ask_with": "window"
}
```

`selected_accent` appears once an accent is picked. The first nine keys are the
ones every Colony program writes.
