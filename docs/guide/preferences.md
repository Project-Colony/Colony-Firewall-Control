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
| Prompts | When a prompt arrives | **Bring the window forward**: the first prompt of a burst shows the Prompts tab and raises the window. Off, only the sidebar badge counts it. |
| Prompts | Unanswered prompts | Shows what the daemon does with a prompt nobody answers. It is set in `/etc/colony-firewall/daemon.toml`, not here. |
| Notifications | Tray | **Show prompts as notifications**: the tray shows each prompt with buttons to answer it. Off, the tray neither shows them nor subscribes to prompts, so with no app window open the daemon applies its policy at once. |
| About | | The app and daemon versions, whether the daemon accepts changes from this copy of the app, and the paths below. |

With reduced motion on (or effects off), the countdown bar on each prompt is
replaced by the seconds left, in text.

## Tray notifications

With prompt notifications on, the tray asks the session's notification server
for its capabilities at startup, and again every 3 seconds until one answers,
since at login the tray often starts before the notification server. Bubbles
start once a server that supports actions appears; with one that answers
without actions, the tray keeps its plain count notification for the rest of
the run.

Each prompt, and so each program, has one bubble. Allow and Block store a
lasting rule for the program. "Not now" is the app's "Block for now": it
refuses what waits and does not ask about the program again for the time the
bubble gives. For a process the daemon could not identify, that holds for the
destination shown, and the bubble says so. When no lasting Allow can be stored
for the program, Allow is replaced by "Allow once", which covers the connection
shown. When the firewall refuses an answer or does not confirm it, a
notification says so.

The number of waiting connections changes in place, and the bubble closes when
the prompt is answered elsewhere or times out. At most 3 bubbles are up at
once; the overflow bubble ("N more prompts waiting") counts the rest, and each
of those takes a place that comes free while its deadline allows.

"Details" on a bubble and "Open Colony Firewall" on the overflow bubble open
the app window, which lists the prompts still waiting. On servers that
broadcast button clicks (mako, for one), the buttons that allow or store a
rule open the app window instead of answering, and "Not now" still answers.
The tray's menu shows how many programs are blocked without a rule, and that
line opens the app too. Bubbles still on screen when the connection to the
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
`tray_notifications`; quit it from its menu and start it again after changing
either. It never writes the file.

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
  "tray_notifications": true
}
```

`selected_accent` appears once an accent is picked. The first nine keys are the
ones every Colony program writes.
