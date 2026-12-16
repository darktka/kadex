# Wearing a KDX theme

KDX let people theme the client, and between 2003 and 2005 a community made
about a hundred of them. The Wineskin bundle in `vendor/` still carries
**106**: *TRON*, *Amber CRT*, *BeOS*, *MacOS Classic*, *WinXP*, *Matrix Ice*,
*Boilerplate*, *Terminal-MONO* and the rest. This client reads them.

## Using one

Copy the `.hap` files you want into `~/.kdxui/appearances/`, then
**Settings → Appearance...**, and double-click one. The choice is remembered.
*KDX Default* puts the original look back.

The files in this repository are at:

    vendor/KDX Suite_mac/.KDX Suite.app/Contents/SharedSupport/prefix/
        drive_c/KDX Client/Appearances/

## What is read, and what is guessed

A `.hap` is a small binary file: a `%HAP` header, a section table, some
metadata (when it was made, its name, its author) and a palette of **204
colours**. Files of about a kilobyte are colour-only; the large ones also
carry images, which are not read — the palette alone is what makes a theme
recognisable.

Haxial's own editor knows what all 204 slots mean. We do not, so three are
identified and the rest is derived:

| Slot | Role | How it was identified |
|---|---|---|
| 2 | window and panel background | `standard.hap` is the Windows-classic look and this is `#d4d0c8`, its 3D face colour |
| 12 | title bar | the same file has `#0a246a` here, the classic active caption |
| 13 | title bar text | the white beside it |

Those three hold across every theme checked by hand — *Black And White* has a
white face and a black caption, *Amber CRT* a near-black face and a dark amber
caption, *TRON* black with a red caption. Everything else (bevels, dimmed
text, field colours) is derived from them by contrast, so a theme is always
legible, and the accent — what actually makes a theme *itself* — is taken as
the brightest saturated colour among the low slots, which is where a theme's
own choices live. That is why *Amber CRT* comes out amber, *TRON* cyan and
*Matrix Ice* green.

This is an honest approximation, not a claim to have recovered Haxial's
table. If the full slot list is ever recovered from `AppearanceEdit.exe`, the
mapping improves and nothing else has to change.

## Making everything bigger

**Settings → Size** offers 85%, 100%, 125%, 150% and 200%, and it is
remembered.

It is not a font setting. Every window in this client is laid out at fixed
coordinates — 9pt text in an 18-pixel row, a button at x=84 — so enlarging
only the text would push it out of everything it sits in. Instead the whole
coordinate space is scaled at the one place all drawing goes through: the
layouts are untouched and the client is simply drawn larger, the way a
magnifier works.

Two consequences worth knowing. The desktop gets *smaller* measured in the
units windows are placed in — 1024×768 becomes 682×512 at 150% — so windows
that would fall off the edge are brought back, and a very large window is
trimmed. And text measurement stays in those same units, so wrapping does not
change when you change the size: a chat log folded at 100% reads identically
at 200%, only bigger.

## What a theme does not change

**Fonts.** A `.hap` carries no fonts. The size control above is ours.

**Your own colours, or anyone else's.** Every KDX user picks a foreground and
a background for their name (§6.1 of `protocol.md`), and those arrive from the
server. They are left exactly as they came — which matters more than it
sounds, because the stock pair is the same yellow and black the default theme
uses for a selected row.

**Images.** The big themes carry button and background bitmaps. Reading them
is possible and is not done.
