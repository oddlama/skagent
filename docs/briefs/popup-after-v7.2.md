# brief: the popup after v7.2

Answered by design v7.3 (`V73.md`, kept with the handoff); what skagent
made of it is in [`pinentry.md`](../pinentry.md), design v7.3. Kept as it
was handed over.

For the designer of skagent's popup (design v7.2, behaviour in
[`pinentry.md`](../pinentry.md)). Everything that came up since v7.2 that
needs your eye: things we drew or worded ourselves to get them working,
two new uses of screens you made, and two parts that have no design yet.
Screenshots are named as `nix build .#screenshots` names them; those from
the VM test of the real popup are named where they are.

What follows, by how much it matters:

1. [Where typing goes](#1-where-typing-goes): the PIN field's caret and
   ring, the pointer over buttons, Esc. Users noticed these first.
2. [Any of a login's keys](#2-any-of-a-logins-keys): `any-key` for ssh, with
   a primary and a backup key.
3. [A changed Secure Boot state, and keys of any boot](#3-a-changed-secure-boot-state-and-keys-of-any-boot):
   a failure and a key kind worded by us.
4. [Reinserting after three wrong PINs](#4-reinserting-after-three-wrong-pins):
   a screen that ends today and should wait.
5. [The wizard's choice of machines](#5-the-wizards-choice-of-machines)
   (optional).
6. [Keys in the TPM](#6-later-keys-in-the-tpm) (later, optional): not built.

At the end: [what you asked to keep open](#7-open-from-your-v72-notes),
[what holds for all of it](#constraints) and
[what to hand back](#what-to-hand-back).

## 1. where typing goes

People pressed Esc and waited, typed without knowing whether the popup
had the keyboard, and pointed at the footer's Cancel without anything
changing. We fixed the behaviour; the look is ours and wants yours.

### the PIN field: the keyboard, the caret

The ring of the PIN field said "focused" all the time, also when the
keyboard was elsewhere. On a compositor with layer-shell the popup takes
the keyboard. On one without (GNOME) it is an ordinary window, which may
open without the keyboard, and typing then goes to the window behind it.

Now (VM test `vm-pinentry`, `result/pin-with-keyboard.png` and
`result/pin-without-keyboard.png`):

- **With the keyboard:** the 2 px ring in the accent, and a caret: 2 × 20 px,
  the ring's colour, before the placeholder or after the dots. It blinks
  (530 ms), comes back with every key, and stands still after 10 s without
  a key, as GNOME's caret does. A wrong PIN's red ring and caret, a
  warning's amber.
- **Without the keyboard:** the ring in `border`, no caret. A wrong PIN's
  and a warning's ring keep their colour, for what they say.
- Over the field the pointer is a text cursor.

Questions:

- Is the ring the right carrier, or should the field change more (its
  fill, the placeholder's ink)?
- Without the keyboard, should the field say so ("Click here to type")?
  Today only the missing ring and caret say it.
- The caret's colour, width and blink.

### the pointer over what can be clicked

Nothing changed under the pointer. Now every button has a pointing hand and
a hover:

- **Footer legends** (`[Alt] Details`, `[Esc] Cancel`): the words in `text`
  and a `field` pill behind cap and words.
- **Filled buttons** (Try again, Close, the PIN's submit once something is
  typed): the fill 6 % darker in light, 6 % lighter in dark.
- **Copy buttons** (the command on a card, a fingerprint in Details): a
  `field` square behind the icon.

Questions: the hover of each; a pressed state; whether Tab's focus ring
(2 px in `text`) and the hover should look related.

### Esc leaves at once

Esc used to take a second or two: the popup told the agent and waited
for it to close the window, which the agent keeps a second longer for a
request that may follow (`KEEP_OPEN`). Now the popup leaves as soon as Esc
ends the request. A request that follows, or one that waited in line,
opens a new window. Esc on `pair` declines pairing and the request goes
on, so the popup stays there.

Questions: the window disappears at once, without a fade. Should it fade
out (how long), or is at once right for Esc? With requests in line the
window closes and another opens: should it stay for them instead?

## 2. any of a login's keys

Users have a primary and a backup key on every server, as the wizard tells
them to. ssh offers the agent's keys one by one, and asks for a signature
only with one the server accepted. With neither security key plugged in,
the agent used to wait for whichever key ssh asked for first, the backup
say, and plugging in the primary showed `wrong-key`.

Now a login's wait also takes the security keys of the keys ssh offers
next. The popup shows `any-key`, as for a git signature
(`any-key-login`: "Log in as git to **github.com**", the backup's security
key first). Plugging in either goes on: for the backup at once; for the
primary, the request for the backup ends without a word, ssh asks for the
primary, and that request takes the same window (`finding`, then the PIN).
Esc ends the waits of the whole login. When the time runs out, `failed`
says `not-plugged-in` once.

Questions:

- Does `any-key` read right for a login? The footer lists the keys'
  labels (`🛟🐙 backup, github-work`).
- Between the two requests the window shows `any-key` for up to a second,
  then `finding`. A screen of its own for "going on with the other key",
  or nothing?

## 3. a changed Secure Boot state, and keys of any boot

A key "for this machine only" is now bound to the machine's Secure Boot
state as well (PCR 7): booted with Secure Boot off, other keys enrolled, or
into something they didn't sign, the machine derives no such key (a stick
the same keys signed boots in the same state). Two things came with it,
worded and drawn by us:

- **The failure `boot-state-changed`** (`failed-boot-state-changed`):
  "This machine's Secure Boot state changed since work laptop was made",
  with a card: "work laptop works only in the Secure Boot state it was made
  in." and what to do. It stays until closed, like the other failures to
  act on. It comes before any PIN or touch. The card says that booting as
  when the key was made brings it back (Secure Boot on, the same
  databases, a dock in or out as then); after an update of the databases
  or the firmware (a `dbx`, Microsoft's 2023 certificates) it doesn't, and
  a new key is made. The card has to hold both.
- **A key of this machine in any boot** (`key-any-boot-details`): made only
  when asked for by name, for machines without Secure Boot. It has the same
  computer mark as the default; Details says "This one only, with its TPM,
  in any boot", where the default's says "with its TPM and Secure Boot".

Questions: the failure's words and card; whether a key of any boot needs a
mark of its own, or Details is enough.

## 4. reinserting after three wrong PINs

After three wrong PINs in a row a security key wants to be unplugged and
plugged in again before it takes another PIN. `replug` says so ("Reinsert
Desk 5C NFC", the tries left above the slot, the slot dashed without a
time), and today the request ends there. It should wait: notice the key
going and coming, then ask for the PIN again in the same window.

Questions:

- Does the slot show the two steps (out, then in) or one?
- A time limit, like other waits (the fuse), or none?
- The PIN screen after it: anything that says this is the try after the
  reinsertion, with the tries left?

## 5. the wizard's choice of machines

Optional, as before. `skagent new` asks "Which machines can use it?":

- "Any machine you plug the security key into"
- "Only this one", hint: "with its TPM, booted with its Secure Boot keys
  and databases as now: each machine gets its own key"
- "Only this one, in any boot", hint: "whoever boots it otherwise, from
  any USB stick, can make it with your security key and PIN"

Choosing the last shows a warning before anything is asked. Without Secure
Boot the wizard first says "This machine doesn't boot with Secure Boot, so
a key for it alone can't be bound to how it boots." and offers the first
and the last. Your words for the items, the hints, the remark and the
warning ([`wizard.rs`](../../crates/skagent/src/wizard.rs),
`ANY_BOOT_WARNING` in [`derived.rs`](../../crates/skagent/src/derived.rs)).

## 6. later: keys in the TPM

Not built; planned in [`tpm.md`](../plans/tpm.md), for when you have time. Keys
that live in this machine's TPM, confirmed with a fingerprint instead of a
touch, optionally unlocked by a YubiKey after every boot, lock and suspend.
The popup would need:

- **an unlock:** "Unlock this laptop's keys" with the YubiKey's PIN and
  touch, once per boot, lock or suspend;
- **a fingerprint:** "Touch the fingerprint reader", per use, or once for a
  while (for the terminal session it came from, minutes, a number of uses);
- **a name for the machine** where today a YubiKey is named ("this laptop");
- **failures:** no reader, the reader claimed by something else (a lock
  screen), no match, the boot state changed.

## 7. open from your v7.2 notes

- **"logins and signatures":** Details may later list which signatures a
  grant covers (git commits, files). Still open: what Details lists.

## constraints

As for v7.2:

- **The frame:** 360 × 400, the fixed places, one countdown per screen, the
  target the only bold text; the card under the popup for what agreeing
  also does.
- **`SHOWN`:** the agent asks the security key only after the popup said
  the screen is on display.
- **Words the agent can fill in:** hosts, labels, the security keys'
  names, at the lengths they have.
- **Both themes,** and the styles users set in `[popup]` (`styled/`).
- **Interaction:** typing, Enter, Esc, Tab, Alt (Details) and the pointer.
  The keyboard goes to the PIN wherever Tab is.

## what to hand back

- 1: the PIN field with and without the keyboard (empty, typed, wrong PIN),
  the caret; hover (and pressed, if any) for each kind of button; whether
  Esc fades;
- 2: `any-key` for a login, and the moment between two requests;
- 3: `failed` with `boot-state-changed`, and the key of any boot where it
  shows;
- 4: `replug` waiting for the reinsertion, and the PIN after it;
- 5 (optional): the wizard's words;
- 6 (optional): the TPM keys' screens.

Both themes, the copy for each line, so that the popup and
`nix build .#screenshots` follow it.
