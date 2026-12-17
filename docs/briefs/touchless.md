# brief: the popup's touchless screens

For the designer of skagent's popup (design v7.1, behaviour in
[`pinentry.md`](../pinentry.md)). What skagent needs from the popup when a
touch, or a PIN, allows more than the request it is asked for. The agent
side is built for stock pinentry and askpass; the popup doesn't offer it
yet, so with the popup every signature still takes a touch. The rules behind
it are in [`ssh-derived.md`](../ssh-derived.md), consent.

## what is new

Until now one touch was one signature, with one exception: the touch that
starts a batch of decryptions (`batch-touch`, "Decrypt **up to 30 files**
for 10 min"). Now there are several ways in which one touch, or one typed
PIN, lets later requests go through **without anything on the screen**. We
call that a *grant*, and what follows it *touchless*:

1. **An SSH key that signs without a touch** (first, and the reason for
   this brief). A key made with `ssh-keygen -O no-touch-required`, or set to
   it in the configuration. After the user agrees, its logins (and, if the
   configuration says so, its git signatures) go through without a touch
   and without the popup, until the PIN is forgotten. The private key stays
   on the security key.
2. **An unlocked key** (later): a key derived from the security key, held in
   memory after one touch, signing without a touch until the PIN is
   forgotten. A variant stays unlocked when the security key is unplugged.
3. **A batch of signatures:** like the batch of decryptions, for a command
   (`skagent batch -- ansible-playbook …`), one key at a time: the first
   login with a key starts the batch for it ("and then sign the logins
   `ansible-playbook site.yml` asks for without a touch, for up to 10
   minutes"), with a number if the batch has one ("up to 50 of the
   logins"). Built for pinentry and askpass; with the popup every such login
   takes a touch until it has this screen.
4. **A forwarded request to an unlocked key:** a remote host uses a key
   that is held in memory. Not a grant, but a warning the user has to see
   before they touch. Built for pinentry and askpass (", with the key
   unlocked in this machine's memory: a remote host is using it"); the popup
   never unlocks a key, so it never meets one until it can.

The screens of this brief are for 1, so drawn that 2 to 4 can follow from
them.

## the moment

The user runs `ssh host` or `git push`, as every day. The popup comes up as
always, and asks for the PIN or the touch. This time the screen also says
that agreeing means **the next ones won't ask**, and until when. The user
has to notice that, once, without being slowed down every day: it comes back
after every lock, sleep, `skagent forget`, and after 8 hours at most.

After it, there is nothing on the screen for that key's signatures. That
silence is the point, and it is why the moment before it matters: the screen
that grants it is the last thing the user sees about it.

## what the screen has to say

1. **What this request is**, as now: "Log in as git to **github.com**",
   with who asked.
2. **That it grants more:** the key will sign *without a touch* after this.
3. **For what:** logins; logins and git signatures; and, if configured,
   also requests through forwarded agents (another machine using the key).
   Each widening is worth more attention than the one before; requests
   through forwarded agents most of all.
4. **Until when:** until the PIN is forgotten, which happens on screen
   lock, sleep, `skagent forget`, unplugging the security key, and after the
   key's PIN lifetime (8 h unless configured). Saying "until you lock the
   screen" may be closer to how people think about it.
5. **Which key:** the footer's label and emoji, as now.
6. **How to say no:** Esc. A no ends the request: it isn't signed with a
   touch instead (see open questions).

## the cases

| Case | Today with pinentry/askpass | What the popup needs |
| --- | --- | --- |
| PIN not cached | the PIN prompt names the grant; typing the PIN agrees, and this signature already goes without a touch | `pin` with the grant |
| PIN cached, no grant yet | a confirmation dialog names the grant (Allow, Cancel); then the signature takes a touch, which grants it once it verified | `touch` with the grant |
| grant in place | nothing | nothing |
| the user says no | the request ends | as for any cancel |
| done | nothing more | `signed` that says the key is now touchless, and until when |

A typed PIN in the popup's own `pin` screen counts as agreeing only if that
screen says it; the agent will tell the popup in the request.

## constraints

- **The v7.1 frame:** the 360 × 400 window, the fixed places (picture, what
  is asked, who asked, the slot, the line above the slot, the footer), one
  countdown per screen, no middle dots, the target the only bold text.
- **Colour:** amber is "look twice". A grant is a decision with lasting
  effect, not an alarm; the forwarded scope is closer to one.
- **`SHOWN`:** the agent asks the security key only after the popup said
  the screen is on display. The grant's words have to be on that screen,
  not behind Details.
- **Words the agent can fill in:** the scope (logins, git signatures,
  forwarded), the end (the PIN lifetime left, in hours or minutes), the key.
  Long values need the same treatment as the headline's (`fit.rs`).
- **Both themes,** and the styles users set in `[popup]`.
- **No new interaction without need.** Today the popup's keys are typing,
  Enter, Esc and Alt (Details).

## open questions for the design

- **"Just this once."** Should the user be able to sign this request with a
  touch but without granting anything (a second action next to Esc)? The
  agent can do either; a no now ends the request.
- **The first touchless signature.** After the grant there is nothing on
  screen. Should the first silent one show something brief (a passing
  `signed` without focus)? A desktop notification is another place, but it
  may not show.
- **Seeing a grant later.** `skagent list` will show which keys are
  touchless. Does the popup need a way to show it, or a running grant a
  standing notification with a Stop button like a batch's?
- **One screen or two** for "this request" and "the grant": the slot can
  carry only one action.

## unlocked derived keys

Derived SSH keys of the policy `unlocked` (`docs/ssh-derived.md`) are
unlocked by their first use from this machine, or by `skagent ssh unlock`:
the derivation's PIN and touch keep the key in memory, and it signs logins
without a touch until skagent forgets the PIN, its lifetime is up, the user
presses Stop in its standing notification, or (unless `unlocked-detached`)
the security key is unplugged. With pinentry and askpass the prompt says so;
the popup has no words for it yet, so there such keys take a touch every
time. What it would need, next to the cases above:

- `pin` and `touch` for a signature that unlocks the key, and for `skagent
  ssh unlock` (no signature: "Unlock work laptop", with what it grants and
  until when, and whether it outlasts unplugging);
- what shows that a key is unlocked, if anything beyond the notification.

## what to hand back

Screens with names, in both themes, for: `pin` with the grant, `touch` with
the grant, `signed` after a grant, each for the three scopes (logins; logins
and git signatures; with forwarded requests), and with a long host and a
long key label. The copy for each line, so the popup and `nix build
.#screenshots` can follow it.
