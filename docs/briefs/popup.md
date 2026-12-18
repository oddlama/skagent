# brief: the popup's next screens

> Answered by design v7.2: what skagent does with it is in
> [`pinentry.md`](../pinentry.md), design v7.2. Since then, per-host keys
> are bound to the Secure Boot state, and two things came with it, worded
> and drawn by skagent for now: the failure `boot-state-changed` (the
> screenshot `failed-boot-state-changed`), and a key of this machine in
> any boot, which has the default's mark and "in any boot" in Details
> (`key-any-boot-details`). Whether the second needs a mark of its own is
> the designer's to say.

For the designer of skagent's popup (design v7.1, behaviour in
[`pinentry.md`](../pinentry.md)). Everything the agent does now that the
popup has no screen or no words for, in one brief, so that it can be
designed at once. The agent side is built and tested with stock pinentry
and askpass; with the popup, the parts that need new screens stay off until
it has them. The rules behind them are in
[`ssh-derived.md`](../ssh-derived.md) and [`age.md`](../age.md).

What follows, by how much it matters:

1. [Signing without a touch](#1-signing-without-a-touch): grants, unlocked
   keys, batches of signatures, a remote host using an unlocked key. Until
   the popup has these screens, every signature takes a touch with it.
2. [Failures without words](#2-failures-without-words): what the popup
   shows as "something else" today.
3. [Making keys](#3-making-keys): words that are no longer true.
4. [What kind of key](#4-what-kind-of-key): post-quantum keys, and keys
   bound to this machine. Decided: the popup shows both.
5. [The terminal wizard](#5-the-terminal-wizard-skagent-new),
   `skagent new`: its words and flow, for a look (optional).

At the end: [what holds for all of it](#constraints) and
[what to hand back](#what-to-hand-back).

## 1. signing without a touch

Until now one touch was one signature, with one exception: the touch that
starts a batch of decryptions (`batch-touch`, "Decrypt **up to 30 files**
for 10 min"). Now one touch, or one typed PIN, can let later requests go
through **without anything on the screen**. We call that a *grant*, and
what follows it *touchless*.

### the moment

The user runs `ssh host` or `git push`, as every day. The popup comes up as
always, and asks for the PIN or the touch. This time the screen also says
that agreeing means **the next ones won't ask**, and until when. The user
has to notice that once, without being slowed down every day: it comes back
after every lock, sleep, `skagent forget`, and after 8 hours at most.

After it there is nothing on the screen for that key's signatures. That
silence is the point, and it is why the moment before it matters: the
screen that grants it is the last thing the user sees about it.

### what the screen has to say

1. **What this request is**, as now: "Log in as git to **github.com**",
   with who asked.
2. **That it grants more:** what follows goes without a touch.
3. **For what:** logins; logins and git signatures; and, if configured,
   also requests through forwarded agents (another machine using the key).
   Each widening is worth more attention than the one before; requests
   through forwarded agents most of all.
4. **Until when:** until the PIN is forgotten, which happens on screen
   lock, sleep, `skagent forget`, unplugging the security key, and after the
   key's PIN lifetime (8 h unless configured). "Until you lock the screen"
   may be closer to how people think about it.
5. **Which key:** the footer's label and emoji, as now.
6. **How to say no:** Esc. A no ends the request: it isn't signed with a
   touch instead (see the open questions).

### the four kinds

**a. An SSH key that signs without a touch.** An sk key made with
`ssh-keygen -O no-touch-required`, or set to it in the configuration. After
the user agrees, its logins (and, if the configuration says so, its git
signatures) go through without a touch and without the popup, until the PIN
is forgotten. The private key stays on the security key.

| Case | Today with pinentry/askpass | What the popup needs |
| --- | --- | --- |
| PIN not cached | the PIN prompt names the grant; typing the PIN agrees, and this signature already goes without a touch | `pin` with the grant |
| PIN cached, no grant yet | a confirmation names the grant (Allow, Cancel); then the signature takes a touch, which grants it once it verified | `touch` with the grant |
| grant in place | nothing | nothing |
| the user says no | the request ends | as for any cancel |
| done | nothing more | `signed` that says the key is now touchless, and until when |

A typed PIN in the popup's own `pin` screen counts as agreeing only if that
screen says it; the agent tells the popup in the request.

**b. An unlocked key.** An SSH key derived from the security key, of the
policy `unlocked`: its first use from this machine, or `skagent ssh
unlock`, derives it with the PIN and a touch and holds it in memory. Then
it signs logins without a touch until skagent forgets the PIN, its lifetime
is up, the user presses Stop in its standing notification (which exists,
and counts what it signed), or the security key is unplugged. A key of the
policy `unlocked-detached` stays unlocked when the security key is
unplugged: for a machine that goes on working while the user walks away
with the key.

The prompt today: "…, and then keep the key unlocked: for up to 8 hours it
signs logins from this machine without a touch, until skagent forgets the
PIN" (and ", also while the security key is unplugged" for a detached one).
Needed:

- `pin` and `touch` for a signature that unlocks the key;
- `skagent ssh unlock`, which signs nothing: "Unlock **work laptop**", with
  what it grants, until when, and whether it outlasts unplugging;
- what shows that a key is unlocked, if anything beyond the notification.

**c. A batch of signatures.** Like the batch of decryptions, for a command
(`skagent batch -- ansible-playbook site.yml`), one key at a time: the first
login with a key starts the batch for it ("and then sign the logins
`ansible-playbook site.yml` asks for without a touch, for up to 10
minutes"), with a number if the batch has one ("up to 50 of the logins").
The batch's standing notification with its Stop button exists. Needed: the
`pin` and `touch` of the first login, as `batch-touch` is for files.

**d. A remote host using an unlocked key.** A login through a forwarded
agent (another machine asks) with a key that is held in memory. Not a grant:
a warning the user has to see before they touch, and the touch only
confirms (the key isn't derived again). Today: "…, with the key unlocked in
this machine's memory: a remote host is using it"; with a cached PIN a
confirmation comes first, and a no ends the request. Needed: `pin` and
`touch` with that warning. With `forwarded = "allow"` in the configuration,
the unlock covers forwarded logins too, and the unlock's own screen offers
that (the widest scope of 1a).

The screens of 1a can carry b to d: the same frame, other words. Drawn
together, they stay one family.

### open questions

- **"Just this once."** Should the user be able to sign this request with a
  touch but without granting anything (a second action next to Esc)? The
  agent can do either; a no now ends the request.
- **The first touchless signature.** After the grant there is nothing on
  screen. Should the first silent one show something brief (a passing
  `signed` without focus)? A desktop notification is another place, but it
  may not show.
- **Seeing a grant later.** `skagent list` shows which keys are unlocked
  and until when. Does the popup need a way to show it, or a grant of 1a a
  standing notification with a Stop button like an unlock's?
- **One screen or two** for "this request" and "the grant": the slot can
  carry only one action.

## 2. failures without words

A request that fails shows `failed` with a reason, and these reasons have
words today: unplugged, not on this key, no PIN set, not plugged in in time,
a duplicate serial, an unrecognized device, a file not for this identity,
another identity than the file names. These have none, and show as
"something else; the agent's log says why":

| What happened | When | What the user can do |
| --- | --- | --- |
| **The security key holds no credential for SSH keys.** A new SSH key needs it, and creating it wasn't asked for. Nothing was put on the key, not even a touch. | `skagent ssh new` on a security key that never had an SSH key made on it, without `--create-credential` | `skagent ssh new --create-credential`, or `skagent new`, which asks; or plug in the security key the other keys come from |
| **Another security key than the one named.** The user agreed to create the credential on *test key two*; another one was plugged in or touched since. Nothing was asked of it. | `skagent new`, after its question | plug in the one named, and ask again |
| **The security key's answer was changed on its way.** The credential's own signature over it doesn't verify: a relay between the machine and the key, or a fault. Nothing of it was used or cached. Security-relevant: worth "look twice". | any use of a derived key or an age identity | unplug, look at what is between the key and the machine |
| **This machine's TPM gives another key.** A key bound to this machine derives another key than the one known: the TPM was cleared since, or the key was made on another machine. | any use of such a key; one touch was spent | make a new one (`skagent ssh new --host`) and replace it on the servers |
| **The batch made the signatures it was started for.** `skagent batch --signatures 3` and a fourth. Only once the popup has 1c: without it, no batch takes part. | a member of a batch | start another batch |

The agent adds a reason for each once the words exist; tell us if one of
them needs more than words (a key's name, a count, a host).

One more case has no screen at all: a key bound to this machine whose TPM
can't be asked (no TPM, no access, or tpm2-tss told to log) fails before
the popup opens, and the user sees only ssh's "agent refused operation".
**Should the popup open for a failure that comes before any question?**

## 3. making keys

The popup shows making keys: "Create **a new SSH key**", "Create **a new
age identity**", "Recover **the SSH key …**", and "Created …" at the end.
Some of that is no longer always true:

- **A new SSH key** takes the PIN and one touch where the security key
  holds the credential, the PIN and two touches where it creates it, and
  only the PIN where it may not create it (2, the first row).
- **A new age identity** takes the PIN and two touches, one to create, one
  to read its recipient. If the second never came, the next request
  finishes that identity: the PIN and **one** touch, and nothing is
  created. The popup then says "Created a new age identity", which isn't
  so. Needed: words for finishing ("the identity the security key holds"),
  on the touch and on the last screen. The agent tells the popup which it
  is.
- **The PIN prompt of pinentry and askpass** says "(the key blinks once,
  or twice the first time)" for a new SSH key and "(the key blinks twice)"
  for an age identity: said before the agent knows. If you have words that
  hold in every case, they go there too.

## 4. what kind of key

Decided: the popup shows when a key is **post-quantum**, and when it is
**bound to this machine**. Today it shows a key's label, its emoji and its
fingerprint (in Details). Since the last design a key can be:

- an sk key: on the security key, as before;
- a key derived from the security key: `ssh-ed25519`, or
  `ssh-mldsa44-ed25519`, which is **post-quantum** (ML-DSA-44 together with
  Ed25519; a signature has to pass both);
- of those, one any machine derives with the security key, or one **bound
  to this machine**: derived with this machine's TPM too, so every machine
  has another key, and only this one derives it. Planned: such a key is
  also bound to the machine's Secure Boot state by default, and one that
  isn't is an explicit choice, which the screens should tell apart from
  the default at a glance;
- of the policy `touch` (a touch for every signature), `unlocked` or
  `unlocked-detached` (1b).

Questions: where it shows (with the footer's label, on the screen, only in
Details), and how (a word, a mark, the picture). It has to fit the footer's
long labels, and both at once ("post-quantum, this machine only"). Whether
the policy shows too is yours to decide; 1b may answer it. The agent adds
what the popup needs to the key's description once the design says what
that is.

## 5. the terminal wizard, `skagent new`

Optional. `skagent new` is the entry point for new users: it asks in the
terminal, one question at a time, and makes an SSH key or an age identity.
Every choice is a vertical list (arrow keys, Enter), a yes or no too; Esc
or Ctrl-C stops. It uses the terminal's own basic colors only, and none
with `NO_COLOR`. The PIN never goes through it: the agent's prompt asks for
it. Its words today, the hint of the highlighted item in parentheses:

```
┌  skagent new
│
◆  What do you want to make?
│  ● An SSH key (for logins and git signatures)
│  ○ An age identity (to decrypt files)
│
◆  Which kind of SSH key?
│  ● ssh-ed25519 (every server takes it)
│  ○ ssh-mldsa44-ed25519 (post-quantum, for servers with OpenSSH 10.6)
│
◆  When does it take a touch?
│  ● For every signature
│  ○ Once, then unlocked (logins without a touch until skagent forgets the PIN or you unplug the key)
│  ○ Once, then unlocked, also unplugged (logins without a touch until skagent forgets the PIN)
│
◆  Which machines can use it?                       (only where the TPM can be opened)
│  ● Any machine you plug the security key into
│  ○ Only this one (with this machine's TPM: another key on every machine)
│
◆  A comment, after the key's recovery descriptor
│  work laptop
│
●  Your first SSH key here: if the security key holds no credential for SSH keys yet,
│  skagent creates one on it, with one more touch.  (only for the first key)
│
◇  Made the key
│
│  The same without questions: skagent ssh new --comment='work laptop'
└  Its public key line follows, for authorized_keys. Its comment starts with the
   key's recovery descriptor: keep it with the line.
ssh-ed25519 AAAA… skagent:v1:portable:touch:3f9c… work laptop
```

Other moments:

- a security key without the credential, where the machine knows SSH keys
  from another one: "*test key two* holds no credential for SSH keys. The
  SSH keys skagent knows come from another security key." ● Create the
  credential on *test key two* (the PIN again, then two touches) ○ Stop;
- an age identity where the machine knows one: "You have an age identity
  already." ● Make another one ○ Stop;
- an identity the security key held: "The security key held an identity
  this machine had no recipient for (a missed touch leaves one, or it was
  made elsewhere): nothing was created, and its recipient follows.";
- the end: "Nothing was made" where the user stopped before anything was
  asked of a security key, "Ended by the error below" otherwise.

Planned, and worth designing with it: "Only this one" becomes bound to
the machine's Secure Boot state, and a third item offers a key for this
machine in any boot state, with a hint that says what it gives up (whoever
boots the machine otherwise derives it with the security key and its PIN).
A machine without Secure Boot may need a word before the question.

Wanted, if you have the time: better words, a better order of the
questions, what a new user is missing. The form stays a terminal's (no
boxes or colors of our own), and every choice a vertical list.

## constraints

- **The v7.1 frame:** the 360 × 400 window, the fixed places (picture, what
  is asked, who asked, the slot, the line above the slot, the footer), one
  countdown per screen, no middle dots, the target the only bold text.
- **Colour:** amber is "look twice". A grant is a decision with lasting
  effect, not an alarm; the forwarded scope and a changed answer are closer
  to one.
- **`SHOWN`:** the agent asks the security key only after the popup said
  the screen is on display. What the user agrees to has to be on that
  screen, not behind Details.
- **Words the agent can fill in:** the scope (logins, git signatures,
  forwarded), the end (the PIN lifetime left, in hours or minutes), the key,
  the batch's command and number, the security key's name. Long values need
  the same treatment as the headline's (`fit.rs`).
- **Both themes,** and the styles users set in `[popup]`.
- **No new interaction without need.** Today the popup's keys are typing,
  Enter, Esc and Alt (Details).

## what to hand back

Screens with names, in both themes, each with a long host and a long key
label where it has them:

- 1a: `pin` with the grant, `touch` with the grant, `signed` after a grant,
  each for the three scopes (logins; logins and git signatures; with
  forwarded requests);
- 1b: `pin` and `touch` that unlock, `skagent ssh unlock`'s, and the
  detached variant;
- 1c: `pin` and `touch` that start a batch of signatures, with and without
  a number;
- 1d: `pin` and `touch` with the warning;
- 2: `failed` for each reason, and the answer on failures before any
  question;
- 3: the touch and the last screen of a finished age identity, and the
  words for making keys that hold in every case;
- 4: how a post-quantum key and a key bound to this machine look, alone and
  together, in the places it shows;
- 5 (optional): the wizard's words.

The copy for each line, so that the popup and `nix build .#screenshots`
follow it, and the answers to the open questions of 1 and 2.
