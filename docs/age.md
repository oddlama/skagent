# age: plan

Milestone 12. skagent decrypts [age](https://age-encryption.org) files with a
key derived from a FIDO2 security key. Encrypting needs neither skagent nor the
security key: files go to an ordinary post-quantum recipient (`age1pq1…`) with
stock age. Decrypting takes the PIN, cached as for SSH, and one touch per file,
or one touch for all the files one command decrypts.

Findings this is based on: [`research/hmac-secret.md`](research/hmac-secret.md)
and [`research/age.md`](research/age.md). Steps 1 to 6 below are done:
identities, decrypting, batches, forwarding and the home-manager module.
Steps 7 and 8 came out of the review of [`ssh-derived.md`](ssh-derived.md),
and are done too: a batch's consent always shown, and a derivation checked
against what is trusted.

## what it is for

A repository of age secrets (agenix, agenix-rekey) whose master key lives on a
security key:

- Teammates and CI encrypt without hardware and without a plugin.
- Reading or editing one secret is one touch, and the PIN if it isn't cached.
- Rekeying a few hundred secrets is one touch: `skagent batch -- agenix rekey`.
- Ciphertext that sits in a public repository stays safe against a later
  quantum computer, as far as its other recipients are post-quantum too.

With agenix-rekey that looks like this:

```nix
age.rekey = {
  masterIdentities = [ ./skagent-identity.pub ]; # from `skagent age identity`
  extraEncryptionPubkeys = [ "age1pq1…" ]; # a backup key from `age-keygen -pq`
  agePlugins = [ pkgs.age skagent ]; # age-plugin-pq for rage, age-plugin-skagent
};
```

Read against agenix-rekey's source (commit `87e5d5f`, `nix/lib.nix`), which
runs rage or age with the plugins' directories appended to `PATH`:

- **Decrypting** (`rekey`, `edit`): `-d -i` with every master identity file.
  The file from `skagent age identity` is one. `agenix rekey` runs these as
  children of the `nix run` that the `agenix` wrapper starts, so
  `skagent batch -- agenix rekey` has them all for members.
- **Encrypting to the master identities** (`edit`, `generate`): an identity
  file that is neither age-plugin-yubikey's nor age-plugin-fido2-hmac's is
  passed with `-e -i`, which is why the plugin implements `recipient-v1`.
  Every `extraEncryptionPubkeys` has to be post-quantum too, or age and rage
  refuse the mix.
- **Encrypting for a host:** `-e -r hostPubkey`, to that one recipient. So
  hosts can keep their SSH host keys for now; their copies are post-quantum
  once `hostPubkey` is an `age1pq1…` key.

`vm-age` runs these calls with rage and with age: `-e -i` next to an
`age1pq1…` key, and `-d -i`.

**With a security key and its backup,** make the master identity one file
from `skagent age identity --any` (or `skagent age identity RECIPIENT…`,
naming both), which names the identities of both keys in one line:

```nix
age.rekey = {
  masterIdentities = [ ./skagent-identity.pub ]; # `skagent age identity --any`
  extraEncryptionPubkeys = [ "age1pq1…" ]; # an offline key, if you keep one
  agePlugins = [ pkgs.age skagent ];
};
```

- **One file, not one per key:** agenix-rekey passes every master identity
  with its own `-i`, and age and rage stop at the first line that fails: with
  a file per key, its key unplugged ends `agenix edit` and `agenix rekey`.
  One line naming both decrypts with whichever is plugged in, or asks for
  either.
- **In full, not `--short`:** agenix-rekey encrypts to the file with `-e -i`,
  which a line of hashes refuses. In full, it encrypts to both keys.
- **No `pubkey` for it:** with one, agenix-rekey encrypts to that recipient
  instead of the file's, and the other key is left out.
  `AGENIX_REKEY_PRIMARY_IDENTITY` needs that `pubkey`, so it doesn't apply;
  the line's own order says which key is tried first.

`vm-age-any-of` runs these calls: `-e -i` with the line next to an offline
`age1pq1…` key (a stanza for each of the three), and
`skagent batch -- …` decrypting three files with `-d -i` and only the backup
key plugged in, for one touch.

### tried with agenix-rekey

agenix-rekey itself (`87e5d5f`, rage 0.12.1, age 1.3.2 for `age-plugin-pq`)
was run on a scratch repository with three secrets and two hosts, one with an
SSH host key and one with an `age1pq1…` key. No security key was at hand
there, so a plugin identity stood in for skagent's: an `age-keygen -pq` key
converted with `age-plugin-pq -identity` (`AGE-PLUGIN-PQ-1…`). Like
`AGE-PLUGIN-SKAGENT-1…` it is passed with `-i` and answered by a plugin from
`agePlugins`.

- **`agenix edit` and `agenix rekey` work** with the settings above. The
  secrets get one `mlkem768x25519` stanza per master identity and backup key,
  the hosts' copies an `ssh-ed25519` or a `mlkem768x25519` one.
- **A classic backup key is refused,** by rage: "Cannot encrypt to a recipient
  with labels 'postquantum' alongside a recipient with no labels".
  agenix-rekey then leaves the secret as it was.
- **Every plugin process descends from the shell that ran `agenix`:** plugin,
  rage, agenix-rekey's `ageWrapper`, the script of the command
  (`agenix-rekey`, `agenix-edit-view`), which is what `nix run` became. So
  they are members of `skagent batch -- agenix rekey`.
- **Who asks** would have been `ageWrapper` in the prompts, the script that
  starts rage. skagent passes over it and names what started it:
  `agenix-edit-view`, `agenix-rekey` (`peer.rs`, `WRAPPERS`).
- **rage can't read an `age-keygen -pq` identity file**
  (`AGE-SECRET-KEY-PQ-1…`: "identity file contains non-identity data"). The
  backup key's holder decrypts with age 1.3 or newer, or converts it for rage
  with `age-plugin-pq -identity`.

What is left is the same with the identity on a security key.

### moving a repository to it

A repository whose secrets are encrypted to classic keys (age-plugin-yubikey,
an `age-keygen` backup key) can't take the new identity next to them: one
file has one recipient type. agenix-rekey moves all of it in one go, tried
on the scratch repository with a classic key for the old master:

1. Create the identity (`skagent age new`, `skagent age identity >
   skagent-identity.pub`) and a backup key (`age-keygen -pq`).
2. Set `masterIdentities` and `extraEncryptionPubkeys` to the new ones, add
   the plugins, and give agenix-rekey the old identity for decrypting only:
   `extraDecryptionArgs = [ "-i" "${./old-identity.pub}" ]` (an argument of
   `agenix-rekey.configure`, with flake-parts the option
   `perSystem.agenix-rekey.extraDecryptionArgs`). The old identity's plugin
   stays in `agePlugins` for this step.
3. `agenix update-masterkeys` decrypts every secret with the old identity and
   encrypts it to the new recipients. skagent isn't asked for anything:
   encrypting takes the identity file alone, and stanzas of other types never
   reach the agent.
4. Remove `extraDecryptionArgs` and the old plugin, then
   `skagent batch -- agenix rekey`: one touch for all hosts' copies.

Hosts keep their keys through all of this.

## decisions

Agreed before any code.

- **age's own post-quantum recipient, no file format of ours.** Files carry
  the native `mlkem768x25519` stanza (X-Wing: ML-KEM-768 and X25519, through
  HPKE). The recipient is a plain `age1pq1…`. Ours are the identity
  (`AGE-PLUGIN-SKAGENT-1…`), the derivation of the key and the agent's
  protocol. A stanza type of our own would add a tag that tells before the
  touch whether a file is for this key, and nothing else: age never picks a
  plugin by stanza type.
- **Post-quantum only.** No classic recipient from the same key. age refuses
  to encrypt one file to post-quantum and classic recipients, so a file's
  other recipients need `age1pq1…` keys too.
- **No other formats.** Files encrypted for age-plugin-yubikey or
  age-plugin-fido2-hmac aren't read. Moving over is decrypting with the old
  plugin once and encrypting to the new recipient.
- **The private key is derived at decryption time, in the agent.** FIDO2 has
  no decryption. Our FIDO2 interface has no [X-Wing decapsulation](research/fido-pq.md).
  The agent decapsulates and
  hands out the file key, nothing else. The plugin never holds a secret: the
  only cryptography it does is encrypting to an identity's public key. The
  one exception is a plugin of its own for systems without an agent, which
  derives in its own process and is never installed next to the agent's
  ([the standalone plugin](#the-standalone-plugin)).
- **An identity carries its public key.** So `-i` works for encrypting too,
  without the agent and without the security key.
- **One touch, one file key.** Outside a batch, a request gets at most one
  file key, whatever it sends.
- **A batch keeps the seed.** The security key wants a touch for every
  derivation, so "one touch for many files" means holding the 32-byte seed in
  memory for the batch. Only descendants of `skagent batch` are served from
  it, for at most 10 minutes.
- **Forwarding is opt-in and never batched.** Local requests have a socket of
  their own; everything that arrives on the ssh-agent socket counts as
  forwarded.
- **ML-KEM from `libcrux-ml-kem`**, which is formally verified; OpenSSH's
  ML-KEM is extracted from the same project. The X-Wing combiner and HPKE's
  receiving side are small and written here, against age's test vectors.
- **One kind of identity.** Whether an identity's seed is kept is agreed to
  per batch, in the prompt that starts it (its command, its time, its
  files), so it needs no key of its own: the never-batched identity once
  reserved (`skagent/age/v1/strict`) is given up. That holds because a batch
  keeps nothing unless the user saw that prompt (batches, 3). The salt keeps
  its name,
  `skagent/age/v1/batch`, which no longer names a policy. Another label would
  be another identity: possible with an identity version that names it
  (strings of versions 1 and 2 mean this one) and initrds rebuilt, and not
  worth it for a name. SSH keys derived the same way carry a policy in their
  salt, for what is agreed to once and not per use
  ([`ssh-derived.md`](ssh-derived.md)).
- **Sealing secrets between uses** (TPM, Secure Enclave) comes later, as a
  backend of `skagent-secret`.

## the key

### credential

One credential per identity, on the security key:

- relying party `skagent:age`. It is no web origin, so no browser can use the
  credential, and OpenSSH's tools leave it alone.
- discoverable, so `skagent load` finds it on any machine;
- credProtect 3: without the PIN the key denies that it exists;
- `hmac-secret`;
- Ed25519. Its signing key isn't used;
- a random 16-byte user id. Creating a credential therefore never replaces
  one, which would destroy its key for good.

skagent creates one only on `skagent age new`, never as a side effect, and has
no command to delete one (`ykman fido credentials delete` does it). Deleting
it, resetting the FIDO application or blocking the PIN loses every file that
has no other recipient.

### derivation

1. `salt = SHA-256("skagent/age/v1/batch")`, for every identity (see
   decisions for the name).
2. `getAssertion` for `skagent:age` with the credential id, a PIN token,
   `up=true` and hmac-secret with `salt`. The key computes
   `out = HMAC-SHA-256(CredRandom, salt)` and returns it encrypted for this
   request. Never `up=false`: the key refuses that, and it should.
3. `seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/age/v1/mlkem768x25519")`,
   32 bytes. The key's raw answer is never used as a key itself, and a later
   scheme can take another `info`.
4. `seed` is an X-Wing private key, the bytes an `AGE-SECRET-KEY-PQ-1…`
   identity holds. `SHAKE256(seed, 96)` gives the ML-KEM-768 key generation
   seed (64 bytes) and the X25519 scalar (32 bytes).
5. The recipient is the ML-KEM-768 encapsulation key followed by the X25519
   public key, as Bech32 with the prefix `age1pq`.

### creating

`skagent age new`, with the popup. Without it, the configured prompt asks
for the PIN and says the key blinks twice.

```mermaid
sequenceDiagram
    participant U as you
    participant C as skagent age new
    participant S as skagent (agent)
    participant P as popup
    participant Y as security key
    C->>S: AgeNew (control socket, skagent's own executable)
    Note over S: a random 16-byte user id
    S->>P: finding
    opt several security keys plugged in
        S->>P: select
        U->>Y: touch the one to use
    end
    S->>Y: PIN retries left (no PIN, no touch)
    S->>P: pin (Create a new age identity)
    U->>P: PIN
    P-->>S: PIN
    S->>P: touch
    P-->>S: SHOWN (only then is the key asked)
    S->>Y: list skagent:age credentials (PIN, no touch)
    Note over S: refuses if one exists,<br/>unless --another
    S->>Y: makeCredential: skagent:age, the user id,<br/>discoverable, credProtect 3, hmac-secret
    U->>Y: touch
    Note over Y: generates CredRandom
    S->>Y: list again: kept with credProtect 3?
    S->>P: touch, once more
    P-->>S: SHOWN
    S->>Y: getAssertion + hmac-secret(salt)
    U->>Y: touch
    Y-->>S: out (encrypted), after PIN + touch
    Note over S: seed = HKDF(out) → X-Wing keys → recipient<br/>out and seed wiped
    Note over S: credential bound to this key, PIN cached,<br/>id + recipient in age.toml (nothing secret)
    S->>P: created (closes by itself)
    S-->>C: age1pq1…
```

### decrypting

```mermaid
sequenceDiagram
    participant A as age / rage
    participant G as age-plugin-skagent
    participant S as skagent (agent)
    participant P as popup
    participant Y as security key
    A->>G: identity line + the header's stanzas
    G->>S: Unwrap (control socket)
    Note over S: plugin checked by its executable<br/>who asks, from /proc (command, file)<br/>which identity, which security key
    S->>P: finding (Decrypt wifi.age, the command)
    alt PIN cached
        Note over S: use it
    else
        S->>P: pin
        P-->>S: PIN
    end
    S->>P: touch
    P-->>S: SHOWN (only then is the key asked)
    S->>Y: getAssertion + hmac-secret(salt)
    Note over Y: out = HMAC-SHA-256(CredRandom, salt)
    Y-->>S: out (encrypted), after PIN + touch
    Note over S: seed = HKDF(out), X-Wing keys = SHAKE256(seed)<br/>the identity the line names? then<br/>decapsulate + HPKE open → file key<br/>out, seed and keys wiped
    S->>P: decrypted (closes by itself)
    S-->>G: file key (16 bytes), or a reason code
    G-->>A: file key
    Note over A: checks the header MAC,<br/>decrypts the payload
```

The agent treats the request like a signature: state lock and ticket first,
then routing to the device that holds the credential, PIN, touch. After the
device answered it checks the ticket again, so an eviction in between discards
the result. It tries the stanzas in order and stops at the first that opens:
all stanzas of one file wrap the same file key, so stanzas of several files in
one request still yield one key.

### why it holds

| link | holds because | breaks when |
|---|---|---|
| root secret | generated on the security key, per credential, not exportable | the key's hardware is attacked |
| getting `out` | needs the key, the PIN (credProtect 3) and a touch (the key enforces it) | the PIN is stolen and one touch hijacked: once is enough, for good |
| no web access | `skagent:age` is no web origin; browsers hash their salts and can't send ours | nothing known |
| USB transport | salt and `out` are encrypted with a key agreed per request | traffic is recorded and P-256 falls to a quantum computer |
| in the agent | locked, wiped, non-dumpable process; milliseconds per file | root or the kernel reads memory at that moment |
| recipient | X-Wing holds while X25519 or ML-KEM-768 does | both fall |
| what leaves the agent | only a file key, at most one per touch outside a batch | a requester gets a touch it shouldn't: one file, or a batch's files |

### what it doesn't give

- **A key that stays on the hardware.** The private key exists in the agent's
  memory at every decryption. A signature with an sk key never exposes the
  SSH key that way; one with a derived SSH key does
  ([`ssh-derived.md`](ssh-derived.md)).
- **Revocation.** A leaked seed opens every file, past and future. Old
  ciphertext in a repository's history stays readable with it.
- **A backup.** The credential can't be copied. Every file needs a second
  recipient: another security key's identity, or an offline `age1pq1…` key.
- **More than 128 bits.** age's file key is the ceiling.
- **Protection of what is already published.** Files pushed with classic
  recipients stay as they are.

## identities

- **State:** `$XDG_STATE_HOME/skagent/<instance>/age.toml` (private, atomic, like the
  other state files): per identity its credential's id, the credential's
  public key as its creation or a listing gave it, and its recipient once
  known. Nothing secret: with the id alone the security key still denies that
  the credential exists. An unreadable file is ignored and rebuilt. The
  public key and the recipient are what every answer of the security key is
  checked against (step 8), and neither is replaced once known.
- **Found by `skagent load`:** the credential management listing that finds
  SSH keys also lists `skagent:age`, with the same PIN and no touch. PIN cache
  and binding are primed as for SSH keys. The recipient is known after the
  first derivation on this machine.
- **Routed like an SSH key's credential:** one binding (plug-in, serial,
  pairing), one PIN cache entry per credential and device, the same locks,
  retry guards, fresh proof before typed and cached PIN attempts when a
  pairing is known, and waiting for a
  plug-in. Nothing new here.
- **Created by `skagent age new`,** inside the agent like a load: pick the
  device, PIN (asked for afresh, like a load's), a touch to create, a touch
  to derive. It prints the recipient. It refuses if the key holds an identity
  already (looking takes the PIN and no touch), unless `--another` asks for
  one more. A second touch that never came leaves a credential this machine
  has no recipient for: where the key holds exactly one such identity, the
  next `skagent age new`, with `--another` or without, reads its recipient
  with one touch and creates nothing (`signer::AgePlan`), and says so. One
  made elsewhere is finished the same way. Several of them, without
  `--another`, are refused: nothing says which.
- **Identity strings:** `AGE-PLUGIN-SKAGENT-1…`. Without data it means "the
  identity on the security key at hand", which is what `age -d -j skagent`
  sends. With data (a version byte and the recipient's 1216 bytes) it names
  one, and is all that encrypting to it needs. After a derivation the agent
  compares the public key it derived with the one named, before it tries a
  stanza. A request that names none gets the only identity, or the only one
  whose security key is plugged in; with several at hand it fails and says
  so, without a touch. An identity whose recipient isn't known yet could be
  the one a request names: the derivation tells, and is remembered.
- **Several identities nobody used here yet** (a key with two of them on a
  new machine, after `skagent load`): only the key's answers tell which one
  a request names. The agent tries them in turn, those at hand first, a
  touch each, in the same popup ("Touch once more"). Each is known from then
  on, so this happens once per machine. A request that names none isn't
  tried this way: which identity a file is for would cost those touches
  every time.
- **`skagent age identity`** prints an identity file: the string, and the
  recipient in a `# Recipient:` comment for people and for tools that read it.
  `skagent age list` prints the known identities.
- **Any of several keys** (identity version 2): one line naming several
  identities, any of which will do, for files encrypted to a key and its
  backup. age and rage run a plugin once per identity line, in order, and an
  `error` ends the decryption, so with a line per key a key that isn't
  plugged in stopped everything ([`research/age.md`](research/age.md)). One
  line for all of them is one run that takes whichever is at hand.
  - **The string:** version byte 2, then one entry per key, in the order of
    preference, read to the end: kind 1 and the recipient's 1216 bytes, or
    kind 2 and its hash, the first 16 bytes of
    SHA-256(`skagent/age/v2/recipient-hash` ‖ recipient). The label decides
    every hashed identity: never change it. Kinds may be mixed. Nothing
    after the last entry, no kind this code doesn't know, at least one
    entry, at most 4096. About 2000 characters a key in full, 27 by hash:
    age reads an identity line of up to 64 KiB (Go's `bufio.Scanner`), about
    33 keys in full; rage has no limit, and neither has either's Bech32.
  - **Decrypting:** the agent's identities the line could be
    (`AgeIdentities::candidates`): those whose recipient it names, in its
    order, then those whose recipient isn't known on this machine yet, which
    only their derivation tells. For a batch's member, the seeds the batch
    keeps first, without a touch. Then the first whose security key is
    plugged in, a touch each, until one opens the file; an identity that
    opens nothing, or turns out not to be named, hands its popup on ("Touch
    once more"). With none of them plugged in, the popup asks for any of the
    rest (`any-key`) and takes the first that comes, for the plug-in
    timeout. A line none of whose keys is the agent's is answered with
    nothing, like a line of version 1.
  - **Encrypting:** a line that names every key in full is encrypted to all
    of them by `age -e -i`, without the agent. A line with a hash is refused:
    encrypting to fewer keys than a line names would leave a file without the
    backup it is thought to have. Scripts encrypt to the recipients with
    `age -r` and decrypt with identities.
  - **Writing one:** `skagent age identity --any` names every identity the
    agent knows the recipient of; `skagent age identity RECIPIENT…` the given
    ones, in their order, also of keys never used on this machine. `--short`
    names them by hashes. A `# Recipient:` comment names each.
  - **Versions:** a single identity is still written as version 1, which
    initrds read. An agent, plugin or standalone plugin from before version 2
    refuses a line of it, which ends age's decryption: update them all before
    using one.

## the plugin

`age-plugin-skagent`, started by age or rage for one file:

- `identity-v1` for decrypting. `recipient-v1` for encrypting to an identity
  (`age -e -i`), which is X-Wing encapsulation to the public key inside it and
  produces the native stanza. It reports the label `postquantum`, so the
  clients keep it apart from classic recipients like a native `age1pq1…`.
  There is no recipient type of ours: `-r` takes the `age1pq1…`.
- It keeps `mlkem768x25519` stanzas, ignores other types and rejects malformed
  ones the way the age specification asks: two arguments, an `enc` that is the
  canonical base64 of 1120 bytes, a body of exactly 32 bytes.
- It asks the [selected instance](reference.md#instance-and-endpoints) on
  `control.sock`. Only without an explicit instance or local default socket
  does it ask a forwarded `$SSH_AUTH_SOCK` instead.
- If the agent takes more than a moment, it sends age a `msg`, once, so
  someone at a terminal sees why age hangs. PIN and touch are asked for by
  the agent. A cached PIN with the touch at hand, and later a batch, say
  nothing.
- It reports why a request failed, from the agent's reason code: cancelled,
  timed out, agent locked, no identity, several identities, not allowed on
  this connection.
- **A line that isn't the agent's gets no answer.** An identity file may hold
  the lines of several people (a team's `masterIdentities`), or a key file
  after a skagent line. age and rage start the plugin once for each line and
  take an `error` for the end of the decryption
  ([`research/age.md`](research/age.md)): the lines after it never have
  their turn. So for an identity that names a recipient the agent has no
  identity for, or whose security key turned out to hold another one, the
  plugin ends without a word, as for a file that isn't for the identity. The
  client goes on, and says "no identity matched" if nothing does; why is in
  the agent's log, and in its popup where a touch was asked for. An identity
  without data (`-j skagent`) names nobody else's key, and an agent without
  an identity for it still says so as an error.
- When the age client goes away (its end of standard input closes), it stops
  waiting, which the agent takes as a cancel.
- It switches core dumps off but stays dumpable: the agent recognizes it by
  `/proc/<pid>/exe`, which the kernel hides otherwise. `skagent age` does the
  same. The file key it passes on is in the age client's memory just the same.
- A binary of its own, built from the same Cargo package as the agent and so
  always installed next to it. It doesn't link libfido2, and a check keeps it
  that way (`checks.plugin-libraries`).

## the standalone plugin

`skagent-age-standalone`, packaged as `age-plugin-skagent-standalone` and
installed under the plugin's name, `age-plugin-skagent`: for systems where no
agent runs and none should. What it was asked for is an initrd that unlocks a
LUKS volume. The volume's key is encrypted with age to everyone who may unlock
the machine and kept in the LUKS header with their identity lines; the initrd
runs `rage -d` with those lines, and whoever is there plugs in a security key.

- **Why not the agent there.** What the agent adds to the derivation is for a
  desktop session: the PIN cache, batches, who asks, lock and sleep, the
  popup. At boot there is one process, one decryption and a person at the
  console.
- **Why not a script there.** `fido2-assert` and HKDF would do, and would be
  a second place that has to know the salt and the labels. The standalone
  plugin derives with the agent's code (`Device::derive`, `batch_salt`,
  `Seed`): one implementation of the key. What is written twice is the way
  to it, since the agent's goes through its signer, its state and tokio.
- **The same identities and files.** Nothing is created with it: identities
  come from `skagent age new` on a desktop.

What it does for a file, in one run (`flow.rs`):

1. **Refuses next to an agent.** With `SKAGENT_INSTANCE` set or a
   default control socket in `$XDG_RUNTIME_DIR`, it tells the age client that the
   agent's plugin has to answer, whatever it was asked. That is against a
   wrong order in `PATH`, not against anyone: whoever can open the key's
   device and knows the PIN needs no plugin.
2. **One security key.** Only devices that could hold an identity count
   (CTAP2, a PIN, credProtect, hmac-secret and credential management, all
   read without a PIN), so a U2F token is no obstacle. With several it stops
   before it asks: the PIN would go to a key on a guess, and a wrong guess
   costs that key a try. There is no pairing check: nothing here remembers a
   pairing.
3. **The PIN,** through the age client (`request-secret`), in one line that
   has to say everything: "PIN of YubiKey 12345678 (8 tries left), then touch
   it". rage shows it with a pinentry and age on the terminal; what a plugin
   says besides (`msg`) reaches nobody behind a boot splash or over SSH.
   - With fewer than 3 tries left it doesn't ask: the counter is the key's,
     for its SSH keys too, and a boot console is where typos happen.
   - A wrong PIN is asked for again, with the tries left. Every PIN is typed
     by a person; none is tried twice.
   - An answer no PIN has the length of never reaches the key.
   - Three wrong PINs in a row (the key takes none until replugged) and a
     blocked PIN end the run, each with its own words.
4. **The credentials,** listed with the PIN, which checks it before any
   touch. credProtect 3 hides them without it, and an identity string
   carries no credential id.
5. **A touch for each credential,** which is derived once and tried on the
   file's stanzas. The first that opens one gives the file key, whichever
   identity was named.
6. **A missed touch:** the PIN is wiped and asked for again, saying why, and
   the same credential is tried once more. Not the protocol's `confirm`: rage
   doesn't take that to `$PINENTRY_PROGRAM`, and the plugin would hold a
   verified PIN while the question is open.

- **Why the name on the line doesn't decide.** The clients start a plugin
  once for each identity line, and an `error` ends the decryption
  ([`research/age.md`](research/age.md)). Only the key's answer tells which
  identity it holds, for the PIN and a touch. A run that kept to its line's
  recipient, as the agent does, would cost both for every line before the
  right one. So the first run settles it for the security key at hand, and
  an identity file with everyone's lines takes one PIN and one touch. If
  nothing opens, that is an `error`, which keeps the client from asking the
  same key again; it says "the file isn't encrypted to the identity on this
  key" where the line names an identity of the key, else "no age identity on
  this key opens this file". The agent keeps to the name: it knows its
  identities before it asks a key.
- **An identity without data** (`-j skagent`) is refused.
- **Nothing outlives the run.** No PIN cache, no batches, no state. The PIN
  is held from the listing to the last derivation, and wiped before a person
  is waited for again. The process is hardened like the agent's
  (`harden_process`, which the agent's plugin can't use), the PIN goes from
  the client's lines straight into locked memory, and standard input is read
  through a reader that wipes what it handed out.
- **Letting go of the key.** When the age client goes away, or on SIGTERM
  and SIGINT (systemd stops a unit's processes at once), the request on the
  key is cancelled: the key stops blinking, and whoever asks next doesn't
  find it busy.
- **What it lacks next to the agent,** besides the cache: no check of who
  asks, which at boot is nobody else; no pairing check, so the one device
  that qualifies gets the typed PIN; and the PIN crosses the age client and
  its pinentry, which don't lock memory. As everywhere here, a PIN that was
  seen and one hijacked touch lose the identity for good.
- **Version 1 identities are read at boot.** An initrd keeps the plugin it
  was built with. Identity strings of version 1 and the derivation's labels
  have to stay readable and unchanged for as long as such an initrd may
  meet them.
- **Small.** libfido2 and the C runtime (`checks.plugin-libraries`), nothing
  of the agent's among its crates (`checks.standalone-dependencies`).
- **Tests:** the flow against a key that isn't one
  (`crates/skagent-age-standalone/tests`), and `checks.vm-age-standalone`
  with rage, age and the virtual key. Not yet: a real security key.

## agent protocol

The [local protocol](reference.md#protocol-boundaries) is separate from SSH.

| operation | does | where |
|---|---|---|
| `Unwrap` | opens a file key | local plugin; only `age-unwrap@skagent` on SSH with `--age-forwarding` |
| `Batch` | starts a batch that lasts at most as long as the connection | local CLI |
| `AgeNew` | creates or finishes an identity | local CLI |
| `AgeList` | lists identities and recipients | local CLI |

- Decoded strictly, like `session-bind`: a version, exact lengths, nothing
  trailing, 1 to 64 stanzas (`skagent_age::wire`).
- `age-unwrap` answers with the file key, "no stanza is for this identity",
  or a reason code. Codes, not text: through a forwarded agent, what the
  agent knows about this machine stays on it.
- `skagent load` notes the security key's age identities too, and its reply
  counts them next to the SSH keys.
- A locked agent (`ssh-add -x`) refuses all of them.
- Every decryption is logged like a signature: which identity, who asked,
  batch or not. Never key material.
- A PIN that a derivation accepted is a verified PIN and cached under the
  rules of `design.md`.

## sockets and forwarding

- **Two endpoints.** The selected instance always has an SSH and a control
  socket. Disabling age disables operations and discovery, not either socket.
  Both use mode 0600 and peer UID checks. The control socket speaks no SSH.
- **Local means proven local.** On it, the peer's executable has to be one of
  skagent's own: the plugin next to the agent's binary for decryptions, the
  agent's binary for `skagent batch` and `skagent age`. Any `session-bind`
  ends the connection. So a socket forwarded by hand (`ssh -R`) doesn't pass
  for local. After an update the old agent refuses the new plugin until it
  restarts, and says so.
- **Everything on the ssh-agent socket counts as forwarded,** with or without
  a session bind. Clients that forward without binding (their own SSH
  implementations) then show up as an unverified host, not as local.
- **Off by default.** Without `--age-forwarding` the ssh-agent socket doesn't
  know the unwrap extension.
- **A forwarded request** always asks for the touch, is never served from a
  batch (also not one whose own command asks through the ssh-agent socket),
  and can't create or list identities or open a batch.
- **Who asks** is the host the agent was forwarded to last, by the host key
  that signed its session bind; if that isn't the first hop, the first one is
  named with it, because only that one is a host this machine's ssh connected
  to, and the hosts between them follow in order, each the word of the one
  before it. Without a bind, with a failed one, or on a connection bound to
  authenticate: an unverified host. The PIN prompt, the touch notification
  and the log say it: "decrypt a file for the host with key SHA256:…
  (through your forwarded agent)", "… (through your agent forwarded to
  jump, then to bastion)". The popup says it in its headline, also on its
  touch screen: "Decrypt a file for *an unknown host*" (the fingerprint on
  the card under it), with "via jump and 1 more" under it; Details names
  every host on the way. A host whose key this machine's `known_hosts`
  holds is called what they call it instead ("decrypt a file for jump"),
  like a login's ([`design.md`](design.md)).
- **What the user can't see:** which file. A stanza says nothing about its
  content, so a host can ask for any file it has a copy of. One touch, one
  file. On this machine the process list tells, as a hint: the file age's
  command line names, or its standard input ("decrypt
  ~/secrets/db.age for agenix"); through a forwarded agent nothing does.

## batches

`skagent batch [--for 5m] [--files N] -- command…`

1. The command line tool connects to the local socket and sends
   `Batch`. The agent keeps a pidfd of that peer (`SO_PEERPIDFD`,
   Linux 6.5; without it there are no batches) and checks that it runs the
   agent's executable.
2. The tool marks itself as child subreaper, so orphaned descendants are
   re-parented to it and not to the service manager. It runs the command as a
   child, with the terminal, waits, and exits like the command. It sets no
   limits and isn't hardened, because the command would inherit that; it
   holds nothing secret.
3. The first decryption a member asks for is an ordinary one: PIN, touch. The
   prompt says that it starts a batch, for which command, for how long
   (what is left of the batch's time) and, with `--files`, for how many
   files. The seed stays, in `memfd_secret`
   memory where the kernel has it, else in locked memory.

   It stays only if the user saw that: the popup said `SHOWN` for the state
   that names the batch, or pinentry or askpass asked for the PIN with it,
   or with a cached PIN for a confirmation before the touch. A notification
   doesn't count. Declined, timed out, or a popup that never said `SHOWN`
   ends the request; only without any prompt at all is it an ordinary one
   (`Signer::confirm_grant`, [`ssh-derived.md`](ssh-derived.md), consent).
4. Further requests of members need no PIN and no touch: expand the seed,
   decapsulate, wipe the expanded keys. Members that ask while another one
   is at the security key wait for it, and find its seed. A notification
   counts (see prompts).
5. The batch ends, and its seed is wiped, when
   - the tool exits (its connection closes),
   - the time is up (`--batch-lifetime`, default 10 minutes, `0` for no
     batches; a batch can ask for less with `--for`),
   - the security key is unplugged (checked before every file, and by the
     sweep),
   - anything evicts PINs: lock, sleep, logind outage, `skagent forget`,
     `ssh-add -D`, `ssh-add -x`,
   - the user presses Stop in the batch's notification,
   - with `--files N`, it decrypted N files.

   It ends for good: the command's further files take a touch each, and the
   PIN where it was evicted. A new `skagent batch` starts a new one. After
   its last file a batch for N files refuses its members instead, until its
   tool is gone: N is what the user agreed to, so the command gets no file
   more, with a touch or without (`Refusal::UsedUp`, which age shows).
6. Nothing is kept while PINs can't be cached (no logind to watch lock and
   sleep): a batch's requests are ordinary ones then, and say so.
7. **Counting.** Every file key handed to a member counts: the first, whose
   touch started the batch, and those from the kept seed. It is counted
   under the signer's state lock, before it leaves: from the seed in
   `Batches::unwrap`, after a touch in `Batches::count` (in `keep_seed`,
   whether the seed is kept or not). Files asked for at once can't go past
   N: one that took a touch while another member's took the last is
   refused. A stanza that opens nothing doesn't count. The number goes to
   the agent at the end of `Batch`, only when given, so an
   agent that doesn't know it refuses the request for the bytes after its
   end instead of opening a batch without it; the agent says it back, and
   the tool insists.

**Who is a member:** a request on the local socket whose peer runs skagent's
plugin and descends from the batch's tool, the innermost one if batches are
nested. The agent walks from the peer's pid up its parents and pins every
process on the way with a pidfd: it reads the parent's pid, takes a pidfd of
it, and reads the parent's pid again; at the end the peer, every parent and
the tool have to exist still. Then no pid changed hands while it looked
(`ancestry.rs`). Whatever it can't prove is not a member and gets an ordinary
request with a touch. A process can't choose its parent, so another program
of the user can't join from outside.

**What it doesn't stop:** malware running as the user can't join, but it can
get inside: change a script the batch runs, or (with yama's `ptrace_scope` at
0) attach to a member. It can also start a batch of its own: the prompt then
names its command, and the user's touch is what decides. That is the limit
the threat model already has.

## prompts

- **Text:** the PIN prompt, the touch notification and the log say "decrypt a
  file", the identity, and who asks: for a local request the program that
  started age (from the peer's parents, shown through `display::shown`; a
  wrapper around age like agenix-rekey's `ageWrapper` is passed over), for a
  forwarded one the host.
- **Popup:** the request kinds `decrypt` (with who asks), `batch` (with the
  command, the time and the number of files, if given) and `create`, shown
  in the states of a signature: "Decrypt a file · agenix", "Decrypted",
  "Decrypt files for 10 min · agenix rekey", "Decrypt up to 30 files for 10
  min · agenix rekey", "Batch started", "Create an age identity", "Created". A batch is
  named with the PIN and with every touch, also where the touch screen would
  show the YubiKey's name: after a cached PIN the touch is all the user
  agrees with. A failure is worded for what was asked ("Couldn't decrypt",
  "Couldn't create it"): the `failed` state carries the request. "Decrypted"
  is only said once a file key came out: the popup stays on the touch until
  the agent unwrapped, and a file that isn't for the identity ends in
  "The file isn't encrypted to this identity". All of it needs a look from
  the popup's design; `nix build .#screenshots` draws every state.
- **A running batch** is shown by a desktop notification, not by the popup:
  the popup is an overlay that takes the keyboard, and a batch runs for
  minutes. The notification appears once the batch keeps a seed, names the
  command, counts the files in place ("12 of 30 files" with `--files`) and
  says how long the batch lasts at most. Its button stops the batch. If the batch ends before its command is
  done, the notification says why; else it goes with the batch. With any
  prompt, also with `--no-touch-notification`. Without a notification
  service, `skagent forget` stops a batch.
- **The button has to outlast the bubble.** A desktop may take a
  notification's bubble off the screen after a while, whatever expiry it
  asked for, and keep the notification in a list (noctalia's menu, for one).
  A `transient` notification bypasses that list, as the specification has it,
  and noctalia 5.3.0 does (`shouldTrackHistory`). The running batch's
  notification asks for no expiry and isn't transient, so Stop stays within
  reach for as long as the batch runs. What says why a batch ended is a
  passing word, and transient.
- **A pressed button is the end of its notification.** A notification
  service closes a notification whose button was pressed, and says both:
  `ActionInvoked`, and `NotificationClosed` right after it (some may say it
  the other way around). The agent reads the service's signals from one
  stream, in the order they were sent, and takes a press also for a
  notification the service just called closed: a Stop that is taken for
  "the user closed it" leaves a batch running that its user stopped. What
  says "Ended: stopped by the user" afterwards is a new notification.
- **Labels:** an identity is shown as "age identity" and its recipient cut
  short. Names of the user's own, like SSH keys have, are open.
- **Stock pinentry and askpass** work with the texts alone: "decrypt the
  files "agenix rekey" asks for, without another touch, for up to 10 minutes
  (a batch)". With the PIN cached they confirm it instead: pinentry's
  `CONFIRM` with an Allow button, askpass with `SSH_ASKPASS_PROMPT=confirm`
  ("Use age identity (…) to decrypt the files … (a batch)? Then touch the
  key"), whose yes is OpenSSH's: an empty answer or `yes`.

## secret memory

- `out`, the seed and a batch's seed are `SecretBuffer`s. The backend is a
  choice per buffer (`from_slice_in`, `strongest_backend`), so a batch's seed
  uses `memfd_secret` where the kernel has it while PINs stay in locked
  memory. It is dropped before sleep, so hibernation isn't blocked.
- A batch's seed is read where it lies, under the lock that also guards the
  PIN cache: an eviction comes either before a file key or after it, never
  in between, and no copy of the seed leaves the batch.
- Not covered, and short-lived: libfido2's copy of `out` (wiped when the
  assertion is freed), what `libcrux-ml-kem` and the X25519 code keep on the
  stack and heap while they run, and the file key in the reply buffers of
  `ssh-agent-lib`.

## the test key

soft-fido2 answers hmac-secret without a touch and without listing the
extension. So `skagent-testkey` lists `hmac-secret` and refuses a
`getAssertion` with the extension and `up=false`, in front of soft-fido2 like
its other touch decisions. Done: `checks.vm-testkey` runs the hardware check
against it.

## steps

Each step ends with `nix flake check` green. For every safety property below:
break it, watch the test fail, restore.

1. ~~**Test key and fido layer.**~~ Done. The test key as above, with
   libfido2's tools as the baseline in `vm-testkey`. `skagent-fido` creates
   the credential, lists `skagent:age` credentials and derives into a
   `SecretBuffer` (`src/age.rs`); tried against the virtual key, and used for
   real from step 3 on.
2. ~~**`skagent-age`.**~~ Done. A crate without I/O and without `unsafe`:
   stanzas, recipient and identity strings, the derivation of the seed, X-Wing
   expansion, decapsulation and encapsulation, both sides of HPKE's base mode.
   Tested with age's `hybrid*` vectors, the X-Wing draft's vectors, the
   specification's example, and a recipient and a file that stock age made for
   a seed derived outside this crate (`tests/data/README.md`). In the license
   boundary's shipped crates. What stock age does with a stanza of ours is
   checked in step 3, where the plugin can be run.
3. ~~**One file at a time.**~~ Done. The second socket, `age.toml`,
   `age-unwrap`, `skagent age new|list|identity`, the plugin
   (`skagent-age-plugin`, the binary in the `skagent` package), the texts. The
   way to the security key is the signer's, which now takes a job
   (`Signer::run`): signing is one, deriving an identity's secret the other.
   `vm-age` covers: creating (PIN, two touches) and a second identity only on
   request; files from stock age and from rage with `age-plugin-pq`,
   decrypted through the plugin by both; a file encrypted with `-e -i`, next
   to a native recipient and refused next to a classic one; one touch per
   file and the cached PIN; no touch, no file key; a file for another key; an
   identity file naming another key's recipient; stanzas of two files
   yielding one key; forgetting PINs during the touch; a client that goes
   away; a locked agent; each socket answering only its own requests; a copy
   of the plugin refused; `skagent load` on a fresh machine; two identities.
   The Rust tests cover the messages, the plugin protocol against scripted
   clients and agents, which identity a request gets, and who is answered
   what on the socket.
4. ~~**Batches.**~~ Done. The backend per buffer
   (`SecretBuffer::from_slice_in`), the proof of ancestry (`ancestry.rs`),
   batches as a state machine over explicit time and processes (`batch.rs`),
   kept by the signer next to the PINs so every eviction ends them under the
   same lock, `skagent batch` (`batch_tool.rs`), the notification with its
   count and Stop. `vm-batch` covers: five files for one PIN and one touch,
   and the prompt; the seed's `memfd_secret` mapping coming and going; a
   program outside the batch gets a touch; an orphaned process stays a
   member; three decryptions at once take one touch; after the command, the
   time limit, a lock, `skagent forget`, Stop and an unplug (noticed by the
   sweep, and by a request) the command's further files take a touch each;
   without logind nothing is kept; the popup's states. The Rust tests cover
   the proof against a process table in which pids change hands at every
   step, the state machine, and who gets a batch on the socket. `ssh -A`
   inside a batch comes with step 5, where forwarded requests exist.
5. ~~**Forwarding.**~~ Done. `--age-forwarding`. `vm-age-forwarding`, with a
   client, a jump host and a target: refused by default; with it, the prompt
   names the jump host, every file takes a touch, a host two hops away is
   named with the first hop, a client without a session bind is unverified, a
   forwarded request inside a running batch takes its own touch, and
   `skagent age` and `skagent batch` are refused through the forwarded agent.
6. ~~**home-manager and docs.**~~ Done, but for one thing. The module's
   `age.enable`, `batch.lifetime` and `age.forwarding`; README,
   `design.md` and `AGENTS.md`. The agenix-rekey setup is read against its
   source, its calls are run in `vm-age`, and agenix-rekey itself was run
   with a plugin identity standing in (see the top); running it with the
   identity on a real security key is still to do.
7. ~~**A batch's consent, shown.**~~ Done. A seed is kept only after a
   confirmation the user saw (batches, 3): the popup's `SHOWN`, or pinentry
   or askpass with the PIN or, with a cached PIN, a confirmation (`CONFIRM`,
   askpass's `confirm` prompt) before the touch. A file decrypted without it
   still counts towards `--files`. `vm-batch`: with a cached PIN, no popup
   and `--no-touch-notification`, a confirmation said no to, and one
   answered like a PIN prompt, end the request before the touch and keep
   nothing; a yes starts the batch.
8. ~~**A derivation checked against what is trusted**~~ Done
   ([`ssh-derived.md`](ssh-derived.md), USB). The derivation sends a random
   client data hash and returns what the credential signed
   (`skagent_fido::Derivation`); `DeriveJob::accept` checks the signature
   with the credential's public key from `age.toml`, and the recipient the
   answer gives against the known one (`age::check_answer`), before the PIN
   is cached, a binding made or anything noted. A known recipient or public
   key is never replaced. Identities known without their credential's
   public key get it from the next `skagent load`, trusted on first use like
   a pairing; until then the recipient is all there is to check. Creating an
   identity checks its first answer with the key it was just created with.
   The Rust tests check the signature, the recipient and what `age.toml`
   keeps; `vm-age` changes the answer in the virtual key after it was signed
   (`--tamper-file`), as a relay would, and is refused by the signature and,
   with the key gone from `age.toml`, by the recipient, with no PIN cached
   either time. The standalone plugin checks nothing but whether the answer
   opens the file: it has no state to check against.

## checking with a real key

The VM tests use a virtual key. For a guided hardware check, use **only
an empty, disposable test key** in a test account, with other keys disconnected.
Never run this against a key you rely on. The check leaves the identity on the
key. A successful `age new` can also mean an existing identity was read, so
neither a successful run nor an interruption warrants deleting any identity.

```sh
nix run .#age-check
```

It runs an agent of its own on temporary sockets and state (yours isn't
asked anything), creates one identity on the plugged-in key (a mistyped PIN
is asked for once more), and goes
through: creating (PIN, two touches), one file per touch, no touch and no
file (which measures how long the key waits), a batch of 40 files for one
touch, a program outside a batch, Stop in the notification, unplugging,
locking the screen, a request through the ssh-agent socket, and a fresh
agent that finds the identity with `skagent load`. It checks what it can
from results and from the agent's log, asks about what only a person sees
(touches, the prompts' words, the notification), and prints the report.
It never deletes credentials or suggests a deletion command.

What to look out for, beyond its own verdicts:

- **Touches:** two for creating, one per file, one for a whole batch.
- **Words:** the prompt that starts a batch names it and its command, with
  the PIN and with the touch; the one through the ssh-agent socket names an
  unknown host.
- **The notification:** whether your notification program shows the Stop
  button, counts in place or stacks new bubbles, and goes away with the
  batch.
- **Replugging:** whether the key is recognized again without a touch of its
  own, and that the PIN is asked for.
- **The lock:** whether locking your screen reaches the agent at all (it
  listens to logind).
- **Times:** how long the key waits for a touch (the popup's ring assumes
  28 s, what a YubiKey 5.8 took), and how long 40 files take.
- **The PIN retry counter:** it must not be lower afterwards. It can be
  higher: a right PIN sets it back to where it starts, so a key that came
  with a try missing (a mistyped PIN before) leaves with all of them.

What it showed on a YubiKey 5.8 is in
[`research/hmac-secret.md`](research/hmac-secret.md).

## later

- **Sealing between uses.** A third backend in `skagent-secret` that keeps a
  secret encrypted under a hardware key and opens it only while it is used: a
  TPM key that doesn't survive a reboot on Linux, a Secure Enclave key on
  macOS. It protects a memory image, not a running system whose root can ask
  the hardware too. It would cover cached PINs as well.
- **`hmac-secret-mc`,** which saves the second touch of `skagent age new` on
  keys that have it (a YubiKey 5.8 does, one from before 5.7 doesn't).
- **macOS,** with [`macos.md`](plans/macos.md): no `memfd_secret`, and peer and
  ancestry come from other interfaces.
- **Not planned:** forwarded batches (a remote host's processes can't be told
  apart), other plugins' formats, classic recipients.

## open questions

Those of the plan were settled while building it:

- **`libcrux-ml-kem`** generates keys from the 64-byte seed and builds with
  the workspace's MSRV; its key pair has no way to be wiped, so only the
  agent's own copies are (`xwing.rs`).
- **The popup** has the decrypt screens (design v7,
  [`pinentry.md`](pinentry.md)); a batch's first file is what it asks
  for, the batch the card under it (design v7.2), and a running batch
  stays a notification (prompts).
