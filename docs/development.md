# Development and testing

Use the smallest test that can fail for the change. The normal loop is one
Cargo test in a warm devshell, not a flake check. Run `nix develop` or
`direnv allow` at the repository root, then `menu` to list the commands.
For a single run from outside the shell, use `nix develop -c smoke` or
`nix develop -c vm wizard`. Reload direnv after changing the shell.

## Pick the loop

| Change | Start here | Use a VM for |
| --- | --- | --- |
| Text, parsing, commands | `cargo test -p skagent --test wizard` or `--test binary` | Terminal interaction with the prompt and security key (`wizard`) |
| Agent listing, constraints, sockets | `cargo test -p skagent --test session --test openssh` | Real users, permissions, service lifetime (`agent`), sshd and forwarding (`destinations`) |
| Cache, tickets, grants, batches | `cargo test -p skagent-core` and `cargo test -p skagent --test batch_keeping` | Real process membership, logind, removal and notifications (`batch`, `ssh-batch`) |
| age derivation | `cargo test -p skagent-age --test vectors --test seed` | Real age/rage, plugin discovery and FIDO (`age`) |
| TPM | `cargo test -p skagent-tpm` (swtpm) | Two machines, boot policy, denied device access (`ssh-per-host`) |
| Popup | `cargo test -p skagent-popup` or `(cd pinentry && cargo test)` | Agent interaction (`popup`), real compositor and renderer (`pinentry`) |
| Docs, README URL | Check the link and `git diff --check` | None. `nix build .#readme` only when a new render is needed. |

Use a test name after `--test SUITE` for one case. A name without `--test`
can still link every integration test. Run `cargo clippy --locked -p CRATE
--all-targets` for the affected crate and `nix fmt` before committing.
Use `cargo test --locked --workspace` for cross-crate changes; the popup has
its own workspace. Don't run competing Cargo commands on the same target
directory: they wait on the same lock.

`smoke` exercises the CLI, configuration, wizard and stock `ssh-add`.
The OpenSSH test runs an in-process agent on a private temporary socket with
security keys and logind disabled. It adds, constrains and removes a synthetic
stub across restarts. It never uses the session's SSH agent. Keep that
isolation for new host tests; never run the uhid test key on the host or use
someone's physical key, PIN, state, SSH socket or bus as a fixture.

## When a guest is necessary

```sh
vm wizard                      # build debug binaries, run one real VM
vm ssh-batch ssh-batch-mldsa87 # several checks, same Cargo build
release-vm wizard              # pinned release binaries, once at the end
```

Both paths require KVM or a capable Nix builder. They print store paths and
don't overwrite `result`. Use the names in [the registry](../nix/tests/default.nix)
without `vm-`. [AGENTS.md](../AGENTS.md#tests) indexes the scenarios. Read
the suite header before changing it. Keep cross-user, real-device-protocol,
boot, compositor and service assertions in the guest; put permutations of
inputs and policy in Cargo. Reuse an existing VM rather than paying for
another boot. Use `common.events` for touch-file consumption and written exit
codes. Wait for observable readiness instead of a fixed delay. Don't shorten
real timeouts, drop negative cases or bypass checks to improve timings.

`vm` builds the agent and its adjacent plugin, virtual key and, when
needed, standalone plugin with the locked devshell Cargo. It strips debug
sections from temporary copies, not `target/`. Only those executables go
into the Nix store. This is a local development build, **not** a release or
an artifact to publish. The real graphical popup, when needed, is still the
pinned Nix package. The dev runner and release checks use the same test
scripts, fixtures and assertions. A repeat with identical inputs can be a
Nix cache hit. For timing-sensitive behavior, confirm with `release-vm`.

For the README, `nix build .#readme` writes `result/readme/skagent-popup.png`
using just the eight entries in `README_ROWS`. Pass `-o result-readme` to
keep an existing `result` link. Use `nix build .#screenshots -o result-screenshots`
when reviewing the full matrix of popup states.

## Release gate and cache boundaries

Run `nix flake check -L` on the native system at the end of broad changes
or before release, not for each commit. CI still checks
all suites with release binaries; `nix flake check --no-build --all-systems`
checks evaluation only. Never substitute dev artifacts in `checks`. Report
which checks ran and which didn't.

- The devshell leaves Cargo's incremental dev and test profiles enabled.
  Line tables keep backtrace locations without full debug data in each test
  binary. Changing profile flags or target directories breaks cache reuse.
- [nix/cargo.nix](../nix/cargo.nix) keeps all workspace manifests for
  `--locked`, but selects local source dependencies from `Cargo.lock`. The
  Cargo test and Clippy checks see the tested crate's own tests. The release
  binaries never depend on integration tests. `nix build` depends on the
  same test check as CI, not a second run; VMs can boot in parallel with it.
- `checks.cargo-inputs` guards this separation. When changing the build graph,
  compare `nix path-info --derivation .#checks.x86_64-linux.vm-agent` and
  `.#checks.x86_64-linux.tests-skagent` before and after a test-only edit:
  only the latter should change. An agent source change should invalidate
  `vm-agent` but not `vm-testkey`. Do not add a dependency on the whole
  repository or `target/` to a package, shell or VM.
