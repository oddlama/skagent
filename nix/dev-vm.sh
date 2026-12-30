#!/usr/bin/env bash
# The devshell supplies the command name and system, then the requested suites.
set -euo pipefail
cd "$PRJ_ROOT"
command=$1
system=$2
shift 2

if (( $# == 0 )); then
    echo "Usage: $command SUITE... (e.g. $command agent wizard)" >&2
    exit 2
fi
suites=()
for name in "$@"; do
    if [[ ! $name =~ ^[a-z][a-z0-9-]*$ ]]; then
        echo "Invalid VM suite: $name" >&2
        exit 2
    fi
    suites+=("vm-$name")
done

if [[ $command == release-vm ]]; then
    exec nix build -L --no-link --print-out-paths "${suites[@]/#/.#checks.$system.}"
fi

# Build each package separately, as in release, to avoid feature unification
# with the test-only virtual device. Never run that device on the host.
bins=$(mktemp -d)
trap 'rm -rf -- "$bins"' EXIT
build() {
    local package=$1 program executable
    shift
    # Use Cargo's actual output, even with a custom target directory. Never
    # fall back to a binary left in target/ by a previous build.
    cargo build --locked --bins -p "$package" --message-format=json-render-diagnostics >"$bins/build.json"
    for program in "$@"; do
        executable=$(jq -er --arg name "$program" '
            select(.reason == "compiler-artifact" and .target.name == $name and .executable != null)
            | .executable' "$bins/build.json")
        strip --strip-debug -o "$bins/$program" "$executable"
    done
}
if [[ ${suites[*]} != vm-testkey ]]; then build skagent skagent age-plugin-skagent; fi
if [[ ${suites[*]} != vm-agent ]]; then build skagent-testkey skagent-testkey; fi
if [[ " ${suites[*]} " == *' vm-age-standalone '* ]]; then
    build skagent-age-standalone skagent-age-standalone
fi
nix build --no-link -L --print-out-paths -f nix/dev-vm.nix --argstr bins "$bins" "${suites[@]}"
