#!/bin/sh
# The checks before a commit, a release, and the binary it comes with.
#
#   ./scripts/dev.sh check           all that needs no Ghidra: formats, lints, the unit, stand-in and docs tests
#   ./scripts/dev.sh release X.Y.Z   the version in every file that has it, checked, committed and tagged
#   ./scripts/dev.sh dist            the release's Linux binary, in target/dist; it wants musl-gcc, jq and
#                                    `rustup target add x86_64-unknown-linux-musl`
#
# The whole suite needs Ghidra: run `cargo test` before a release.
set -eu
cd "$(dirname "$0")/.."

files='Cargo.toml Cargo.lock bridge/ControlCmds.java docs/INSTALL.md docs/PLAN.md'

fail() {
    echo "$1" >&2
    exit "${2:-1}"
}

check() {
    cargo fmt --check
    uvx -q ruff@0.17.8 check -q tests docs/img
    uvx -q ruff@0.17.8 format -q --check tests docs/img
    cargo clippy -q --all-targets --all-features --locked -- -D warnings
    cargo test -q --all-features --locked --lib --test standin --test docs
}

# set_version FILE LINE: NEW for OLD in FILE's line that LINE (sed) finds
set_version() {
    now=$(sed "$2" "$1")
    [ "$now" != "$(cat "$1")" ] || fail "$1 doesn't have $old"
    printf '%s\n' "$now" > "$1"
}

release() {
    new=$1
    echo "$new" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || fail "not a version: $new" 2
    old=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
    if [ "$new" = "$old" ] || [ "$(printf '%s\n' "$old" "$new" | sort -V | tail -1)" = "$old" ]; then
        fail "$new isn't after $old" 2
    fi
    [ -z "$(git status --porcelain)" ] || fail "commit the changes first"
    [ -z "$(git tag -l "v$new")" ] || fail "there is a tag v$new already"
    was=$(echo "$old" | sed 's/\./\\./g')

    # nothing was changed in them: a release that fails leaves them so
    # shellcheck disable=SC2064,SC2086
    trap "git restore -- $files; echo 'no release: the version is $old still' >&2" EXIT
    trap 'exit 1' INT TERM
    set_version Cargo.toml "s/^version = \"$was\"/version = \"$new\"/"
    set_version Cargo.lock "/^name = \"gd\"/,/^\$/s/^version = \"$was\"/version = \"$new\"/"
    set_version bridge/ControlCmds.java "s/\"gd-bridge\/$was\"/\"gd-bridge\/$new\"/"
    set_version docs/INSTALL.md "/^gd  *ok  $was /s/$was/$new/"
    set_version docs/PLAN.md "s/^As of .* (gd $was)/As of $(date +%F) (gd $new)/"
    check
    # shellcheck disable=SC2086
    git commit -q -m "chore: release $new" -- $files
    trap - EXIT INT TERM
    git tag -a "v$new" -m "gd $new"
    git log --oneline --decorate -1
}

# The binary links no library of the system's. The archive has the licences
# of what is in it: the crates, Rust's own library and musl (rust.html).
dist() {
    triple=x86_64-unknown-linux-musl
    built=${CARGO_TARGET_DIR:-target}
    out=$built/dist
    meta=$(cargo metadata -q --format-version 1 --locked --features setup --filter-platform $triple)
    crates=$(printf '%s' "$meta" |
        jq -er '.packages[] | select(.source) | "\(.name)-\(.version) \(.manifest_path)"')
    cargo build -q --release --locked --features setup --target $triple
    rm -rf "$out"
    mkdir -p "$out/gd/licenses"
    cp "$built/$triple/release/gd" LICENSE "$out/gd"
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$out/gd/licenses/rust.html"
    printf '%s\n' "$crates" | while read -r crate manifest; do
        to=$(realpath "$out/gd/licenses")/$crate
        mkdir "$to"
        (cd "${manifest%/*}" && find . -type f -regextype posix-extended \
            -iregex '.*/(licen[cs]e|unlicense|copying|copyright|notice)[^/]*' \
            -exec cp --parents -t "$to" {} +)
        [ -n "$(ls "$to")" ] || cp "$manifest" "$to" # it names its licence only
    done
    tar -C "$out" --sort=name --owner=0 --group=0 --numeric-owner -czf "$out/gd-$triple.tar.gz" gd
    "$out/gd/gd" --version
    ls -l "$out/gd-$triple.tar.gz"
}

case ${1-} in
check) check ;;
release) release "${2:?the version}" ;;
dist) dist ;;
*) sed -n '2,9s/^# \{0,1\}//p' "scripts/$(basename "$0")"; exit 2 ;;
esac
