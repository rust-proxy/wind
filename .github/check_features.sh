#!/usr/bin/env bash
set -euo pipefail

# Separate Cargo invocations prevent workspace feature unification from masking missing gates.
check() {
    local package=$1
    shift
    cargo check --locked --no-default-features -p "$package" "$@"
}

check wind-tuic
check wind-tuic --features client,quinn
check wind-tuic --features server,quiche
check wind-tuic --features masquerade,quinn
check wind-hysteria2
check wind-acme
check wind-acme --features http01
check wind-geodata
