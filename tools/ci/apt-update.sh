#!/bin/sh
# `apt-get update` that survives a GitHub runner image shipping without
# its Ubuntu archive sources.
#
# The ubuntu-26.04 image 20261207.23.1 came up with only
# packages.microsoft.com configured: `apt-get update` succeeded, and the
# install that followed failed with "Unable to locate package". If no
# Ubuntu archive source is present this adds the standard one, signed
# by the keyring every Ubuntu image ships, and then updates. On a
# healthy image it does nothing but the update.
set -eu

if ! grep -rqsE 'archive\.ubuntu\.com|ports\.ubuntu\.com|apt-mirrors\.txt' \
        /etc/apt/sources.list /etc/apt/sources.list.d/; then
    . /etc/os-release
    case "$(dpkg --print-architecture)" in
        amd64 | i386)
            main=http://azure.archive.ubuntu.com/ubuntu
            security=http://security.ubuntu.com/ubuntu ;;
        *)
            main=http://ports.ubuntu.com/ubuntu-ports
            security=$main ;;
    esac
    echo "::warning::runner image has no Ubuntu apt sources; adding $main for $VERSION_CODENAME"
    sudo tee /etc/apt/sources.list.d/ubuntu-fallback.sources >/dev/null <<SOURCES
Types: deb
URIs: $main
Suites: $VERSION_CODENAME $VERSION_CODENAME-updates $VERSION_CODENAME-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: $security
Suites: $VERSION_CODENAME-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
fi

sudo apt-get update
