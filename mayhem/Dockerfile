# syntax=docker/dockerfile:1.7
#
# Commit-image Dockerfile (SMALL form, PREFERRED) — builds ON TOP of the org C/C++ base
# image (ghcr.io/savantenvs/base). The base already provides debian + clang/llvm +
# libFuzzer/afl++ + the identities + the build-contract ENV, so this only adds the
# per-commit build (built on top of the prebuilt base, rather than building the toolchain in-image).
#
# Build (from the repo root):
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile \
#       --build-arg COMMIT=$(git rev-parse HEAD) \
#       [--build-arg SOURCE_DATE_EPOCH=$(date +%s)] \
#       -t mytag .

# The org base, pinned to a fixed DATE-tagged base (YYYYMMDD; shared by all integrations
# minted against it). Use the current dated tag; pin by digest in production: ...base@sha256:<digest>.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
# SOURCE_DATE_EPOCH stays an ARG (available to build.sh); do NOT bake it as an ENV — an
# empty value breaks clang ("must be a non-negative decimal integer") both here and for
# any in-image rebuild. build.sh unsets it when empty.
ARG SOURCE_DATE_EPOCH

# Sanitizer override: the base exports SANITIZER_FLAGS (ASan+UBSan, halting) as the default.
# To change it for a build (e.g. ASan-only, or add MSan): --build-arg SANITIZER_FLAGS="...".
# Declare it WITHOUT a default (no '='): an undefaulted ARG lets the base ENV flow through to
# build.sh when not passed, and an explicit --build-arg overrides it. (An empty default — `=` —
# would instead shadow the base ENV and silently wipe the sanitizers.)
ARG SANITIZER_FLAGS
# Coverage (optional, off by default): instrument the TEST build to measure how much of the project
# the suite exercises — --build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping".
# Empty by default (no effect on the normal oracle build); build.sh appends it to the test build only.
ARG COVERAGE_FLAGS=
# Build parallelism (optional). build.sh falls back to nproc when unset: --build-arg MAYHEM_JOBS=8
ARG MAYHEM_JOBS=

# If mayhem/build.sh needs EXTRA apt packages, install them as root before the build
# (re-pin to SOURCE_DATE_EPOCH first for reproducibility — repro-sources-list.sh ships
# in the base):
#   USER root
#   RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
#       apt-get update && apt-get install -yq --no-install-recommends <pkgs> \
#    && rm -rf /var/lib/apt/lists/*
#   USER mayhem

# Anything the upstream build would download, or a library apt lacks or ships at the wrong version, is
# built once from pinned source into a static prefix under /opt/toolchains/deps/<name>-<version>/
# (root-owned, world-readable, no .so); build.sh just points at it, e.g. via PKG_CONFIG_PATH
# (SPEC §6.2 item 19). The source stays in $d/src and the build runs out of tree with -gdwarf-3, so
# backtraces show /opt/toolchains/deps/... paths and the harness binary stays DWARF <= 3. Example:
#   USER root
#   ARG JANSSON_VER=2.14.1
#   ARG JANSSON_SHA256=<sha256 of the tarball>
#   RUN d=/opt/toolchains/deps/jansson-${JANSSON_VER} && mkdir -p "$d/src" /tmp/dep-build \
#    && curl -fsSL -o /tmp/dep.tgz \
#         https://github.com/akheron/jansson/releases/download/v${JANSSON_VER}/jansson-${JANSSON_VER}.tar.gz \
#    && echo "${JANSSON_SHA256}  /tmp/dep.tgz" | sha256sum -c - \
#    && tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src" && cd /tmp/dep-build \
#    && "$d/src/configure" --prefix="$d" --disable-shared --enable-static CFLAGS="-O2 -g -gdwarf-3" \
#    && make -j"$(nproc)" install \
#    && cd / && rm -rf /tmp/dep-build /tmp/dep.tgz && chmod -R a+rX "$d"
#   USER mayhem

# Build deps from apt (pinned via SOURCE_DATE_EPOCH): expat for the XML config loader, pcre2 for lsr regex, OpenSSL's
# libcrypto for lsr's MD5/SHA helpers, zlib, and UnitTest++ for upstream's unit tests (test.sh).
USER root
RUN ( [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ) \
 && apt-get update && apt-get install -yq --no-install-recommends \
      libexpat1-dev libpcre2-dev libssl-dev zlib1g-dev libunittest++-dev \
 && rm -rf /var/lib/apt/lists/*
USER mayhem

# fuzz-rewrite and fuzz-httpreq compile src/http/{rewriteengine,httpcontext,httpreq,...}.cpp and src/h2, whose
# headers need two pieces of
# upstream's third-party bundle (SPEC §6.2 item 19, prebuilt under /opt/toolchains/deps):
#  - lsquic at the commit upstream pins (LSQUICCOMMIT), with its ls-hpack and ls-qpack submodules at the
#    commits that lsquic commit pins: headers only (lsxpack_header.h, lsquic.h via config.h, lshpack.h via
#    h2/, lsqpack.h via h2/unpackedheaders.cpp); nothing from them is linked.
#  - litespeedtech/libbcrypt (what third-party's script/build_bcrypt.sh clones): bcrypt.h for userdir.cpp,
#    plus the static lib, built uninstrumented with -g -gdwarf-3.
# mayhem/build.sh names both directories; keep the commits in sync with it.
USER root
ARG LSQUIC_COMMIT=09c914f499f7e926ae06276e3b0785cc4bb5a37c
ARG LSQUIC_SHA256=cce78a93d2e62c8fafddb769eb45d8b02bbca95ea3881b818ef2e3ee2f4a4103
ARG LSHPACK_COMMIT=cf0f70dd10b352194c97448eb5d00b4aa484f531
ARG LSHPACK_SHA256=b138d8fc71e5f7f353b5784942cf08ad57050d7b321121f095627f696757f9f8
ARG LSQPACK_COMMIT=91567706c41c0d97ab8dc576873ecd472d7869fa
ARG LSQPACK_SHA256=1e8f7a69a9aee3970cb3fa8fbc22e2df00b7daf8f2b51daf35f50001e6c6943c
ARG BCRYPT_COMMIT=55ff64349dec3012cfbbb1c4f92d4dbd46920213
ARG BCRYPT_SHA256=ebe28e4791f5ad778b95ad7c3edff158bcc476d07d1503dd82fec1fad2a47f88
RUN d=/opt/toolchains/deps/lsquic-${LSQUIC_COMMIT} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/lsquic.tgz https://github.com/litespeedtech/lsquic/archive/${LSQUIC_COMMIT}.tar.gz \
 && echo "${LSQUIC_SHA256}  /tmp/lsquic.tgz" | sha256sum -c - \
 && tar -xzf /tmp/lsquic.tgz --strip-components=1 -C "$d/src" && rm -f /tmp/lsquic.tgz \
 && curl -fsSL -o /tmp/lshpack.tgz https://github.com/litespeedtech/ls-hpack/archive/${LSHPACK_COMMIT}.tar.gz \
 && echo "${LSHPACK_SHA256}  /tmp/lshpack.tgz" | sha256sum -c - \
 && mkdir -p "$d/src/src/lshpack" && tar -xzf /tmp/lshpack.tgz --strip-components=1 -C "$d/src/src/lshpack" \
 && curl -fsSL -o /tmp/lsqpack.tgz https://github.com/litespeedtech/ls-qpack/archive/${LSQPACK_COMMIT}.tar.gz \
 && echo "${LSQPACK_SHA256}  /tmp/lsqpack.tgz" | sha256sum -c - \
 && mkdir -p "$d/src/src/liblsquic/ls-qpack" \
 && tar -xzf /tmp/lsqpack.tgz --strip-components=1 -C "$d/src/src/liblsquic/ls-qpack" \
 && rm -f /tmp/lshpack.tgz /tmp/lsqpack.tgz && chmod -R a+rX "$d" \
 && d=/opt/toolchains/deps/libbcrypt-${BCRYPT_COMMIT} && mkdir -p "$d/src" "$d/include" "$d/lib" \
 && curl -fsSL -o /tmp/bcrypt.tgz https://github.com/litespeedtech/libbcrypt/archive/${BCRYPT_COMMIT}.tar.gz \
 && echo "${BCRYPT_SHA256}  /tmp/bcrypt.tgz" | sha256sum -c - \
 && tar -xzf /tmp/bcrypt.tgz --strip-components=1 -C "$d/src" && rm -f /tmp/bcrypt.tgz \
 && cp -r "$d/src" /tmp/bcrypt-build \
 && make -C /tmp/bcrypt-build CC=clang CFLAGS="-O2 -g -gdwarf-3 -fdebug-prefix-map=/tmp/bcrypt-build=$d/src" \
 && cp "$d/src/bcrypt.h" "$d/include/" && cp /tmp/bcrypt-build/bcrypt.a "$d/lib/libbcrypt.a" \
 && rm -rf /tmp/bcrypt-build && chmod -R a+rX "$d"
USER mayhem

# Source enters from the build CONTEXT (the CI checkout): the FULL repo (incl. .git
# history) is copied to /mayhem as `mayhem`; build.sh builds in place.
USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

# Anything a Dockerfile step materializes into the tree (downloaded fixtures, generated headers,
# vendored deps) MUST be committed or (re)created by build.sh: rlenv's patch grader runs
# `git clean -ffdX` before every graded build, so a gitignored, untracked file is gone by then and
# every honest patch scores zero (SPEC §6.2 item 16; verify-repo.sh checks it).
#
# OPTIONAL compile-cache pre-fill (SPEC §6.2 item 18). Bases minted with /opt/mayhem/ccache/prefill
# run the build under rlenv's pinned ccache, so the patch grader's first (otherwise cold) rebuild is
# warm — this is what keeps large C/C++ targets inside the build time limit. Older bases fall back to
# the plain build; a missing or stale pre-fill only costs a cold cache. Never enable ccache in
# build.sh or via ENV/PATH, and keep the compiler resolving by name (CC=clang) or nothing is cached.
RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

# Run the project's functional tests at build time IF the repo ships them (mayhem/test.sh is
# optional — omit it only when the repo has no tests meaningful for RL). A failing suite fails the
# image build, so the commit image is guaranteed to build AND pass its own tests.
RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
