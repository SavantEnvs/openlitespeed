#!/usr/bin/env bash
# mayhem/build.sh — build the openlitespeed fuzz harnesses and the unit-test oracle.
#
# Upstream's CMake build needs the litespeedtech/third-party bundle (BoringSSL, lsquic, luajit,
# modsecurity, psol, ...). The harnessed parsers (lsr, util, and the self-contained http parsers
# httprange/chunkinputstream/multipartbodyguard/moov/httpmethod) need none of it beyond expat,
# so this script compiles those upstream sources directly into a static library, twice:
#   build/fuzz/  — with $SANITIZER_FLAGS $DEBUG_FLAGS (the fuzzed code is instrumented)
#   build/test/  — with normal flags, linked with upstream's own UnitTest++ tests (test.sh runs them)
# Re-runnable and offline: only in-tree sources and apt packages (libexpat1-dev, libunittest++-dev).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

B="$SRC/mayhem/build"
DEFS="-D_GNU_SOURCE -DDISABLE_OBJ_POOL"
INCS="-I$SRC/src -I$SRC/include"

# Upstream sources in the library. lsr: everything upstream's src/lsr/CMakeLists.txt builds
# (it comments out ls_llmq.c / ls_llxq.c). util: everything that compiles without the
# third-party bundle (brotli/zstd wrappers need config.h from the full build; logfile/timer
# don't compile standalone). The archive only pulls what each harness references.
LSR_SRCS="$(ls src/lsr/*.c | grep -v -e ls_llmq.c -e ls_llxq.c) $(ls src/util/*.c)"
UTIL_SRCS=$(ls src/util/*.cpp | grep -v -e brotlibuf.cpp -e zstdbuf.cpp -e logfile.cpp -e timer.cpp)
HTTP_SRCS="src/http/httprange.cpp src/http/chunkinputstream.cpp src/http/multipartbodyguard.cpp
           src/http/moov.cpp src/http/httpmethod.cpp src/http/httpstatuscode.cpp"
# plainconf (the plain-text config parser) and what it links: log4cxx, edio, thread, socket
# (minus the files that need libaio/liburing/the lsiapi module headers).
MAIN_SRCS="src/main/plainconf.cpp src/main/mainserverconfig.cpp
           $(ls src/log4cxx/*.cpp | grep -v bench.cpp)
           $(ls src/edio/*.cpp src/thread/*.cpp src/socket/*.cpp | grep -v -e callbackqueue.cpp \
               -e eventprocessor.cpp -e linuxaio.cpp -e lsiouringreq.cpp -e lslinuxaioreq.cpp -e errorno.cpp)"

# fuzz-rewrite (the .htaccess / vhost rewrite-rule parser and the HttpContext it configures) and
# fuzz-httpreq (the HTTP/1 request parser). Their headers need two pieces of upstream's third-party
# bundle, prebuilt by mayhem/Dockerfile under /opt/toolchains/deps (lsquic + ls-hpack/ls-qpack headers,
# libbcrypt), plus the config.h CMake would generate from
# src/config.h.cmake. HttpContext's destructor and HttpReq pull in most of src/http, so every object is built with
# -ffunction-sections -fdata-sections and the harnesses link with lld --gc-sections, which drops the
# unreferenced server code instead of requiring the whole server (and BoringSSL) to link.
LSQUIC_DIR=/opt/toolchains/deps/lsquic-09c914f499f7e926ae06276e3b0785cc4bb5a37c/src
BCRYPT_DIR=/opt/toolchains/deps/libbcrypt-55ff64349dec3012cfbbb1c4f92d4dbd46920213
REWRITE_SRCS="src/http/rewriteengine.cpp src/http/rewriterule.cpp src/http/rewritemap.cpp
              src/http/rewriterulelist.cpp src/http/expression.cpp src/http/httpcontext.cpp
              src/http/httplog.cpp src/http/requestvars.cpp src/http/httpheader.cpp src/main/configctx.cpp
              src/http/contextlist.cpp src/http/expiresctrl.cpp src/http/htauth.cpp src/http/httpmime.cpp
              src/http/phpconfig.cpp src/http/statusurlmap.cpp src/http/urimatch.cpp src/http/userdir.cpp
              src/lsiapi/modulemanager.cpp"
# fuzz-httpreq: HttpReq and what its live code references (h2 for H2C settings/unpacked headers).
HTTPREQ_SRCS="src/http/httpreq.cpp src/http/httpserverconfig.cpp src/http/denieddir.cpp src/http/recaptcha.cpp
              src/h2/h2connection.cpp src/h2/unpackedheaders.cpp"
# fuzz-ssi: the SSI page parser (all of src/ssi; its live code needs nothing more).
SSI_SRCS=$(ls src/ssi/*.cpp)
# fuzz-h2 (the H2 frame layer + HPACK decode) and fuzz-reqparser (ReqParser on a parsed HttpReq):
# src/h2, ReqParser, and the stream/client-info/response-header objects their live code references.
# HPACK decoding is upstream's pinned ls-hpack (lshpack.c from the lsquic submodule), compiled with
# the same flags because H2 header decoding runs through it; like upstream's src/h2/CMakeLists.txt
# it uses OLS's own lsr/xxhash.h. (HttpSession itself is not linkable without BoringSSL: src/sslpp
# uses BoringSSL-only APIs, so HttpCgiTool and H2Connection's stream handoff stay out.)
SERVER_SRCS="$(ls src/h2/*.cpp) src/http/reqparser.cpp src/http/hiostream.cpp src/http/clientinfo.cpp
             src/http/connlimitctrl.cpp src/http/hiohandlerfactory.cpp src/http/httprespheaders.cpp"
LSHPACK_SRC=$LSQUIC_DIR/src/lshpack/lshpack.c
mkdir -p "$B/inc"
sed 's/@CMAKE_PROJECT_VERSION@/1.9.6/' src/config.h.cmake > "$B/inc/config.h.tmp"
cmp -s "$B/inc/config.h.tmp" "$B/inc/config.h" && rm -f "$B/inc/config.h.tmp" || mv "$B/inc/config.h.tmp" "$B/inc/config.h"
INCS="$INCS -I$SRC/src/http -I$B/inc -I$LSQUIC_DIR/include -I$LSQUIC_DIR/src/lshpack -I$LSQUIC_DIR/src"
INCS="$INCS -I$LSQUIC_DIR/src/liblsquic/ls-qpack -I$BCRYPT_DIR/include"
SECTIONS="-ffunction-sections -fdata-sections"
# lshpack.c's build settings from upstream's src/h2/CMakeLists.txt (-DXXH_HEADER_NAME="lsr/xxhash.h").
printf '#include <stddef.h>\n#define XXH_HEADER_NAME "lsr/xxhash.h"\n' > "$B/inc/lshpack_cfg.h"

# build_lib <outdir> <cflags>
build_lib() {
  local out="$1" flags="$2"
  mkdir -p "$out/obj"
  {
    for f in $LSR_SRCS; do
      extra=""
      # ls_ptrlist_pushback2() etc. compute `pend + n` on an empty list whose pend is NULL
      # (ls_ptrlist.c:138); UBSan's pointer-overflow check fires on that for every XML config
      # parse, so only that check is relaxed, only for this file.
      [ "$f" = src/lsr/ls_ptrlist.c ] && extra="$PTRLIST_EXTRA"
      # xxhash.c defines XXH_USE_UNALIGNED_ACCESS on x86, so its U32_S/U64_S readers are not packed and
      # every hash of an odd-aligned key (ls_hash, e.g. Pcregex's regex cache) is a misaligned load
      # (xxhash.c:228). Only UBSan's alignment check is relaxed, only for this file.
      [ "$f" = src/lsr/xxhash.c ] && extra="$XXHASH_EXTRA"
      printf '%s\0' "$CC $flags $extra $DEFS $INCS -c $f -o $out/obj/$(echo "$f" | tr / _).o"
    done
    # hpack_arr_push() grows the dynamic table with memcpy(new, arr->els + arr->off, ...) while els is
    # still NULL and nelem 0 (lshpack.c:236), so the first HPACK dynamic-table insert of every
    # connection trips UBSan's pointer-overflow (NULL + 0) and nonnull-attribute (memcpy from NULL,
    # 0 bytes). lshpack_dec_dec_int() keeps shifting continuation bytes by M += 7 past 32 bits before
    # it rejects the integer (lshpack.c:1329, `(B & 0x7f) << M` with M >= 35; the value is discarded),
    # and its 5-byte overflow check computes `src[-1] << 28` on an int (lshpack.c:1339, shift-base), so
    # any over-long HPACK integer trips UBSan's shift checks. Only those three checks are relaxed,
    # only for this file; ASan and the rest of UBSan still apply.
    printf '%s\0' "$CC $flags $LSHPACK_EXTRA $DEFS $INCS -include $B/inc/lshpack_cfg.h -c $LSHPACK_SRC -o $out/obj/lshpack.c.o"
    for f in $TEST_EXTRA_C_SRCS; do
      printf '%s\0' "$CC $flags $DEFS $INCS -c $f -o $out/obj/$(echo "$f" | tr / _).o"
    done
    for f in $(printf '%s\n' $UTIL_SRCS $HTTP_SRCS $MAIN_SRCS $REWRITE_SRCS $HTTPREQ_SRCS $SSI_SRCS $SERVER_SRCS \
                 $TEST_EXTRA_SRCS | sort -u); do
      extra=""
      # VMemBuf::deallocate() calls unlink(m_fileName.c_str()) for every VMBUF_FILE_MAP buffer, and
      # SsiScript::processSsiFile() (ssiscript.cpp:580) makes one with no file name, so destroying any
      # parsed SSI page passes NULL to unlink() (vmembuf.cpp:137). Only UBSan's nonnull-attribute check is
      # relaxed, only for this file.
      [ "$f" = src/util/vmembuf.cpp ] && extra="$VMEMBUF_EXTRA"
      printf '%s\0' "$CXX -std=gnu++17 $flags $extra $DEFS $INCS -c $f -o $out/obj/$(echo "$f" | tr / _).o"
    done
  } | xargs -0 -P "$MAYHEM_JOBS" -n 1 sh -c 'eval "$0"'
  rm -f "$out/libols.a"
  ar rcs "$out/libols.a" "$out"/obj/*.o
}

# Upstream sources only the oracle's tests need (chunkostest, httpheadertest, rootchecktest, cgidauthtest,
# partitioninfotest, rootfileopstest, the shm tests, extworkerconfigtest, workerstoredirstest,
# lsiapihookstest); the fuzz library leaves them out. src/shm/ls_shmhashcmp.cpp is excluded: it calls
# StringTool::atoll, which src/util/stringtool.h does not declare (ls_shmhashcmp.cpp:97).
TEST_EXTRA_SRCS=""
TEST_EXTRA_C_SRCS=""
TEST_ONLY_SRCS="src/http/chunkoutputstream.cpp src/http/httpstatusline.cpp src/http/httpserverversion.cpp
                src/http/httpver.cpp src/http/serverprocessconfig.cpp src/extensions/cgi/cgidreq.cpp
                src/extensions/extworkerconfig.cpp src/util/sysinfo/partitioninfo.cpp
                $(ls src/shm/*.cpp | grep -v ls_shmhashcmp.cpp) src/main/workerstoredirs.cpp src/lsiapi/lsiapihooks.cpp src/http/accesslog.cpp"
TEST_ONLY_C_SRCS="src/extensions/cgi/rootcheck.c src/extensions/cgi/blake2b.c"

# 1) sanitized + DWARF-3 + SanCov-instrumented library for the fuzzers
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 $SECTIONS"
COV_FLAGS="-fsanitize=fuzzer-no-link"
PTRLIST_EXTRA="-fno-sanitize=pointer-overflow"
VMEMBUF_EXTRA="-fno-sanitize=nonnull-attribute"
XXHASH_EXTRA="-fno-sanitize=alignment"
LSHPACK_EXTRA="-fno-sanitize=pointer-overflow,nonnull-attribute,shift"
build_lib "$B/fuzz" "$FUZZ_FLAGS $COV_FLAGS"

# 2) harnesses: libFuzzer binary + standalone reproducer each
mkdir -p "$B/fuzz/h"
$CXX $FUZZ_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/fuzz/h/lsan_off.o"
$CC $FUZZ_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/h/standalone_main.o"
for h in "$SRC"/mayhem/harnesses/fuzz_*.c*; do
  name=$(basename "${h%.*}")
  case "$h" in
    *.c) $CC $FUZZ_FLAGS $COV_FLAGS $DEFS $INCS -c "$h" -o "$B/fuzz/h/$name.o" ;;
    *)   $CXX -std=gnu++17 $FUZZ_FLAGS $COV_FLAGS $DEFS $INCS -c "$h" -o "$B/fuzz/h/$name.o" ;;
  esac
  LIBS="-fuse-ld=lld -Wl,--gc-sections $B/fuzz/libols.a $BCRYPT_DIR/lib/libbcrypt.a -lexpat -lpcre2-8 -lcrypto -lz -lpthread -ldl -lm"
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/h/$name.o" "$B/fuzz/h/lsan_off.o" $LIBS -o "$SRC/$name"
  $CXX $FUZZ_FLAGS "$B/fuzz/h/standalone_main.o" "$B/fuzz/h/$name.o" "$B/fuzz/h/lsan_off.o" $LIBS \
    -o "$SRC/$name-standalone"
done

# 3) the oracle: upstream's own unit tests for the harnessed code, normal flags
T="$B/test"
PTRLIST_EXTRA=""
VMEMBUF_EXTRA=""
XXHASH_EXTRA=""
LSHPACK_EXTRA=""
TEST_EXTRA_SRCS="$TEST_ONLY_SRCS"
TEST_EXTRA_C_SRCS="$TEST_ONLY_C_SRCS"
build_lib "$T" "-O1 $SECTIONS $COVERAGE_FLAGS"
mkdir -p "$T/inc/unittest-cpp"
printf '#include <UnitTest++/UnitTest++.h>\n' > "$T/inc/unittest-cpp/UnitTest++.h"
# Upstream's test/CMakeLists.txt LIGHT tier (OLS_UNITTEST_LIGHT_SRCS) and the FULL-tier tests
# (OLS_UNITTEST_FULL_SRCS) that link against this library, on upstream's FULL-tier unittest_main.cpp
# (it adds VMemBuf::initAnonPool, HttpLog::init and LsiApiHooks::initGlobalHooks; statusurlmaptest needs them).
# The rest, and why, is listed in the PR. These LIGHT/FULL files compile to no tests upstream and
# are left out: edio/multiplexertest, util/{brotlibuf,zstdbuf,logfile,poolalloc}test (USE_BROTLI/
# USE_ZSTD/#if 0/empty), http/httpiptogeo2test (ENABLE_IPTOGEO2), http/staticfilecachedatatest
# (USE_ZSTD), lsiapi/moduledata.cpp (GET_GLOBAL_HASH_DATA_TEST).
LIGHT_TESTS="edio/bufferedostest socket/hostinfotest socket/tcpsockettest socket/coresockettest
  util/pcregextest util/ghashtest util/linkedobjtest util/dlinkqueuetest util/gzipbuftest util/vmembuftest
  util/filtermatchtest util/gpathtest util/xmlnodetest util/accesscontroltest util/loopbuftest
  util/rootfileopstest util/pidfiletest util/stringmaptest util/partitioninfotest util/gmaptest util/ahotest
  util/autostrtest util/stringtooltest util/gpointerlisttest util/objarraytest util/objpooltest
  util/radixtreetest lsr/ls_ahotest lsr/ls_confparsertest lsr/ls_base64test lsr/ls_buftest lsr/ls_dlinkqtest
  lsr/ls_hashtest lsr/ls_linktest lsr/ls_loopbuftest lsr/ls_maptest lsr/ls_md5test lsr/ls_objarraytest
  lsr/ls_objpooltest lsr/ls_pcregtest lsr/ls_pooltest lsr/ls_ptrlisttest lsr/ls_sha1test lsr/ls_strtest
  lsr/ls_strlisttest lsr/ls_strtooltest lsr/ls_xpooltest shm/shmbaselrutest shm/shmxtest
  thread/pthreadworkqueuetest thread/threadtest thread/mtnotifiertest"
FULL_TESTS="extensions/cgidauthtest extensions/rootchecktest extensions/extworkerconfigtest edio/evtcbquetest
  h2/h2connbasetest h2/unpackedheaderstest http/expirestest http/rewritetest http/httprequestlinetest
  http/httprangetest http/denieddirtest http/statusurlmaptest http/chunkostest http/chunkistest
  http/httpreqheaderstest http/httpbuftest http/httpheadertest http/datetimetest http/reqparsertest
  lsiapi/lsiapihookstest lsiapi/moduleconf security/parserregression main/workerstoredirstest"
TESTS="test/unittest_main.cpp test/unittest_helpers.cpp
       $(for t in $LIGHT_TESTS $FULL_TESTS; do printf 'test/%s.cpp ' "$t"; done)"
tobjs=()
for t in $TESTS; do
  o="$T/obj/$(echo "$t" | tr / _).o"; tobjs+=("$o")
  $CXX -std=gnu++17 -O1 $COVERAGE_FLAGS -DRUN_TEST $DEFS $INCS -I"$T/inc" -I"$SRC/test" -c "$t" -o "$o"
done
$CXX $COVERAGE_FLAGS -fuse-ld=lld -Wl,--gc-sections "${tobjs[@]}" "$T/libols.a" $BCRYPT_DIR/lib/libbcrypt.a -lUnitTest++ -lexpat -lpcre2-8 -lcrypto -lz -lpthread -ldl -lm -o "$B/ols_unittest"
# upstream's standalone MP4 moov test (its own main, builds from moov.cpp alone)
$CXX -std=gnu++17 -O1 $COVERAGE_FLAGS $DEFS $INCS test/http/moovtest.cpp src/http/moov.cpp -o "$B/http_moovtest"
