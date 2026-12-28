#!/usr/bin/env bash
# Automated Apple FFmpeg + Libmpv joint contract verification.
#
# Links a small C probe directly against the built macOS XCFrameworks in
# dist/release/xcframework/ (using the thin dependency archives under dist/) and
# asserts:
#   a) Header vs runtime ABI/version lockstep (and av_version_info() == versions.json)
#   b) Runtime attack-surface invariants via av_*_iterate / avio_enum_protocols
#      plus static SDL_/symbol checks
#   c) Required decoder, filter, hardware, compression, charset, and Libmpv
#      engine capabilities (plus Libavutil module.modulemap exclusions)
#
# Exits 0 with a SKIP message when the macOS XCFrameworks are not built yet,
# unless --require-built is passed (in which case missing artifacts fail).
set -euo pipefail

REQUIRE_BUILT=0
for arg in "$@"; do
  case "$arg" in
    --require-built) REQUIRE_BUILT=1 ;;
    -h|--help)
      echo "usage: $0 [--require-built]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
XCFW_DIR="$ROOT/dist/release/xcframework"
SLICE="macos-arm64_x86_64"
FRAMEWORKS=(Libavcodec Libavdevice Libavfilter Libavformat Libavutil Libswresample Libswscale Libmpv)

missing=()
for fw in "${FRAMEWORKS[@]}"; do
  if [ ! -f "$XCFW_DIR/$fw.xcframework/$SLICE/$fw.framework/Versions/A/$fw" ]; then
    missing+=("$fw.xcframework")
  fi
done

if [ "${#missing[@]}" -gt 0 ]; then
  if [ "$REQUIRE_BUILT" -eq 1 ]; then
    echo "FAIL: missing built macOS XCFrameworks in $XCFW_DIR: ${missing[*]}" >&2
    exit 1
  fi
  echo "SKIP: macOS XCFrameworks not built (${missing[*]}); pass --require-built to enforce"
  exit 0
fi

HOST_ARCH="$(uname -m)"
if [ "$HOST_ARCH" != "arm64" ] && [ "$HOST_ARCH" != "x86_64" ]; then
  echo "error: unsupported macOS host arch: $HOST_ARCH" >&2
  exit 1
fi

EXPECTED_FFMPEG_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["components"]["ffmpeg"]["version"])' "$ROOT/versions.json")"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/apple-ffmpeg-contract.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# 1. Static binary & modulemap checks on the built XCFrameworks
python3 - "$XCFW_DIR" "$SLICE" "$ROOT" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

xcfw_dir = Path(sys.argv[1])
slice_id = sys.argv[2]

def fw_bin(name: str) -> Path:
    return xcfw_dir / f"{name}.xcframework" / slice_id / f"{name}.framework" / "Versions" / "A" / name

def defined_syms(name: str, arch: str = "arm64") -> set[str]:
    out = subprocess.run(
        ["nm", "-arch", arch, "-g", "--defined-only", str(fw_bin(name))],
        capture_output=True, text=True, check=True,
    ).stdout
    return {line.split()[-1] for line in out.splitlines() if line.strip()}

def all_syms(name: str, arch: str = "arm64") -> set[str]:
    out = subprocess.run(
        ["nm", "-arch", arch, str(fw_bin(name))],
        capture_output=True, text=True, check=True,
    ).stdout
    return {line.split()[-1] for line in out.splitlines() if len(line.split()) >= 2}

def undef_syms(name: str, arch: str = "arm64") -> set[str]:
    out = subprocess.run(
        ["nm", "-arch", arch, "-u", str(fw_bin(name))],
        capture_output=True, text=True, check=True,
    ).stdout
    return {line.split()[-1] for line in out.splitlines() if line.strip()}

failures = []
def check(cond: bool, msg: str) -> None:
    if not cond:
        failures.append(msg)
        print(f"FAIL: {msg}", file=sys.stderr)

# module.modulemap exclusions in Libavutil
modulemap = (xcfw_dir / "Libavutil.xcframework" / slice_id / "Libavutil.framework" / "Modules" / "module.modulemap").read_text()
for hdr in ("hwcontext_amf.h", "hwcontext_amf_internal.h", "hwcontext_oh.h"):
    check(f'exclude header "{hdr}"' in modulemap, f"Libavutil module.modulemap missing exclude for {hdr}")

# Zero SDL_ symbols across FFmpeg libraries
for fw in ("Libavcodec", "Libavdevice", "Libavfilter", "Libavformat", "Libavutil", "Libswresample", "Libswscale"):
    sdl = sorted(s for s in all_syms(fw) if "SDL_" in s)
    check(not sdl, f"{fw} contains SDL_ symbols: {sdl[:5]}")

# Required static/internal symbols (arm64 slice)
avc_def = defined_syms("Libavcodec")
avc_und = undef_syms("Libavcodec")
avf_und = undef_syms("Libavformat")
avu_all = all_syms("Libavutil")
mpv_all = all_syms("Libmpv")

for sym in (
    "_ff_dovi_convert_p7_rpu_to_p81",
    "_ff_h264_videotoolbox_hwaccel",
    "_ff_hevc_videotoolbox_hwaccel",
    "_ff_av1_videotoolbox_hwaccel",
    "_ff_vp9_videotoolbox_hwaccel",
    "_ff_libdav1d_decoder",
    "_ff_libuavs3d_decoder",
):
    check(sym in avc_def, f"Libavcodec (arm64) missing {sym}")

check("_ff_tx_mdct_inv_float_neon" in avu_all, "Libavutil (arm64) missing _ff_tx_mdct_inv_float_neon")
check("_BZ2_bzDecompressInit" in avf_und, "Libavformat missing BZ2_bzDecompressInit import (bzlib)")
check("_inflateInit2_" in avf_und, "Libavformat missing inflateInit2_ import (zlib)")
check("_iconv_open" in avf_und, "Libavformat missing iconv_open import (iconv)")
check("_iconv_open" in avc_und, "Libavcodec missing iconv_open import (iconv)")

check("_vf_vtinterp" in mpv_all, "Libmpv (arm64) missing _vf_vtinterp (patch 9001)")
check("_pl_vulkan_create" in mpv_all, "Libmpv (arm64) missing _pl_vulkan_create")

mpv_strings = subprocess.run(["strings", str(fw_bin("Libmpv"))], capture_output=True, text=True, check=True).stdout
check("ArtCNN_C4F16.glsl" in mpv_strings, "Libmpv missing ArtCNN_C4F16.glsl (patch 9002)")

# Confirm plutil -lint on every Info.plist
for fw in ("Libavcodec", "Libavdevice", "Libavfilter", "Libavformat", "Libavutil", "Libswresample", "Libswscale", "Libmpv"):
    plist = xcfw_dir / f"{fw}.xcframework" / "Info.plist"
    rc = subprocess.run(["plutil", "-lint", "-s", str(plist)]).returncode
    check(rc == 0, f"plutil -lint failed for {plist}")

if failures:
    sys.exit(1)
print("static: modulemap, SDL absence, compression/charset imports, hwaccels, NEON MDCT, Libmpv symbols OK")
PY

# 2. Runtime C probe linked against the built XCFrameworks
cat >"$WORK/contract.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavcodec/codec.h>
#include <libavcodec/version.h>
#include <libavfilter/avfilter.h>
#include <libavfilter/version.h>
#include <libavformat/avformat.h>
#include <libavformat/avio.h>
#include <libavformat/version.h>
#include <libavutil/avutil.h>
#include <libavutil/version.h>
#include <libswresample/swresample.h>
#include <libswresample/version.h>
#include <libswscale/swscale.h>
#include <libswscale/version.h>
#include <mpv/client.h>

static int failures = 0;

static void check(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        failures++;
    }
}

static int has_str(const char *const *list, size_t n, const char *needle) {
    for (size_t i = 0; i < n; i++) {
        if (strcmp(list[i], needle) == 0)
            return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *expected_ver = argc > 1 ? argv[1] : "n8.0.4";

    /* (a) Header vs runtime ABI/version lockstep */
    check(LIBAVCODEC_VERSION_INT == avcodec_version(), "LIBAVCODEC_VERSION_INT != avcodec_version()");
    check(LIBAVFORMAT_VERSION_INT == avformat_version(), "LIBAVFORMAT_VERSION_INT != avformat_version()");
    check(LIBAVUTIL_VERSION_INT == avutil_version(), "LIBAVUTIL_VERSION_INT != avutil_version()");
    check(LIBAVFILTER_VERSION_INT == avfilter_version(), "LIBAVFILTER_VERSION_INT != avfilter_version()");
    check(LIBSWRESAMPLE_VERSION_INT == swresample_version(), "LIBSWRESAMPLE_VERSION_INT != swresample_version()");
    check(LIBSWSCALE_VERSION_INT == swscale_version(), "LIBSWSCALE_VERSION_INT != swscale_version()");
    check(MPV_CLIENT_API_VERSION == mpv_client_api_version(), "MPV_CLIENT_API_VERSION != mpv_client_api_version()");

    const char *ver = av_version_info();
    check(ver != NULL && strcmp(ver, expected_ver) == 0, "av_version_info() mismatch");
    if (ver == NULL || strcmp(ver, expected_ver) != 0) {
        fprintf(stderr, "  expected=%s actual=%s\n", expected_ver, ver ? ver : "(null)");
    }

    /* (b) Muxers == {"spdif"} only */
    void *iter = NULL;
    const AVOutputFormat *ofmt;
    int muxer_count = 0, saw_spdif = 0;
    while ((ofmt = av_muxer_iterate(&iter)) != NULL) {
        muxer_count++;
        if (strcmp(ofmt->name, "spdif") == 0)
            saw_spdif = 1;
        else
            fprintf(stderr, "  unexpected muxer: %s\n", ofmt->name);
    }
    check(muxer_count == 1 && saw_spdif, "muxers must be exactly {spdif}");

    /* Encoders == {"mjpeg", "png"} only */
    iter = NULL;
    const AVCodec *codec;
    int enc_count = 0, saw_mjpeg = 0, saw_png = 0;
    while ((codec = av_codec_iterate(&iter)) != NULL) {
        if (!av_codec_is_encoder(codec))
            continue;
        enc_count++;
        if (strcmp(codec->name, "mjpeg") == 0)
            saw_mjpeg = 1;
        else if (strcmp(codec->name, "png") == 0)
            saw_png = 1;
        else
            fprintf(stderr, "  unexpected encoder: %s\n", codec->name);
    }
    check(enc_count == 2 && saw_mjpeg && saw_png, "encoders must be exactly {mjpeg, png}");

    /* Disabled network demuxers */
    const char *banned_demuxers[] = {"rtsp", "rtp", "sdp", "sap"};
    iter = NULL;
    const AVInputFormat *ifmt;
    while ((ifmt = av_demuxer_iterate(&iter)) != NULL) {
        check(!has_str(banned_demuxers, 4, ifmt->name), "banned demuxer present");
        if (has_str(banned_demuxers, 4, ifmt->name))
            fprintf(stderr, "  unexpected demuxer: %s\n", ifmt->name);
    }

    /* Protocols (input & output) */
    const char *banned_proto_exact[] = {"rtp", "srtp", "gopher", "gophers", "ftp", "bluray", "unix", "sctp", "md5", "tee", "prompeg"};
    int saw_http = 0, saw_https = 0, saw_tls = 0, saw_hls = 0, saw_udp = 0, saw_file = 0;
    for (int output = 0; output <= 1; output++) {
        void *piter = NULL;
        const char *name;
        while ((name = avio_enum_protocols(&piter, output)) != NULL) {
            if (strncmp(name, "rtmp", 4) == 0 || strncmp(name, "librtmp", 7) == 0 ||
                has_str(banned_proto_exact, sizeof(banned_proto_exact) / sizeof(banned_proto_exact[0]), name)) {
                fprintf(stderr, "  unexpected protocol (%s): %s\n", output ? "out" : "in", name);
                failures++;
            }
            if (!output) {
                if (strcmp(name, "http") == 0) saw_http = 1;
                if (strcmp(name, "https") == 0) saw_https = 1;
                if (strcmp(name, "tls") == 0) saw_tls = 1;
                if (strcmp(name, "hls") == 0) saw_hls = 1;
                if (strcmp(name, "udp") == 0) saw_udp = 1;
                if (strcmp(name, "file") == 0) saw_file = 1;
            }
        }
    }
    check(saw_http && saw_https && saw_tls && saw_hls && saw_udp && saw_file, "missing required input protocol");

    /* Filters: no *_vulkan or pruned ffplay filters; required filters present */
    const char *banned_filters[] = {"color", "testsrc", "lut", "delogo", "palettegen", "paletteuse"};
    int saw_fm = 0, saw_dec = 0, saw_bwdif = 0, saw_pl = 0, saw_ass = 0, saw_sub = 0;
    iter = NULL;
    const AVFilter *flt;
    while ((flt = av_filter_iterate(&iter)) != NULL) {
        size_t len = strlen(flt->name);
        if (len >= 7 && strcmp(flt->name + len - 7, "_vulkan") == 0) {
            fprintf(stderr, "  unexpected vulkan filter: %s\n", flt->name);
            failures++;
        }
        if (has_str(banned_filters, sizeof(banned_filters) / sizeof(banned_filters[0]), flt->name)) {
            fprintf(stderr, "  unexpected pruned filter: %s\n", flt->name);
            failures++;
        }
        if (strcmp(flt->name, "fieldmatch") == 0) saw_fm = 1;
        if (strcmp(flt->name, "decimate") == 0) saw_dec = 1;
        if (strcmp(flt->name, "bwdif") == 0) saw_bwdif = 1;
        if (strcmp(flt->name, "libplacebo") == 0) saw_pl = 1;
        if (strcmp(flt->name, "ass") == 0) saw_ass = 1;
        if (strcmp(flt->name, "subtitles") == 0) saw_sub = 1;
    }
    check(saw_fm && saw_dec && saw_bwdif && saw_pl && saw_ass && saw_sub, "missing required filter");

    /* (c) Required decoders */
    check(avcodec_find_decoder_by_name("libdav1d") != NULL, "missing libdav1d decoder");
    check(avcodec_find_decoder_by_name("libuavs3d") != NULL, "missing libuavs3d decoder");

    if (failures) {
        fprintf(stderr, "contract failed with %d error(s)\n", failures);
        return 1;
    }
    printf("runtime: av_version_info=%s, mpv_api=0x%lx, muxers={spdif}, encoders={mjpeg,png}, protocols/demuxers/filters/decoders OK\n",
           ver, mpv_client_api_version());
    return 0;
}
EOF

# Gather headers directly from the XCFrameworks (mirroring libav*/ include names)
# and static libraries (XCFrameworks + prebuilt deps under dist/).
mkdir -p "$WORK/inc"
for fw in Libavcodec Libavdevice Libavfilter Libavformat Libavutil Libswresample Libswscale; do
  lower="lib$(printf '%s' "${fw#Lib}" | tr '[:upper:]' '[:lower:]')"
  ln -s "$XCFW_DIR/$fw.xcframework/$SLICE/$fw.framework/Headers" "$WORK/inc/$lower"
done
INCLUDE_ARGS=(
  -I "$WORK/inc"
  -I "$XCFW_DIR/Libmpv.xcframework/$SLICE/Libmpv.framework/Headers"
)

LINK_LIBS=(
  "$XCFW_DIR/Libmpv.xcframework/$SLICE/Libmpv.framework/Versions/A/Libmpv"
  "$XCFW_DIR/Libavdevice.xcframework/$SLICE/Libavdevice.framework/Versions/A/Libavdevice"
  "$XCFW_DIR/Libavfilter.xcframework/$SLICE/Libavfilter.framework/Versions/A/Libavfilter"
  "$XCFW_DIR/Libavformat.xcframework/$SLICE/Libavformat.framework/Versions/A/Libavformat"
  "$XCFW_DIR/Libavcodec.xcframework/$SLICE/Libavcodec.framework/Versions/A/Libavcodec"
  "$XCFW_DIR/Libswscale.xcframework/$SLICE/Libswscale.framework/Versions/A/Libswscale"
  "$XCFW_DIR/Libswresample.xcframework/$SLICE/Libswresample.framework/Versions/A/Libswresample"
  "$XCFW_DIR/Libavutil.xcframework/$SLICE/Libavutil.framework/Versions/A/Libavutil"
)

DEP_LIBS=(
  "libass/libass.a"
  "libfreetype/libfreetype.a"
  "libfribidi/libfribidi.a"
  "libharfbuzz/libharfbuzz.a"
  "libunibreak/libunibreak.a"
  "libbluray/libbluray.a"
  "openssl/libssl.a"
  "openssl/libcrypto.a"
  "libuavs3d/libuavs3d.a"
  "libdovi/libdovi.a"
  "vulkan/libMoltenVK.a"
  "libshaderc/libshaderc_combined.a"
  "lcms2/liblcms2.a"
  "libplacebo/libplacebo.a"
  "libdav1d/libdav1d.a"
  "libuchardet/libuchardet.a"
  "libluajit/libluajit.a"
)

for entry in "${DEP_LIBS[@]}"; do
  dir="${entry%%/*}"
  lib="${entry#*/}"
  path="$ROOT/dist/$dir/macos/thin/$HOST_ARCH/lib/$lib"
  if [ ! -f "$path" ]; then
    echo "FAIL: missing dependency archive $path (run make build use-prebuilt platform=macos first)" >&2
    exit 1
  fi
  LINK_LIBS+=("$path")
done

SWIFTC_PATH="$(/usr/bin/xcrun --find swiftc)"
SWIFT_TOOLCHAIN="$(dirname "$(dirname "$(dirname "$SWIFTC_PATH")")")"
SWIFT_LIB_DIR="$SWIFT_TOOLCHAIN/usr/lib/swift/macosx"

clang -arch "$HOST_ARCH" -mmacosx-version-min=12.0 -O2 \
  "${INCLUDE_ARGS[@]}" \
  "$WORK/contract.c" \
  "${LINK_LIBS[@]}" \
  -L"$SWIFT_LIB_DIR" -L/usr/lib/swift \
  -framework Accelerate \
  -framework AppKit \
  -framework AudioToolbox \
  -framework AVFoundation \
  -framework CoreAudio \
  -framework CoreFoundation \
  -framework CoreImage \
  -framework CoreMedia \
  -framework CoreML \
  -framework CoreText \
  -framework CoreVideo \
  -framework Metal \
  -framework QuartzCore \
  -framework Security \
  -framework VideoToolbox \
  -lbz2 -liconv -lexpat -lresolv -lxml2 -lz -lc++ \
  -o "$WORK/contract"

"$WORK/contract" "$EXPECTED_FFMPEG_VERSION"
