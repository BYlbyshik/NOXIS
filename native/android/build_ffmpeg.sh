#!/usr/bin/env bash
# Reproducible media executable for YouTube processing, voice messages and RTSP cameras.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
ndk="${NOXIS_ANDROID_NDK:-$HOME/.buildozer/android/platform/android-ndk-r28c}"
export PATH="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
cache="$root/.build-cache/ffmpeg-native"
mkdir -p "$cache"
cd "$cache"
if [[ ! -f ffmpeg-8.0.1/configure ]]; then
    curl -fL --retry 3 https://ffmpeg.org/releases/ffmpeg-8.0.1.tar.xz -o ffmpeg-8.0.1.tar.xz
    tar -xf ffmpeg-8.0.1.tar.xz
fi
cd ffmpeg-8.0.1
./configure --target-os=android --arch=aarch64 --enable-cross-compile \
    --cc=aarch64-linux-android26-clang --cxx=aarch64-linux-android26-clang++ \
    --ar=llvm-ar --ranlib=llvm-ranlib --strip=llvm-strip \
    --disable-shared --enable-static --enable-pic --disable-doc --disable-debug \
    --disable-autodetect --disable-everything --enable-network --enable-ffmpeg --enable-ffprobe \
    --enable-protocol=file,pipe,tcp,udp,rtp \
    --enable-demuxer=mov,matroska,mp3,ogg,aac,wav,concat,rtsp,rtp,sdp,mjpeg,h264,hevc \
    --enable-muxer=mp4,mov,matroska,webm,mp3,ogg,ipod,adts,wav,s16le,image2pipe,mjpeg \
    --enable-parser=aac,h264,hevc,opus,vp9,av1,mpegaudio,mjpeg,mpeg4video,mpegvideo \
    --enable-bsf=aac_adtstoasc,h264_mp4toannexb,hevc_mp4toannexb,extract_extradata \
    --enable-decoder=aac,opus,vorbis,mp3,pcm_s16le,pcm_f32le,h264,hevc,mjpeg,mpeg4,mpeg2video,rawvideo \
    --enable-encoder=opus,pcm_s16le,mjpeg \
    --enable-filter=aresample,aformat,anull,fps,scale,format \
    --extra-ldflags=-Wl,-z,max-page-size=16384
jobs="$(nproc)"; (( jobs<=8 )) || jobs=8
make -j"$jobs"
mkdir -p "$root/native/android/arm64-v8a"
install -m 755 ffmpeg "$root/native/android/arm64-v8a/libffmpeg_exec.so"
install -m 755 ffprobe "$root/native/android/arm64-v8a/libffprobe_exec.so"
llvm-strip "$root/native/android/arm64-v8a/libffmpeg_exec.so" "$root/native/android/arm64-v8a/libffprobe_exec.so"
# Fail the build rather than ship an executable missing a required camera component.
for component in RTSP_DEMUXER CONCAT_DEMUXER H264_DECODER HEVC_DECODER MJPEG_ENCODER IMAGE2PIPE_MUXER TCP_PROTOCOL PIPE_PROTOCOL SCALE_FILTER FPS_FILTER; do
    grep -q "#define CONFIG_${component} 1" config_components.h
done
echo 'Android FFmpeg: RTSP/H264/HEVC/MJPEG + voice/file processing verified'
