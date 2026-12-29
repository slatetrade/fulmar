#!/usr/bin/env bash
set -euo pipefail

program="${1:?expected nginx or nghttp2}"
out="${2:?expected output directory}"
work="${RUNNER_TEMP:?}/sockets-native-${program}"
mkdir -p "$work" "$out/bin" "$out/provenance"
out="$(cd "$out" && pwd)"

case "$program" in
  nginx)
    archive=nginx-1.31.11.tar.gz
    url="https://nginx.org/download/${archive}"
    sha=70a9423c0adb82c6092ce2aed7b724c0fb5a50ca15749b1be36f5d76eb19915e
    ;;
  nghttp2)
    archive=nghttp2-1.72.0.tar.xz
    url="https://github.com/nghttp2/nghttp2/releases/download/v1.72.0/${archive}"
    sha=19c0d906518f5bdd83d15a682380c5feada51af719ba80060d0d8b770ee7ef6e
    ;;
  *) echo "unknown native program: $program" >&2; exit 2 ;;
esac

curl -fsSL --retry 3 "$url" -o "$work/$archive"
printf '%s  %s\n' "$sha" "$work/$archive" | sha256sum -c -
tar -xf "$work/$archive" -C "$work"
printf '%s\n%s\n' "$url" "$sha" > "$out/provenance/source.txt"
openssl version -a > "$out/provenance/openssl.txt"
cc --version > "$out/provenance/cc.txt"
if [ "$program" = nginx ]; then
  cd "$work/nginx-1.31.11"
  ./configure --prefix="$work/prefix" --with-http_ssl_module --with-http_v2_module \
    --with-cc-opt='-O3 -g' > "$out/provenance/configure.log" 2>&1
  make -j2 > "$out/provenance/build.log" 2>&1
  cp objs/nginx "$out/bin/nginx"
  "$out/bin/nginx" -V > "$out/provenance/version.txt" 2>&1
  ldd "$out/bin/nginx" > "$out/provenance/ldd-nginx.txt"
else
  cd "$work/nghttp2-1.72.0"
  CXX=g++-14 ./configure --prefix="$work/prefix" --enable-app --disable-shared --enable-static \
    --without-jemalloc --disable-examples > "$out/provenance/configure.log" 2>&1
  make -j2 > "$out/provenance/build.log" 2>&1
  make install > "$out/provenance/install.log" 2>&1
  cp "$work/prefix/bin/h2load" "$work/prefix/bin/nghttpd" "$out/bin/"
  "$out/bin/h2load" --version > "$out/provenance/version.txt"
  "$out/bin/nghttpd" --version >> "$out/provenance/version.txt"
  ldd "$out/bin/h2load" > "$out/provenance/ldd-h2load.txt"
  ldd "$out/bin/nghttpd" > "$out/provenance/ldd-nghttpd.txt"
fi
sha256sum "$out"/bin/* > "$out/provenance/binaries.sha256"
