#!/bin/sh
# Builds the C known-answer-vector harness from functions extracted (read-only)
# out of the reference pcloudcc tree, runs it and writes vectors.txt.
# Line ranges were checked against the reference at the time of writing.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
REF=${REF:-/path/to/console-client/pCloudCC/lib/pclsync}
mkdir -p "$here/gen"
sed -n '36,69p' "$REF/pcrypto.h" > "$here/gen/pcrypto_types.h"
sed -n '35,133p;167,356p;438,590p;721,729p' "$REF/pcrypto.c" > "$here/gen/pcrypto_extract.c"
sed -n '85,191p;242,249p;1720,1754p' "$REF/pfscrypto.c" > "$here/gen/pfscrypto_extract.c"
sed -n '79,104p;193,329p' "$REF/plibs.c" > "$here/gen/plibs_extract.c"
nice -n 19 cc -O0 -g -std=gnu99 -fno-strict-aliasing -Wall -Wno-deprecated-declarations \
  -Wno-unused-function -I"$here" -I"$here/gen" -o "$here/gen/cvectors" "$here/harness.c" -lcrypto
"$here/gen/cvectors" > "$here/vectors.txt"
echo "wrote $here/vectors.txt ($(wc -l < "$here/vectors.txt") lines)"
