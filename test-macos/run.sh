#!/bin/bash
# Reproduces the clonefile() races on macOS with the real clonefile()/fclonefileat(), for libzip main and for the proposed change.
# The archive lives in a directory owned by the unprivileged runner user ("attacker") and is updated by a root process.
set -u
R=$GITHUB_WORKSPACE
H=$R/test-macos
B=$RUNNER_TEMP/b
OUT=$H/results.txt
# This repository has three commits: HEAD~2 = tree of nih-at/libzip main at d462413c, HEAD~1 = tree of the proposed change, HEAD = this test.
MAIN_SHA=$(git -C "$R" rev-parse HEAD~2)
PATCHED_SHA=$(git -C "$R" rev-parse HEAD~1)
mkdir -p "$B"
: > "$OUT"

echo "== trees (main: 32a4dc07... = d462413c; patched: 4cb8c79f... = c4861726)" | tee -a "$OUT"
echo "main    $(git -C "$R" rev-parse HEAD~2^{tree})" | tee -a "$OUT"
echo "patched $(git -C "$R" rev-parse HEAD~1^{tree})" | tee -a "$OUT"
echo "== system" | tee -a "$OUT"
sw_vers | tee -a "$OUT"
uname -m | tee -a "$OUT"
id | tee -a "$OUT"
diskutil info / | grep -E "File System Personality" | tee -a "$OUT"
echo "== man 2 clonefile (ownership, history)" | tee -a "$OUT"
man 2 clonefile 2>/dev/null | col -b | grep -E -A4 "ownership information|^HISTORY" | tee -a "$OUT"

git -C "$R" worktree add -f "$B/src-main" "$MAIN_SHA" >/dev/null 2>&1
git -C "$R" worktree add -f "$B/src-patched" "$PATCHED_SHA" >/dev/null 2>&1

build() {
    local v=$1
    cmake -S "$B/src-$v" -B "$B/build-$v" -DBUILD_DOC=OFF -DBUILD_EXAMPLES=OFF -DBUILD_TOOLS=OFF -DBUILD_REGRESS=OFF -DCMAKE_BUILD_TYPE=Debug > "$B/cmake-$v.log" 2>&1 || { echo "cmake failed: $v" | tee -a "$OUT"; return 1; }
    cmake --build "$B/build-$v" -j4 --target zip > "$B/build-$v.log" 2>&1 || { echo "build failed: $v" | tee -a "$OUT"; tail -20 "$B/build-$v.log"; return 1; }
    grep -i "warning" "$B/build-$v.log" | grep -E "stdio_named|compat\.h" | tee -a "$OUT"
    cc -Wall -I"$B/src-$v/lib" -I"$B/build-$v" -I"$B/build-$v/lib" -o "$B/build-$v/add_entry" "$H/add_entry.c" -L"$B/build-$v/lib" -lzip -Wl,-rpath,"$B/build-$v/lib" || return 1
    echo "$v: $(grep -E 'define HAVE_CLONEFILE' "$B/build-$v/config.h")" | tee -a "$OUT"
}

for v in main patched; do build "$v" || exit 1; done
cc -Wall -dynamiclib -o "$B/interpose.dylib" "$H/interpose.c" || exit 1

# variant name runs-as(user|root) attack('' symlink hardlink swap)
scenario() {
    local v=$1 n=$2 as=$3 att=$4
    local d=$B/run/$v/$n
    sudo rm -rf "$d"; mkdir -p "$d"
    # victim: a root-owned file the attacker can't read or write
    printf 'ORIGINAL VICTIM CONTENT\n' > "$d/victim.txt"; sudo chown root "$d/victim.txt"; sudo chmod 0600 "$d/victim.txt"
    # secret: a root-only file
    python3 -c "print('ROOT-ONLY-SECRET ' * 400)" > "$d/secret.txt"; sudo chown root "$d/secret.txt"; sudo chmod 0600 "$d/secret.txt"
    # the archive belongs to the runner user, in a directory owned by the runner user, who chose mode 0666 for it
    python3 -c "import zipfile; z=zipfile.ZipFile('$d/a.zip','w'); z.writestr('old.txt','x'*1000); z.close()"
    chmod 0666 "$d/a.zip"
    # a file of the attacker's own, mode 0666
    printf 'mine\n' > "$d/mine.txt"; chmod 0666 "$d/mine.txt"
    local a="" s="" g="" b="" p="" o=""
    case "$att" in
        symlink) a="symlink:$d/victim.txt";;
        hardlink) a="hardlink:$d/victim.txt";;
        swap) s="$d/secret.txt";;
        swap-twice) s="$d/secret.txt"; g="$d/mine.txt";;
        symlink-before-open) b="symlink:$d/victim.txt";;
        hardlink-before-open) b="hardlink:$d/victim.txt";;
        plant) p="$d/planted.txt";;
        # legitimate cases: a second hard link to the archive, the archive removed or moved after zip_open()
        second-link) ln "$d/a.zip" "$d/other.zip";;
        unlink) o=unlink;;
        rename) o=rename;;
    esac
    local res
    if [ "$as" = root ]; then
        res=$(cd "$d" && sudo env DYLD_INSERT_LIBRARIES="$B/interpose.dylib" CLONE_LOG="$d/clone.log" ATTACK="$a" SWAP_ARCHIVE="$s" SWAP_AGAIN="$g" SWAP_BEFORE_OPEN="$b" PLANT="$p" AFTER_OPEN="$o" "$B/build-$v/add_entry" a.zip 2>&1)
    else
        res=$(cd "$d" && env DYLD_INSERT_LIBRARIES="$B/interpose.dylib" CLONE_LOG="$d/clone.log" ATTACK="$a" SWAP_ARCHIVE="$s" SWAP_AGAIN="$g" SWAP_BEFORE_OPEN="$b" PLANT="$p" AFTER_OPEN="$o" "$B/build-$v/add_entry" a.zip 2>&1)
    fi
    local victim vmode kind owner mode ino entries clone path leak readable
    victim=$(sudo head -c 23 "$d/victim.txt" | LC_ALL=C tr -c '[:print:]' '.')
    vmode=$(stat -f %Lp "$d/victim.txt")
    if [ -L "$d/a.zip" ]; then kind="symlink"; else kind="file"; fi
    owner=$(stat -f %Su "$d/a.zip"); mode=$(stat -f %Lp "$d/a.zip"); ino=$(stat -f %i "$d/a.zip")
    entries=$(sudo python3 -c "import zipfile; print(','.join(zipfile.ZipFile('$d/a.zip').namelist()))" 2>&1 | tail -1 | cut -c1-30)
    clone=$(grep -E '^(clonefile|fclonefileat) ' "$d/clone.log" 2>/dev/null | head -1)
    if [ -n "$clone" ] && echo "$clone" | grep -q "inode=$ino "; then path="clone"; else path="copy"; fi
    if sudo grep -q "ROOT-ONLY-SECRET" "$d/a.zip" 2>/dev/null; then leak="YES"; else leak="no"; fi
    # can the unprivileged user (who runs this script) read the result?
    if head -c 1 "$d/a.zip" >/dev/null 2>&1; then readable="yes"; else readable="no"; fi
    printf '%-7s | %-24s | %-4s | %-13s | victim: %-23s mode %s | a.zip: %-7s %-6s mode %s, user can read: %-3s | %-5s | secret in a.zip: %-3s | entries: %s\n' \
        "$v" "$n" "$as" "$res" "$victim" "$vmode" "$kind" "$owner" "$mode" "$readable" "$path" "$leak" "$entries" | tee -a "$OUT"
    if [ -e "$d/planted.txt" ]; then echo "        planted.txt exists: $(stat -f '%Su %Lp %z bytes' "$d/planted.txt")" | tee -a "$OUT"; fi
    for f in other.zip moved.zip; do
        if [ -e "$d/$f" ]; then echo "        $f: links $(stat -f %l "$d/$f"), entries $(python3 -c "import zipfile; print(','.join(zipfile.ZipFile('$d/$f').namelist()))" 2>&1 | tail -1)" | tee -a "$OUT"; fi
    done
    grep -E "^(swapped-before-open|planted) " "$d/clone.log" 2>/dev/null | sed 's/^/        /' | tee -a "$OUT"
}

t=$B/lntest; mkdir -p "$t"; printf 'x\n' > "$t/rootfile"; sudo chown root "$t/rootfile"; sudo chmod 0600 "$t/rootfile"
if ln "$t/rootfile" "$t/link" 2>/dev/null; then r=yes; else r=no; fi
echo "== can the unprivileged user hard-link a root-owned 0600 file in its directory? $r" | tee -a "$OUT"

echo "== scenarios" | tee -a "$OUT"
echo "variant | scenario | runs as | result | victim.txt (root, 0600) | a.zip after zip_close | code path | secret in a.zip | entries" | tee -a "$OUT"
for v in main patched; do
    scenario "$v" clone-replaced-symlink  root symlink
    scenario "$v" clone-replaced-hardlink root hardlink
    scenario "$v" archive-replaced-symlink root swap
    scenario "$v" archive-replaced-twice  root swap-twice
    scenario "$v" no-attack-root          root ""
    scenario "$v" no-attack-user          user ""
    scenario "$v" symlink-before-open     root symlink-before-open
    scenario "$v" hardlink-before-open    root hardlink-before-open
    scenario "$v" dangling-symlink-planted root plant
    scenario "$v" second-hard-link        user second-link
    scenario "$v" unlinked-after-open     user unlink
    scenario "$v" renamed-after-open      user rename
done

echo "== full test suite of the proposed change (-DREQUIRE_ALL_TESTS=ON, as in libzip CI)" | tee -a "$OUT"
cmake -S "$B/src-patched" -B "$B/full" -DREQUIRE_ALL_TESTS=ON > "$B/cmake-full.log" 2>&1 || { echo "cmake failed" | tee -a "$OUT"; tail -30 "$B/cmake-full.log"; exit 1; }
cmake --build "$B/full" -j4 > "$B/build-full.log" 2>&1 || { echo "build failed" | tee -a "$OUT"; tail -30 "$B/build-full.log"; exit 1; }
(cd "$B/full" && ctest --output-on-failure -j4) > "$B/ctest-full.log" 2>&1
grep -E "tests passed|tests failed|Not Run|\*\*\*Failed|\(Failed\)" "$B/ctest-full.log" | tee -a "$OUT"
echo "== clone-fs tests" | tee -a "$OUT"
grep -E "clone-fs" "$B/ctest-full.log" | tee -a "$OUT"
cp "$B"/*.log "$H/" 2>/dev/null
echo DONE | tee -a "$OUT"
