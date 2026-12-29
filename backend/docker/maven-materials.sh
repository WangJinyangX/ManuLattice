#!/bin/sh
# Transport only: Maven itself still runs its standard online package lifecycle.
set -eu
mode=$1
lock=$2
pom=$3
materials=$4
repo=$5
state=$6
receipt=$7
tab=$(printf '\t')

fail() { printf '%s\n' "$*" >&2; exit 1; }
sha256() { sha256sum "$1" | cut -d ' ' -f1; }
sha1() { sha1sum "$1" | cut -d ' ' -f1; }

# Each identity is a locked normal Central GAV archive, not a file path from a cache.
awk -F '\t' '
  NR==1 {
    if(NF!=2 || $1!="pom-sha256" || length($2)!=64 || $2~/[^a-f0-9]/) exit 1
    next
  }
  {
    n=split($1,p,"/");
    if(NF!=4 || n<4 || $1~/[^A-Za-z0-9_.\/-]/ ||
       $2!~/^[1-9][0-9]*$/ || length($3)!=40 || $3~/[^a-f0-9]/ ||
       length($4)!=64 || $4~/[^a-f0-9]/ || $1 in path || $4 in digest) exit 1
    for(i=1;i<=n;i++) if(p[i]=="" || p[i]=="." || p[i]=="..") exit 1
    if(p[n] != p[n-2] "-" p[n-1] ".jar") exit 1
    path[$1]=1;digest[$4]=1;count++
  }
  END { if(!count) exit 1 }
' "$lock" || fail "Invalid locked Maven public material paths or digests"
[ "$(sha256 "$pom")" = "$(head -n 1 "$lock" | cut -f2)" ] || fail "Maven material lock does not describe the current POM"
count=$(awk 'END {print NR-1}' "$lock")
verify() {
  [ -f "$1" ] && [ ! -L "$1" ] || fail "Missing regular locked Maven artifact: $1"
  [ "$(wc -c < "$1")" -eq "$2" ] && [ "$(sha1 "$1")" = "$3" ] && [ "$(sha256 "$1")" = "$4" ] || fail "Wrong locked Maven artifact bytes: $1"
}

case "$mode" in
  seed)
    [ -d "$materials" ] && [ ! -L "$materials" ] && [ -f "$materials/.gitignore" ] && [ ! -L "$materials/.gitignore" ] ||
      fail "Missing regular public-only Maven context marker"
    [ "$(tr -d '\r' < "$materials/.gitignore")" = "$(printf '*\n!.gitignore\n')" ] || fail "Unexpected public context marker"
    actual=$(find "$materials" -mindepth 1 -maxdepth 1 -print | wc -l)
    [ ! -e "$state" ] || fail "Material receipt state already exists"
    if [ "$actual" -eq 1 ]; then
      # A fresh checkout uses Maven's original official repositories.
      (set -C; printf '%s\n' official-direct > "$state")
      printf '%s\n' "No optional public Maven material context; use standard official Maven resolution"
      exit 0
    fi
    [ "$actual" -eq "$((count+1))" ] || fail "Missing or extra files in Maven public-only context"
    # First verify the entire flat exact archive set before copying any repository file.
    tail -n +2 "$lock" | while IFS="$tab" read -r path bytes hash1 hash256; do
      verify "$materials/$hash256.jar" "$bytes" "$hash1" "$hash256"
      unzip -tqq "$materials/$hash256.jar" || fail "Original Maven archive CRC error"
    done
    tail -n +2 "$lock" | while IFS="$tab" read -r path bytes hash1 hash256; do
      destination="$repo/$path"
      if [ -e "$destination" ] || [ -L "$destination" ]; then
        verify "$destination" "$bytes" "$hash1" "$hash256"
      else
        mkdir -p "$(dirname "$destination")"
        cp "$materials/$hash256.jar" "$destination"
        verify "$destination" "$bytes" "$hash1" "$hash256"
      fi
      # No synthesized _remote.repositories, metadata, settings or credentials.
    done
    (set -C; printf '%s\n' verified-public-context > "$state")
    printf 'Seeded %s independently verified official public Maven archives\n' "$count"
    ;;
  verify)
    [ -f "$state" ] && [ ! -L "$state" ] && [ ! -e "$receipt" ] || fail "Missing material state or existing receipt"
    acquired=$(cat "$state")
    case "$acquired" in verified-public-context|official-direct) ;; *) fail "Unknown Maven acquisition mode";; esac
    (set -C; printf 'lock-sha256\t%s\nmode\t%s\n' "$(sha256 "$lock")" "$acquired" > "$receipt")
    tail -n +2 "$lock" | while IFS="$tab" read -r path bytes hash1 hash256; do
      destination="$repo/$path"
      if [ -e "$destination" ] || [ -L "$destination" ]; then
        verify "$destination" "$bytes" "$hash1" "$hash256"
        printf '%s\tpresent\t%s\t%s\t%s\n' "$path" "$bytes" "$hash1" "$hash256"
      elif [ "$acquired" = official-direct ]; then
        # Direct Maven may select a smaller physical graph than this optional seed,
        # e.g. a skipped-specific plugin. Actual full scan/physical inventory remain mandatory.
        printf '%s\tabsent\n' "$path"
      else
        fail "Previously verified material absent after Maven: $path"
      fi
    done >> "$receipt"
    printf '%s\n' "Recorded exact Maven repository identities after standard package"
    ;;
  *) fail "Expected seed or verify";;
esac
