#!/usr/bin/env bash
# release.sh - BugTraceX: GitHub repo banao (agar nahi hai), code push karo, release banao (APK attach).
# Termux me, project root se:   bash release.sh                 (khud assembleRelease chalata hai)
#                               bash release.sh /path/to/app.apk (taiyar APK use karo)
# Pehle ek baar: pkg install git gh   &&   gh auth login
set -euo pipefail

REPO="${REPO:-BugTraceX}"
NOTES_FILE="RELEASE_NOTES.md"

die() { echo "ERROR: $*" >&2; exit 1; }

command -v git >/dev/null || die "git nahi hai:  pkg install git"
command -v gh  >/dev/null || die "gh nahi hai:  pkg install gh   phir:  gh auth login"
gh auth status >/dev/null 2>&1 || die "GitHub login nahi hai:  gh auth login"
[ -f app/build.gradle.kts ] || die "BugTraceX project root me chalao (jahan app/ folder hai)"
[ -f "$NOTES_FILE" ] || die "$NOTES_FILE nahi mili (patch_bugtracex.py ye banati hai)"

OWNER="$(gh api user --jq .login)"
VER="$(grep -oE 'versionName = "[^"]+"' app/build.gradle.kts | head -1 | cut -d'"' -f2)"
CODE="$(grep -oE 'versionCode = [0-9]+' app/build.gradle.kts | head -1 | grep -oE '[0-9]+')"
[ -n "$VER" ] && [ -n "$CODE" ] || die "versionName / versionCode gradle me nahi mile"
TAG="v$VER"
echo ">> $OWNER/$REPO  |  version $VER (code $CODE)  |  tag $TAG"

# ---- APK
APK="${1:-}"
if [ -z "$APK" ]; then
  echo ">> release APK build ho raha hai..."
  ./gradlew assembleRelease
  APK="$(ls -t app/build/outputs/apk/release/*.apk 2>/dev/null | head -1 || true)"
fi
[ -n "$APK" ] && [ -f "$APK" ] || die "APK nahi mila"
echo ">> APK: $APK"

# versionCode match (updater higher versionCode maangta hai); aapt ho tabhi check hota hai
if command -v aapt >/dev/null 2>&1; then
  BADGE="$(aapt dump badging "$APK" 2>/dev/null | head -1 || true)"
  echo "$BADGE" | grep -q "versionCode='$CODE'" || die "APK ka versionCode $CODE se match nahi karta: $BADGE"
fi

# ---- git + repo
gh auth setup-git >/dev/null 2>&1 || true
[ -d .git ] || git init -b main
git config user.name  >/dev/null 2>&1 || git config user.name  "$OWNER"
git config user.email >/dev/null 2>&1 || git config user.email "$OWNER@users.noreply.github.com"
git add -A
git commit -m "BugTraceX $VER" || echo "(commit karne ko kuch naya nahi)"

if gh repo view "$OWNER/$REPO" >/dev/null 2>&1; then
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$OWNER/$REPO.git"
  git push -u origin HEAD
else
  # PUBLIC repo: updater bina login ke GitHub API padhta hai, private par 404 aata hai
  gh repo create "$OWNER/$REPO" --public --source=. --remote=origin --push \
    --description "BugTraceX - network recon toolkit for Android"
fi

# ---- release
if gh release view "$TAG" --repo "$OWNER/$REPO" >/dev/null 2>&1; then
  die "release $TAG pehle se hai. versionName/versionCode badhao (updater tabhi naya maanta hai) aur dobara chalao"
fi
SHA="$(sha256sum "$APK" | cut -d' ' -f1)"
NOTES_TMP="$(mktemp)"
{ cat "$NOTES_FILE"; printf '\n\nSHA256: %s\n' "$SHA"; } > "$NOTES_TMP"   # app ye line verify karti hai aur dialog me chhupa deti hai

gh release create "$TAG" "$APK" --repo "$OWNER/$REPO" \
  --title "BugTraceX $VER" --notes-file "$NOTES_TMP" --latest
rm -f "$NOTES_TMP"

echo
echo "Done: https://github.com/$OWNER/$REPO/releases/tag/$TAG"
echo "Test: purana build install karke app kholo -> update dialog aana chahiye."
