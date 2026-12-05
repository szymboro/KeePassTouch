#!/usr/bin/env bash
# Renders App Store screenshots (1320x2868, iPhone 6.9") from raw/ into out/ using frame.html.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
enc() { python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$1"; }
shot() { # name raw headline subtitle
  local url="file://$PWD/frame.html?img=$(enc "raw/$2")&h=$(enc "$3")&s=$(enc "$4")"
  chromium-browser --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1320,2868 --screenshot="$PWD/out/$1.png" "$url" >/dev/null 2>&1
  magick "out/$1.png" -alpha off "out/$1.png"   # App Store rejects images with alpha
  echo "out/$1.png"
}
shot 1-vault     IMG_0785.PNG $'Your passwords.\n<em>Your file.</em>'          'No account. No tracking. Just KeePass.'
shot 2-autofill  IMG_0787.PNG $'Fill passwords\n<em>in any app</em>'           'AutoFill in Safari and your apps'
shot 3-faceid    IMG_0791.PNG $'Unlocks with\n<em>Face ID</em>'                'Your master key never leaves the device'
shot 4-totp      IMG_0796.PNG $'Built-in\n<em>2FA codes</em>'                  'One-time codes right next to your login'
shot 5-generator IMG_0797.PNG $'Strong passwords\n<em>in one tap</em>'         'Tune length and characters to any rule'
shot 6-sync      IMG_0794.PNG $'Sync with\n<em>Nextcloud</em>'    'Or any WebDAV server · Open source · MIT'
