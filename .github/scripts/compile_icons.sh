#!/usr/bin/env bash
# Compiles Resources/Assets.xcassets with actool (macOS only) and wires the result into the xtool
# project before `xtool dev generate-xcode-project`: App Store validation requires the app icon in a
# compiled asset catalog (Assets.car) plus CFBundleIconName (ITMS-90713, ITMS-90022), and xtool
# only copies plain files. Local xtool builds are unaffected: this edits the CI checkout only.
set -euo pipefail
out=Resources/Generated
mkdir -p "$out"
xcrun actool Resources/Assets.xcassets \
  --compile "$out" \
  --platform iphoneos \
  --minimum-deployment-target 17.0 \
  --target-device iphone \
  --app-icon AppIcon \
  --output-partial-info-plist "$out/partial.plist" \
  --output-format human-readable-text --notices --warnings
ls -la "$out"

# Ship Assets.car at the bundle root. actool's loose AppIcon60x60@2x/@3x PNGs are not added: the same
# files already come from Resources/Icons (a second copy would make Xcode fail with "Multiple commands
# produce"), and they satisfy the CFBundleIconFiles entries in actool's partial Info.plist.
[ -f "$out/Assets.car" ] || { echo "actool produced no Assets.car" >&2; exit 1; }
sed -i '' "s|^resources:$|resources:\\
  - $out/Assets.car|" xtool.yml
echo "--- xtool.yml"; cat xtool.yml

# Merge CFBundleIcons / CFBundleIconName from actool into the app's Info.plist (actool's values win).
python3 - "$out/partial.plist" Resources/Info.plist <<'PY'
import plistlib, sys
partial = plistlib.load(open(sys.argv[1], "rb"))
info = plistlib.load(open(sys.argv[2], "rb"))
info.pop("CFBundleIcons", None)
info.update(partial)
plistlib.dump(info, open(sys.argv[2], "wb"))
print("merged into Info.plist:", sorted(partial))
PY
