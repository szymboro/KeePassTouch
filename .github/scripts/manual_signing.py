"""Adds manual App Store signing settings to the targets of the xtool-generated Xcode project.

Usage: TEAM_ID=XXXXXXXXXX python3 manual_signing.py path/to/project.pbxproj
"""
import os
import re
import sys

PROFILES = {
    "dev.szymonb.keepasstouch": "KeePassTouch AppStore",
    "dev.szymonb.keepasstouch.KeePassTouchAutoFill": "KeePassTouch AutoFill AppStore",
}

path = sys.argv[1]
team = os.environ["TEAM_ID"]
text = open(path).read()
count = 0


def add(match):
    global count
    indent, bundle_id = match.group(1), match.group(2)
    if bundle_id not in PROFILES:
        return match.group(0)
    count += 1
    return match.group(0) + "".join(
        f"\n{indent}{line}"
        for line in (
            "CODE_SIGN_STYLE = Manual;",
            '"CODE_SIGN_IDENTITY[sdk=iphoneos*]" = "Apple Distribution";',
            f"DEVELOPMENT_TEAM = {team};",
            f'PROVISIONING_PROFILE_SPECIFIER = "{PROFILES[bundle_id]}";',
        )
    )


text = re.sub(r"^([ \t]*)PRODUCT_BUNDLE_IDENTIFIER = ([\w.-]+);", add, text, flags=re.M)
# Two targets x Debug/Release.
if count != 4:
    sys.exit(f"expected 4 build configurations to sign, found {count}")
open(path, "w").write(text)
print(f"manual signing added to {count} build configurations")
