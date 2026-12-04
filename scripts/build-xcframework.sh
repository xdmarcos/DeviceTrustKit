#!/usr/bin/env bash
# Builds DeviceTrustKit.xcframework (device + simulator) with library evolution on,
# so the binary stays ABI-stable across Swift compiler versions, and prints its size.
#
# SwiftPM quirk: `xcodebuild archive` on a package product writes the .framework
# without its Modules/ folder, so consumers could not `import DeviceTrustKit`.
# We copy the generated .swiftmodule (with its .swiftinterface files) in ourselves.
set -euo pipefail
cd "$(dirname "$0")/.."

SCHEME=DeviceTrustKit
OUT=build/xcframework
rm -rf "$OUT" build/dd-archive-* && mkdir -p "$OUT"

ARGS=()
for PLATFORM in "iOS" "iOS Simulator"; do
  SLUG=$(echo "$PLATFORM" | tr ' ' '_')
  SDK=$([[ "$PLATFORM" == "iOS" ]] && echo iphoneos || echo iphonesimulator)
  DERIVED="build/dd-archive-$SLUG"

  xcodebuild archive -quiet \
    -scheme "$SCHEME" \
    -destination "generic/platform=$PLATFORM" \
    -archivePath "$OUT/$SLUG" \
    -derivedDataPath "$DERIVED" \
    SKIP_INSTALL=NO \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    CODE_SIGNING_ALLOWED=NO

  FW=$(find "$OUT/$SLUG.xcarchive" -name "$SCHEME.framework" -type d | head -1)
  MODULE=$(find "$DERIVED" -path "*Release-$SDK/$SCHEME.swiftmodule" -type d | head -1)
  if [[ -z "$FW" || -z "$MODULE" ]]; then
    echo "Missing framework or swiftmodule for $PLATFORM (is the product type .dynamic?)" >&2
    exit 1
  fi
  mkdir -p "$FW/Modules"
  cp -R "$MODULE" "$FW/Modules/"
  # Ship only the public interface, never the private/package ones.
  find "$FW/Modules" \( -name "*.private.swiftinterface" -o -name "*.package.swiftinterface" \) -delete
  ARGS+=(-framework "$FW")
done

xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT/$SCHEME.xcframework"
echo "Binary size per slice:"
find "$OUT/$SCHEME.xcframework" -name "$SCHEME" -type f -exec du -h {} \;
