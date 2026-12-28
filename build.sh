#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/Payload/PhotosReview.app"
mkdir -p "$app"
cp Info.plist "$app/Info.plist"
plutil -lint "$app/Info.plist"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos swiftc -parse-as-library -swift-version 5 \
  -target arm64-apple-ios17.0 -sdk "$sdk" -O \
  PhotosReview.swift -o "$app/PhotosReview"
ditto -c -k --keepParent "$stage/Payload" "$PWD/PhotosReview.ipa"
unzip -t PhotosReview.ipa
