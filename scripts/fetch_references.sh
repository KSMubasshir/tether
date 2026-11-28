#!/usr/bin/env bash
# Re-download the NLIP standards and shallow-clone the nlip-project repos used as references.
# Both target directories are git-ignored; treat their contents as third-party, read-only material.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p references/specs third_party/nlip

for f in ECMA-430 ECMA-431 ECMA-432 ECMA-433 ECMA-434 ECMA_TR-113; do
  out="references/specs/$f.pdf"
  [ -s "$out" ] || curl -sSfL -o "$out" "https://ecma-international.org/wp-content/uploads/${f}_1st_edition_december_2025.pdf"
  if command -v pdftotext >/dev/null; then pdftotext -layout "$out" "references/specs/$f.txt" 2>/dev/null || true; fi
  echo "spec: $out"
done

for r in nlip_sdk nlip_server nlip_client nlip_spec security_guidelines nlip-iam nlip_agents nlip_soln nlip_swarm examples; do
  dir="third_party/nlip/$r"
  if [ -d "$dir/.git" ]; then git -C "$dir" pull -q --ff-only; else git clone -q --depth 1 "https://github.com/nlip-project/$r.git" "$dir"; fi
  echo "repo: $dir @ $(git -C "$dir" rev-parse --short HEAD)"
done
