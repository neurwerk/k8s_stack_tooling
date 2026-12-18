#!/usr/bin/env bash
# Publish only the verified distributions and never replace an existing asset.
set -euo pipefail

case "$RELEASE_TAG" in
  stack-setup-v*) stem="openbao_stack_setup-${RELEASE_TAG#stack-setup-v}" ;;
  v*) stem="k8s_stack_tooling-${RELEASE_TAG#v}" ;;
  *) exit 1 ;;
esac
dist="$RUNNER_TEMP/python-dist"
existing="$(mktemp -d "$RUNNER_TEMP/python-release-existing.XXXXXX")"
gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" \
  --json assets > "$existing/assets.json"
for name in "$stem-py3-none-any.whl" "$stem.tar.gz" SHA256SUMS; do
  count="$(jq --arg name "$name" '[.assets[] | select(.name == $name)] | length' \
    "$existing/assets.json")"
  if [[ "$count" == 1 ]]; then
    gh release download "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" \
      --pattern "$name" --dir "$existing"
    if ! cmp --silent "$dist/$name" "$existing/$name"; then
      printf 'Existing release asset differs; refusing replacement: %s\n' "$name" >&2
      exit 1
    fi
    printf 'Reusing identical release asset: %s\n' "$name"
  elif [[ "$count" == 0 ]]; then
    gh release upload "$RELEASE_TAG" "$dist/$name" --repo "$GITHUB_REPOSITORY"
  else
    printf 'Duplicate release asset name: %s\n' "$name" >&2
    exit 1
  fi
done
