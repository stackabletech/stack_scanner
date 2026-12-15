# stack_scanner

Here's the action to scan a single image: [scan_single_image.yml](https://github.com/stackabletech/stack_scanner/actions/workflows/scan_single_image.yml)

A daily scan of all our images runs on one of our servers. Search for "stack scanner" in Nuclino for more information.

## Configuration

The images are scanned in parallel. These environment variables change how:

- `STACK_SCANNER_WORKERS`: the number of images scanned at the same time, 4 by default. Every scan ends in an import into SecObserve, so raising it also raises the load on SecObserve.
- `STACK_SCANNER_SBOM_CACHE`: the directory the verified SBOMs of stable release images are cached in, `~/.cache/stack_scanner/sboms` by default. Their tags are immutable in Harbor, so a cached SBOM never goes stale. An empty value disables the cache. `scan-latest` removes the SBOMs of the releases it does not scan anymore.

The run fails if SecObserve is not reachable when it starts, or if any scan or upload failed.
