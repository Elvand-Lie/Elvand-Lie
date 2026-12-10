# NASA PSG Cluster Manager — Unauthenticated Path Traversal to RCE

- **Program:** NASA VDP (Bugcrowd)
- **Target:** NASA Planetary Spectrum Generator (PSG) official Docker images (`nasapsg/psg-amd`, `nasapsg/psg`)
- **Component:** `/var/www/html/cluster.php`
- **Severity:** P1 (Critical)
- **Status:** Fixed and disclosed (October 2026)
- **Recognition:** [NASA VDP Letter of Recognition (PDF)](./nasa-vdp-letter-of-recognition.pdf)

## Overview

While looking at the official NASA PSG Docker image locally, I found an unauthenticated path traversal in the Cluster Manager upload handler (`/var/www/html/cluster.php`).

The upload handler ran before authentication and concatenated a user-controlled filename directly onto `results/`. Apache blocked web access to `/var/www/html/results/`, but traversing one directory up wrote a `.php` file into `/var/www/html/`, where Apache/PHP-FPM executed it as `apache`.

This was my first validated P1. Looking back, it was a pretty standard bug—just auth ordering and missing path validation lining up in the same handler.

## Root Cause

In `cluster.php`, lines 141–164 handled multipart uploads before `session_start()` (line 167) and before the Cluster Manager password check (lines 486–515):

```php
if (!empty($_FILES)) {
  $filePath = "results/";
  if (!file_exists($filePath)) { /* mkdir omitted */ }
  $fileName = isset($_REQUEST["name"]) ? $_REQUEST["name"] : $_FILES["file"]["name"];
  $filePath = $filePath . $fileName;
  // uploaded bytes copied to "{$filePath}.part"
  rename("{$filePath}.part", $filePath);
  verbose(1, "Upload OK");
}
session_start();
```

1. `verbose()` exits immediately after handling the upload, so requests never reached session or password checks.
2. `$_REQUEST["name"]` was appended to `results/` without stripping traversal sequences or checking the resolved path, allowing writes to `/var/www/html/`.

Both the AMD64 image (`nasapsg/psg-amd@sha256:3e39aa6441e2bfb81a6de667e74c8acb200c0682d50fbc1e3d05c2f283446c6a`) and the ARM64 image (`nasapsg/psg`) shipped the exact same `cluster.php`.

## Testing Notes

- Tested locally only against the public Docker images using `--network none` and container loopback (`docker exec`). No NASA-hosted system (`psg.gsfc.nasa.gov`) was touched.
- Proof was limited to uploading a randomly named PHP file that ran `cat /etc/hostname`, then deleting the container.
- Triage initially hit AMD64 emulation errors on an ARM64 host; checking NASA's official ARM64 image showed `cluster.php` was byte-for-byte identical, so I sent an ARM64-native validator and Bugcrowd reproduced it shortly after.
- Default personal PSG Docker setup binds to `localhost`; impact applies to deployments where the HTTP interface is exposed on a network. No container escape or host compromise is claimed.

## Fix / Notes

NASA patched the issue in October 2026. For handlers like this:

- Authenticate and authorize before touching `$_FILES`.
- Generate filenames server-side and reject path separators / traversal sequences.
- Canonicalize the destination path and check it stays inside the upload directory.
- Store uploads outside `/var/www/html` and disable PHP execution in upload directories.

## Timeline

- **2026-07-16:** Reported via NASA VDP (Bugcrowd).
- **2026-07-17:** Delivered ARM64-native validator; triaged as P1.
- **2026-10-02:** Resolved.
- **2026-10-08:** Requested limited disclosure.
- **2026-10-14:** Disclosure approved/published; received [NASA VDP Letter of Recognition](./nasa-vdp-letter-of-recognition.pdf).
