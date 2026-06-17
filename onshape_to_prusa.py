#!/usr/bin/env python3
"""
onshape_to_prusa.py  ·  Onshape → STL → PrusaSlicer G-code pipeline
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

HOW TO USE
  1. Fill in the CONFIGURATION section below.
  2. pip install requests
  3. python onshape_to_prusa.py

Each comment explains WHAT the line does AND WHY it must be there —
i.e., what would break if you removed or changed it.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

# ─────────────────────────────────────────────────────────────────────
# IMPORTS
# Every import loads a module we actively call later in the script.
# Removing any one of them causes a NameError the first time that
# module's name appears in the code.
# ─────────────────────────────────────────────────────────────────────

import base64
# WHY: The HMAC signature is raw binary bytes (32 bytes of SHA-256
# output).  HTTP headers must be plain ASCII text.  base64.b64encode()
# is the standard way to turn binary into printable ASCII so the
# signature can travel inside the Authorization header.  Without this
# import, the signature bytes would raise a TypeError when Python tries
# to concatenate them with the string "On {ACCESS_KEY}:HmacSHA256:...".

import hashlib
# WHY: hmac.new() requires a hash-function object, not a string.
# hashlib.sha256 is that object.  Onshape's API specification mandates
# SHA-256 specifically.  Without hashlib we have no way to supply the
# digest algorithm to hmac.new(), so that call would raise a TypeError.

import hmac
# WHY: Onshape uses HMAC (Hash-based Message Authentication Code) to
# verify that a request came from the holder of a valid secret key and
# that the request wasn't modified in transit.  Without this module we
# cannot produce a valid signature at all, and every API call returns
# HTTP 401 Unauthorized.

import platform
# WHY: PrusaSlicer installs to a different path on Windows, macOS, and
# Linux.  Without platform.system() we would have to hard-code one path,
# which would make the script fail on any other OS.  This lets us set
# a sensible default automatically.

import random
# WHY: Every signed Onshape request must include a unique nonce (a
# random string used once).  Onshape includes the nonce in signature
# verification, so if we reused the same nonce, an attacker who
# captured one request could replay it verbatim later.  Without random
# we cannot generate that unique value.

import shutil
# WHY: On Linux, PrusaSlicer is often installed as a bare command name
# ("prusa-slicer") on the system PATH rather than at a fixed path.
# shutil.which() checks whether a bare name resolves to a real binary.
# Without it we could only check whether a full absolute path exists,
# which would always fail for the Linux case.

import string
# WHY: Provides string.ascii_lowercase and string.digits — the
# character-set constants used to build the random nonce.  Without
# this we would have to hard-code the alphabet as a raw string literal,
# which is error-prone (easy to miss a character or add a duplicate).

import subprocess
# WHY: Python itself cannot run PrusaSlicer; it must launch it as a
# separate operating-system process.  subprocess.run() is the standard
# stdlib way to do that.  Without this module there is no mechanism to
# invoke an external binary from within Python.

import sys
# WHY: Two things require sys.  sys.exit(1) ends the program
# immediately with a non-zero exit code that signals failure to the
# shell (important for CI/CD pipelines or scripts that call this one).
# sys.stderr lets us print PrusaSlicer's error output to the error
# stream, keeping it separate from normal output.  Without sys we lose
# both of those capabilities.

from datetime import datetime, timezone
# WHY: Onshape requires an RFC-2822-formatted date string in every
# request (e.g. "Thu, 01 Jan 2026 00:00:00 GMT").  `datetime` produces
# the timestamp; `timezone` is imported alongside it because using
# `timezone.utc` (an explicit timezone) guarantees the timestamp is
# always in UTC.  Without the explicit UTC timezone we would get a
# "naive" local-time datetime — if your machine is in UTC-6 and you
# format it as GMT, the timestamp would be 6 hours wrong, causing
# Onshape to reject the request as expired or invalid.

from pathlib import Path
# WHY: Path is a modern, cross-platform file-path object that handles
# forward-slash vs back-slash differences between OSes automatically.
# Path("model.stl").resolve() always returns an absolute path.
# Path(...).stat().st_size reads the file size without extra imports.
# Path(...).is_file() checks existence cleanly.  Without Path we would
# need the older os.path module, which is more verbose and more error-
# prone when mixing strings from different OSes.

import requests
# WHY: This is the only third-party import (pip install requests).
# Python's built-in urllib can make HTTP requests, but it requires
# ~50 lines of boilerplate to handle redirects, streaming responses,
# and response status codes — all things requests does in one or two
# lines.  Without requests, writing the Onshape HTTP calls would be
# significantly more complex and fragile.


# ─────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────

ACCESS_KEY = "YOUR_ACCESS_KEY_HERE"
# WHY: Every Onshape API request must prove who is making it.
# ACCESS_KEY is the public half of your API key pair — Onshape uses it
# to look up which account is trying to make the call.  Without it the
# Authorization header cannot be formed and every request returns 401.
# Get one at https://dev-portal.onshape.com/keys

SECRET_KEY = "YOUR_SECRET_KEY_HERE"
# WHY: SECRET_KEY is the private half that you never share.  It is the
# key used to compute the HMAC signature.  Without it we cannot produce
# a signature that Onshape can verify.  Onshape re-computes the
# signature server-side using the secret it has on file; if they don't
# match the request is rejected.  Keep this out of version control.

DOCUMENT_ID  = "YOUR_DOCUMENT_ID"
# WHY: Onshape organises all models inside "documents" (like Google
# Drive files).  DOCUMENT_ID tells the API which document we want.
# Without it the REST URL is incomplete and Onshape returns 404.
# Copy it from the /documents/{here}/w/... segment of the browser URL.

WORKSPACE_ID = "YOUR_WORKSPACE_ID"
# WHY: A document can have multiple workspaces (branches).  WORKSPACE_ID
# points to the main/working branch you want to export from.  Exporting
# from the wrong workspace could give an outdated version of the model.
# It is the /w/{here}/e/... segment of the browser URL.

ELEMENT_ID = "YOUR_ELEMENT_ID"
# WHY: A document can contain many elements (Part Studios, Assemblies,
# Drawings).  ELEMENT_ID identifies the exact Part Studio tab we want
# to pull the geometry from.  Without it the API would not know which
# element's parts to list or which mesh to export.
# It is the /e/{here} segment of the browser URL.

PART_INDEX = 0
# WHY: A Part Studio can contain several solid bodies.  The API returns
# them as a list.  We need a rule for which one to export.  Index 0
# means "the first part".  Without this variable we would have to
# hard-code the index in multiple places, making it easy to miss one
# if we ever change it.

OUTPUT_STL   = Path("model.stl")
# WHY: We need a concrete file path to write the downloaded binary STL
# data to, and to later hand to PrusaSlicer as its input.  Using a
# Path object (instead of a plain string) lets us call .resolve(),
# .stat().st_size, etc. without additional imports.

OUTPUT_GCODE = Path("model.gcode")
# WHY: PrusaSlicer's --output flag needs a destination path.  Defining
# it here keeps configuration in one place — if the user wants the
# G-code saved elsewhere they change one line, not two.

_os = platform.system()
# WHY: platform.system() returns a string ("Windows", "Darwin",
# "Linux").  We call it once and store the result so we can reference
# _os in three if/elif/else branches below without calling it three
# times (redundant work) or worrying about the value changing mid-run.

if _os == "Windows":
    # WHY this branch: Windows installs PrusaSlicer in Program Files.
    # We use the *-console.exe* variant specifically — the regular
    # prusa-slicer.exe opens a GUI window even when run from the
    # command line, which blocks the script until a human closes it.
    # The console build runs silently in the background.
    PRUSA_EXE = Path(r"C:\Program Files\Prusa3D\PrusaSlicer\prusa-slicer-console.exe")

elif _os == "Darwin":
    # WHY this branch: macOS distributes PrusaSlicer as an .app bundle
    # (a directory that looks like a file to the user).  The actual
    # runnable binary lives deep inside the bundle.  Without this full
    # path, subprocess wouldn't know where to find the binary.
    PRUSA_EXE = Path("/Applications/PrusaSlicer.app/Contents/MacOS/PrusaSlicer")

else:
    # WHY this branch: On Linux, PrusaSlicer is typically installed by
    # a package manager or the AppImage and placed on the system PATH,
    # so just the bare name is enough.  shutil.which() (used later)
    # resolves the bare name to its full path on PATH.
    PRUSA_EXE = Path("prusa-slicer")

PRINTER_PROFILE  = "Original Prusa i3 MK3S & MK3S+"
# WHY: PrusaSlicer's --printer flag selects the hardware definition
# (bed size, nozzle diameter, firmware flavour).  Without a matching
# printer profile the slicer either aborts or produces G-code tuned
# for the wrong machine, which can damage a printer or produce a failed
# print.  This string must exactly match a profile name in PrusaSlicer.

FILAMENT_PROFILE = "Generic PLA"
# WHY: The filament profile sets temperatures, retraction distance, and
# cooling.  Without it the slicer uses defaults that may not suit the
# material in the printer, causing under-extrusion, stringing, or poor
# adhesion.  Must exactly match a profile name in PrusaSlicer.

PRINT_PROFILE    = "0.20mm QUALITY MK3S"
# WHY: The print profile controls layer height, speed, infill, and
# supports.  Without it the slicer would not know how thick to make
# each layer.  0.20 mm is a common all-purpose quality setting.
# Must exactly match a profile name in PrusaSlicer.

ONSHAPE_BASE = "https://cad.onshape.com"
# WHY: Every REST URL is formed as ONSHAPE_BASE + path.  Storing it
# once means that if Onshape ever changes their hostname we fix it in
# one place.  Without this constant we would repeat the full URL string
# in every API call, violating the DRY principle (Don't Repeat Yourself)
# and making maintenance harder.

UNITS           = "millimeter"
# WHY: Onshape can export STL coordinates in different units.  The
# value "millimeter" ensures the coordinates in the STL file match
# what PrusaSlicer expects.  If we used "inch" the model would import
# into PrusaSlicer at 25.4× the correct size.

ANGLE_TOLERANCE = "0.1090830782496456"
# WHY: This is the maximum angle (in radians, ~6°) between adjacent
# triangle normals on a curved surface.  It controls how many triangles
# are used to approximate a curve.  A larger value → fewer triangles →
# faceted (blocky) cylinders.  The value shown is Onshape's own
# recommended default for quality printing.

CHORD_TOLERANCE = "0.001"
# WHY: This is the maximum allowed gap (in mm) between the true curved
# surface and the flat triangle that approximates it.  0.001 mm is very
# fine — the human eye cannot see 1-micron deviations.  Without this
# parameter Onshape uses a coarser default, producing visibly stepped
# curves on small-radius features.


# ─────────────────────────────────────────────────────────────────────
# ONSHAPE AUTHENTICATION HELPERS
# ─────────────────────────────────────────────────────────────────────

def _nonce(length: int = 25) -> str:
    """Generate a random alphanumeric string used once per request."""

    chars = string.ascii_lowercase + string.digits
    # WHY this line: We need a pool of characters to draw from.  The
    # pool must be alphanumeric (no special characters) because the
    # nonce goes into an HTTP header and special characters can confuse
    # parsers.  Concatenating ascii_lowercase + digits gives exactly
    # that 36-character pool.  Without defining chars, random.choices()
    # below would have no sequence to sample from.

    return "".join(random.choices(chars, k=length))
    # WHY this line: random.choices() independently picks `length`
    # characters from `chars` (with replacement), returning a list.
    # "".join() collapses that list into a single string.  The result
    # is different on every call because random uses a new seed each
    # time.  Without this, all requests would share the same nonce and
    # an attacker who captured one request's headers could replay it
    # later — the signature would still be valid because the nonce
    # (which is baked into the signature) would match.


def _auth_headers(
    method: str,
    path: str,
    query: str = "",
    content_type: str = "application/json",
) -> dict:
    """Return the signed HTTP headers required by every Onshape API call."""

    date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    # WHY this line: Onshape's servers validate the Date header to
    # confirm the request is recent (preventing delayed replay attacks).
    # timezone.utc makes the datetime timezone-aware so strftime can
    # produce a timestamp that is guaranteed to be UTC regardless of
    # the machine's local timezone setting.  Without timezone.utc the
    # timestamp would reflect local time, labeled "GMT" — wrong by up
    # to ±12 hours, causing Onshape to reject the request as expired.
    # The strftime format string is RFC-2822, which Onshape specifically
    # requires — any other format (e.g. ISO-8601) would fail validation.

    nonce = _nonce()
    # WHY this line: We call _nonce() here, inside _auth_headers, so
    # that every request automatically gets its own fresh nonce.  If we
    # generated the nonce outside this function and passed it in, the
    # caller would have to remember to create a new one every time —
    # easy to forget.  Encapsulating it here makes the contract clear:
    # every call to _auth_headers produces a unique nonce automatically.

    signing_string = "\n".join([
        method.lower(),
        nonce,
        date,
        content_type.lower(),
        path.lower(),
        query.lower(),
    ])
    # WHY this block: Onshape's API specification defines an exact
    # canonical format for the "string to sign".  Six fields, joined by
    # newlines, all converted to lowercase — in precisely that order.
    # Onshape's server independently builds the same string from the
    # headers it receives and checks that the signatures match.  If even
    # one character differs (wrong order, missing field, wrong case) the
    # signatures diverge and the server returns 401 Unauthorized.
    # Each field's purpose:
    #   method.lower()       — ties the signature to this HTTP verb;
    #                          a GET signature cannot be reused as a POST.
    #   nonce                — makes every signature unique (replay defense).
    #   date                 — ties the signature to this moment in time.
    #   content_type.lower() — ties the signature to the payload format.
    #   path.lower()         — ties the signature to this specific endpoint.
    #   query.lower()        — ties the signature to these exact query params.

    raw_sig = hmac.new(
        SECRET_KEY.encode("utf-8"),
        signing_string.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    # WHY this block: hmac.new() computes the HMAC-SHA256 of our
    # signing_string using the secret key.
    #   SECRET_KEY.encode("utf-8") — hmac.new() requires bytes, not str.
    #     Without .encode() Python raises TypeError: key: expected bytes
    #     or bytearray, but got 'str'.
    #   signing_string.encode("utf-8") — same reason: the message must
    #     also be bytes.
    #   hashlib.sha256 — we pass the SHA-256 hash class, not a string.
    #     Onshape mandates SHA-256; substituting SHA-1 or MD5 would
    #     produce a signature Onshape cannot verify.  From Python 3.4+
    #     the digestmod argument is required; omitting it raises a
    #     PendingDeprecationWarning and will eventually raise TypeError.
    # .digest() — returns the raw 32-byte HMAC value.  Without calling
    #   .digest() we would have an hmac.HMAC object, not bytes, and the
    #   next line (base64.b64encode) would raise TypeError.

    b64_sig = base64.b64encode(raw_sig).decode("utf-8")
    # WHY this line: base64.b64encode() converts the 32 raw bytes of
    # the HMAC into a 44-character ASCII string.  Without this step the
    # bytes could not be embedded in an HTTP header (headers are text).
    # .decode("utf-8") converts the bytes that b64encode returns into
    # a regular Python str.  Without .decode(), Python would still have
    # bytes (b"abc...") and string concatenation in the next line
    # would raise TypeError: can only concatenate str (not "bytes").

    auth = f"On {ACCESS_KEY}:HmacSHA256:{b64_sig}"
    # WHY this line: Onshape expects the Authorization header value in
    # exactly this format: the literal prefix "On ", then the access
    # key, a colon, the algorithm name "HmacSHA256", another colon,
    # and the base64 signature.  Any deviation — wrong prefix, wrong
    # algorithm label, missing colon — causes Onshape to reject the
    # header as malformed before it even checks the signature.

    return {
        "Content-Type":  content_type,
        # WHY: Onshape uses this to know how to parse the request body
        # (JSON vs binary).  It must match the content_type used when
        # building the signing_string, otherwise the server-side
        # signature check fails (the server signs with the header value
        # it received; if they differ, so do the signatures).

        "Accept": "application/vnd.onshape.v2+json;charset=UTF-8",
        # WHY: This tells Onshape we want version-2 JSON responses.
        # Without it Onshape may return version-1 JSON whose fields have
        # different names (e.g. "partId" might be keyed differently),
        # silently breaking the code that reads the response.

        "Date":     date,
        # WHY: Onshape reads this value from the header to verify
        # recency.  It must be identical to the date we included in
        # signing_string — even a one-second difference from what we
        # signed would cause a signature mismatch.

        "On-Nonce": nonce,
        # WHY: Onshape reads this value to reconstruct the signing
        # string on its end.  It must be identical to the nonce we
        # used when building signing_string.  Without this header
        # Onshape cannot verify the signature and returns 401.

        "Authorization": auth,
        # WHY: This is the header Onshape's authentication middleware
        # actually checks.  It contains the access key (so Onshape
        # knows which secret to look up) and the signature (so Onshape
        # can verify authenticity).  Without this header the request
        # is treated as anonymous and rejected outright.
    }


# ─────────────────────────────────────────────────────────────────────
# STEP 1 · GET THE LIST OF PARTS
# ─────────────────────────────────────────────────────────────────────

def get_parts() -> list[dict]:
    """Fetch all solid bodies from the Part Studio."""

    path = (
        f"/api/partstudios"
        f"/d/{DOCUMENT_ID}"
        f"/w/{WORKSPACE_ID}"
        f"/e/{ELEMENT_ID}"
        f"/parts"
    )
    # WHY this block: This constructs the exact REST endpoint URL path
    # that Onshape's API router recognises as "list parts in this
    # Part Studio".  Each variable segment is mandatory:
    #   /api/partstudios — routes to the Part Studio resource type.
    #   /d/{DOCUMENT_ID} — selects the document.
    #   /w/{WORKSPACE_ID}— selects the workspace branch.
    #   /e/{ELEMENT_ID}  — selects the Part Studio tab.
    # Omitting any segment returns 404 (Not Found) because Onshape
    # does not know what to list.  Using query params instead of path
    # segments would also 404 — this API is path-based.

    headers = _auth_headers("GET", path)
    # WHY: Every Onshape call needs signed headers.  We call
    # _auth_headers here (not once at module level) because the
    # signature must include the date and nonce of this specific
    # request.  Reusing headers from an earlier call would have the
    # wrong date, wrong nonce, and wrong path in the signature —
    # Onshape would reject it with 401.

    print("  → Querying Onshape for parts…")
    # WHY: A progress message.  The Onshape call can take 1–5 seconds.
    # Without feedback the user sees a frozen terminal and cannot tell
    # whether the script is working or hung.

    response = requests.get(
        ONSHAPE_BASE + path,
        headers=headers,
        timeout=30,
    )
    # WHY this call: This actually sends the HTTP GET request.
    #   ONSHAPE_BASE + path — forms the complete URL; neither half
    #     alone is a valid URL (the base has no path; the path has no
    #     host).  Without concatenating them requests would get an
    #     invalid URL and raise MissingSchema.
    #   headers=headers — passes our signed headers.  Without this
    #     argument requests sends no Authorization header and Onshape
    #     returns 401.
    #   timeout=30 — if Onshape does not respond within 30 seconds,
    #     requests raises a Timeout exception.  Without this argument
    #     the call blocks forever if the network is down or Onshape
    #     is slow, hanging the entire script with no way to interrupt
    #     it cleanly.

    response.raise_for_status()
    # WHY: requests does not raise an error for 4xx/5xx responses by
    # default — it returns them as successful Python objects.  Without
    # raise_for_status(), a 401 (bad API key) or 404 (wrong document
    # ID) would silently pass through, and the next line would try to
    # parse an error-message JSON as a list of parts, causing a
    # confusing KeyError or TypeError far from the real problem.

    parts = response.json()
    # WHY: .json() deserialises the response body from a JSON string
    # into a Python list of dicts.  Without this call we would have
    # raw bytes/text and could not index into the response with
    # parts[PART_INDEX]["partId"].  requests raises ValueError if the
    # body is not valid JSON, giving us an early signal if the API
    # returned something unexpected (e.g. an HTML error page).

    if not parts:
        raise RuntimeError(
            "The Part Studio is empty — no parts found to export.\n"
            "Make sure ELEMENT_ID points to a Part Studio (not a Drawing)."
        )
    # WHY: If the Part Studio has no solid bodies this list is empty.
    # Without this guard the next line — parts[PART_INDEX] — would
    # raise an IndexError: list index out of range, with no explanation.
    # A RuntimeError with a clear message tells the user what to fix.

    print(f"  → {len(parts)} part(s) found.")
    # WHY: Confirms the API call succeeded and shows the user how many
    # parts are available.  If they expected 3 parts but only 1 is
    # listed, this is the moment they know something is wrong with
    # ELEMENT_ID before the export even starts.

    return parts
    # WHY: main() needs this list to read the partId and name.
    # Without returning it the data stays trapped inside get_parts()
    # and is lost when the function returns (Python functions return
    # None by default).


# ─────────────────────────────────────────────────────────────────────
# STEP 2 · DOWNLOAD THE STL
# ─────────────────────────────────────────────────────────────────────

def download_stl(part_id: str) -> Path:
    """Export the part as a binary STL and save it to disk."""

    path = (
        f"/api/partstudios"
        f"/d/{DOCUMENT_ID}"
        f"/w/{WORKSPACE_ID}"
        f"/e/{ELEMENT_ID}"
        f"/stl"
    )
    # WHY: The same document/workspace/element path segments as
    # get_parts(), but ending in /stl instead of /parts.  Onshape's
    # router maps /stl to the mesh-export handler.  Without the
    # correct terminal segment the router returns 404.

    query = (
        f"partId={part_id}"
        f"&units={UNITS}"
        f"&angleTolerance={ANGLE_TOLERANCE}"
        f"&chordTolerance={CHORD_TOLERANCE}"
        f"&minFacetWidth=0.0"
        f"&mode=binary"
    )
    # WHY each parameter:
    #   partId={part_id}      — tells Onshape which solid body to mesh.
    #                           Without it Onshape exports all bodies
    #                           merged into one, or returns 400 Bad Request.
    #   units={UNITS}         — sets coordinate scale in the STL.
    #                           Wrong units → wrong-size model in slicer.
    #   angleTolerance=...    — controls curve smoothness (see config section).
    #                           Missing → Onshape uses a coarser default.
    #   chordTolerance=...    — controls surface accuracy (see config section).
    #                           Missing → coarser mesh, visible stepping on arcs.
    #   minFacetWidth=0.0     — no minimum triangle edge length; setting a
    #                           non-zero value can merge small features into
    #                           nothing.  Without this parameter the default
    #                           may be non-zero, losing fine details.
    #   mode=binary           — requests binary STL format, which is ~6×
    #                           smaller than ASCII STL.  Without it Onshape
    #                           may default to ASCII, producing large files
    #                           and slower downloads.

    headers = _auth_headers(
        "GET", path, query, content_type="application/octet-stream"
    )
    # WHY content_type="application/octet-stream": The response body
    # is raw binary bytes (the STL file), not JSON.  This content_type
    # value is included in the signature, so it must match what we
    # actually request.  It also tells Onshape we accept raw bytes.
    # Using "application/json" here would include the wrong value in
    # the signature → 401, and would confuse Onshape about the desired
    # response format.
    # WHY query is passed to _auth_headers: The query string is part of
    # the canonical signing string.  If we pass an empty string here
    # but the request URL has query parameters, the signatures would
    # not match → 401.  The query string in the headers must exactly
    # match the query string in the URL.

    print(f"  → Requesting STL (partId={part_id})…")
    # WHY: Feedback for the user.  STL generation on Onshape's servers
    # can take 5–30 seconds for complex models.  Without this message
    # the terminal looks frozen.

    response = requests.get(
        f"{ONSHAPE_BASE}{path}?{query}",
        headers=headers,
        stream=True,
        timeout=120,
    )
    # WHY f"{ONSHAPE_BASE}{path}?{query}": We concatenate all three
    # URL components here.  The '?' separates the path from the query
    # string — HTTP requires this delimiter.  Without '?' the browser
    # and Onshape's router would treat the query parameters as part of
    # the path and return 404.
    # WHY stream=True: This tells requests NOT to download the entire
    # response body into RAM before returning.  Instead we pull the
    # bytes in chunks in the loop below.  A complex model can produce
    # an STL file of 50–200 MB.  Without stream=True that entire file
    # would sit in RAM simultaneously, potentially crashing the script
    # or slowing the machine.  With stream=True only one 8 KB chunk
    # lives in RAM at a time.
    # WHY timeout=120: STL export involves server-side mesh generation
    # that can genuinely take over a minute for detailed models.
    # 120 s (2 min) gives Onshape enough time for large models.
    # Without a timeout the script hangs forever if Onshape times out
    # on its end and never closes the connection.

    response.raise_for_status()
    # WHY: Same reason as in get_parts() — surfaces auth errors, bad
    # partId, or server-side failures before we try to interpret an
    # error page as STL bytes.

    with open(OUTPUT_STL, "wb") as fh:
        # WHY "wb" (binary-write): STL is a binary format — it contains
        # raw bytes that do not represent text.  Opening in text mode
        # ("w") would cause Python to apply newline translation on
        # Windows (\r\n → \n), corrupting the binary data and producing
        # an STL file PrusaSlicer cannot parse.  Binary mode bypasses
        # that translation entirely.
        # WHY `with`: This is a context manager.  It guarantees that
        # fh.close() is called even if an exception is raised mid-
        # download.  Without `with`, a network error mid-stream would
        # leave the file handle open (a resource leak) and the file
        # truncated with no indication that it is incomplete.

        for chunk in response.iter_content(chunk_size=8192):
            # WHY iter_content: This yields the body in pieces of at
            # most 8 192 bytes each.  Works in concert with stream=True.
            # Without stream=True, iter_content() would still work but
            # the full response would already be in RAM, negating the
            # memory benefit.
            # WHY chunk_size=8192: 8 KB is a common sweet spot —
            # small enough that RAM usage stays negligible, large
            # enough that we do not make thousands of tiny write()
            # system calls (which would be slow).  1 means one byte
            # per call (extremely slow); 200 MB means one call that
            # blocks until the download finishes (wasteful RAM).

            fh.write(chunk)
            # WHY: Appends each chunk of binary bytes to the file on
            # disk.  Without this line we would iterate over chunks
            # and discard them, ending up with an empty file.

    size_kb = OUTPUT_STL.stat().st_size / 1024
    # WHY: .stat().st_size returns the file size in bytes.  Dividing
    # by 1024 converts to kilobytes for display.  This is a sanity
    # check — a 0 KB file means the download silently failed (Onshape
    # returned an empty body, which raise_for_status() would not catch
    # because it was still HTTP 200).  Seeing "0.0 KB" tells the user
    # immediately that something is wrong.

    print(f"  → Saved: {OUTPUT_STL.resolve()}  ({size_kb:.1f} KB)")
    # WHY .resolve(): Shows the full absolute path rather than a
    # relative path like "model.stl".  This is helpful when the user
    # runs the script from a different working directory and needs to
    # know exactly where the file landed.

    return OUTPUT_STL
    # WHY: slice_stl() needs the path so it can pass it to PrusaSlicer.
    # Without returning it the caller would have to reference the global
    # OUTPUT_STL directly — tighter coupling and harder to test.


# ─────────────────────────────────────────────────────────────────────
# STEP 3 · SLICE WITH PRUSASLICER
# ─────────────────────────────────────────────────────────────────────

def _slicer_available() -> bool:
    """Return True if PRUSA_EXE points to a real runnable binary."""

    if Path(PRUSA_EXE).is_file():
        return True
    # WHY this check first: If the user gave us an absolute path (e.g.
    # the Windows or macOS defaults), is_file() tells us quickly and
    # directly whether it exists on disk.  This covers the most common
    # case without needing to search the PATH.

    return shutil.which(str(PRUSA_EXE)) is not None
    # WHY this fallback: On Linux PRUSA_EXE is just "prusa-slicer" —
    # a bare name, not a path.  is_file() would return False because
    # there is no file literally called "prusa-slicer" in the current
    # directory.  shutil.which() searches every directory listed in the
    # PATH environment variable and returns the full path if found,
    # or None if not.  Without this line the Linux case would always
    # report "PrusaSlicer not found" even when it is installed.
    # We convert PRUSA_EXE to str because shutil.which() does not
    # accept Path objects in all Python versions.


def slice_stl(stl_path: Path) -> Path:
    """Run PrusaSlicer headlessly and produce a G-code file."""

    if not _slicer_available():
        raise FileNotFoundError(
            f"PrusaSlicer not found at: {PRUSA_EXE}\n"
            "Edit PRUSA_EXE in the CONFIGURATION section, or install\n"
            "PrusaSlicer from https://www.prusa3d.com/prusaslicer/"
        )
    # WHY this block: We check before calling subprocess.run() so we
    # can give a clear, actionable error message.  Without this guard
    # subprocess.run() would raise FileNotFoundError with a terse
    # OS-level message like "[Errno 2] No such file or directory:
    # '/wrong/path/prusa-slicer'" — technically correct but it does
    # not tell the user how to fix it.  A pre-flight check with a
    # helpful message is far better UX.

    cmd = [
        str(PRUSA_EXE),
        # WHY str(): subprocess.run() accepts str or bytes elements,
        # not Path objects on all Python versions.  str() converts
        # safely on every platform.  Without this, Python 3.7 on some
        # systems raises TypeError: expected str, not PosixPath.

        "--export-gcode",
        # WHY: This flag tells PrusaSlicer to generate G-code output.
        # Without it PrusaSlicer loads the model into memory and then
        # does nothing — it doesn't produce any output file.

        "--printer", PRINTER_PROFILE,
        # WHY: Selects the printer hardware definition (bed size,
        # nozzle diameter, firmware flavour, max speeds).  Without a
        # printer profile PrusaSlicer either aborts with "no printer
        # selected" or falls back to a generic profile with wrong bed
        # dimensions, potentially placing the model off the build plate.

        "--filament", FILAMENT_PROFILE,
        # WHY: Sets extrusion temperatures, retraction, and cooling.
        # Without this PrusaSlicer may use default temperatures that
        # are wrong for the loaded material, causing under-extrusion
        # or heat-creep during the actual print.

        "--print", PRINT_PROFILE,
        # WHY: Sets layer height, print speed, infill percentage, and
        # support structures.  Without this PrusaSlicer does not know
        # how thick to make each layer and aborts or uses a fallback
        # profile that may not match the printer's capabilities.

        "--output", str(OUTPUT_GCODE),
        # WHY "--output": Without this flag PrusaSlicer writes the
        # G-code to a file it names automatically (e.g.
        # "model_0.20mm_QUALITY_MK3S.gcode") in the same directory as
        # the STL.  We need a predictable output path so we can report
        # it to the user and, in any future automation, know where to
        # find the file.
        # WHY str(OUTPUT_GCODE): Same str() reason as PRUSA_EXE above.

        str(stl_path),
        # WHY last: PrusaSlicer's CLI expects the input file as the
        # final positional argument.  Placing it earlier in the list
        # does not cause an error in all versions, but convention and
        # the official documentation place it last.  More importantly,
        # without this argument PrusaSlicer has no model to slice and
        # exits immediately with no output.
    ]
    # WHY a list (not a string): subprocess.run() with a list passes
    # each element as a separate argument to the OS, bypassing the
    # shell entirely.  If we joined cmd into one string and passed
    # shell=True, a filename like "my model (v2).stl" would be split
    # by the shell at the spaces and parentheses, causing PrusaSlicer
    # to receive "my", "model", "(v2).stl" as three arguments and fail.
    # A list sidesteps this entirely — each element is one argument,
    # verbatim, no matter what characters it contains.

    print(f"  → Running: {' '.join(str(c) for c in cmd)}\n")
    # WHY: Printing the full command lets the user copy-paste it into a
    # terminal to debug if something goes wrong.  Without this, a
    # PrusaSlicer failure provides no clue about what command was
    # actually attempted.

    result = subprocess.run(cmd, capture_output=True, text=True)
    # WHY capture_output=True: Redirects PrusaSlicer's stdout and
    # stderr into result.stdout and result.stderr.  Without this they
    # would be written directly to our terminal interleaved with our
    # own print() calls — messy and uncontrollable.  With capture we
    # can print them cleanly in their own labelled section below.
    # WHY text=True: Decodes the captured bytes into a Python str using
    # the system's default encoding (usually UTF-8).  Without text=True
    # result.stdout would be bytes, and str.strip() would fail with
    # AttributeError: 'bytes' object has no attribute 'strip'.

    if result.stdout:
        print(result.stdout.strip())
    # WHY `if result.stdout`: PrusaSlicer sometimes produces no stdout
    # output (e.g. on very simple models).  Calling .strip() on an
    # empty string is harmless, but the `if` prevents printing a blank
    # line.  .strip() removes leading/trailing whitespace so the output
    # sits flush against our own progress messages without extra blank
    # lines.

    if result.stderr:
        print(result.stderr.strip(), file=sys.stderr)
    # WHY file=sys.stderr: PrusaSlicer writes warnings and errors to
    # stderr, so we route them to stderr too.  This keeps the error
    # stream clean and separate from normal output, which matters in
    # CI systems that capture stdout and stderr independently.

    if result.returncode != 0:
        raise RuntimeError(
            f"PrusaSlicer exited with code {result.returncode}.\n"
            "Read the error output above to diagnose the problem."
        )
    # WHY check returncode: A process that fails prints error output but
    # also sets a non-zero exit code.  Without checking returncode we
    # would proceed to report "Done!" even though no G-code was produced,
    # leaving the user confused.  returncode == 0 means success on all
    # UNIX/Windows conventions.  Any non-zero value is failure.
    # WHY raise RuntimeError (rather than sys.exit): Raising an
    # exception lets callers (e.g. tests or a wrapper script) catch
    # and handle the failure gracefully.  sys.exit() would kill the
    # entire Python process, making it impossible to run cleanup code.

    size_mb = OUTPUT_GCODE.stat().st_size / (1024 ** 2)
    # WHY 1024 ** 2: Converts bytes to megabytes (1 MB = 1 048 576 bytes).
    # G-code files are typically 3–30 MB; KB would be readable too, but
    # MB is more natural for files the user is used to seeing in
    # PrusaSlicer's file-size readout.

    print(f"\n  → G-code: {OUTPUT_GCODE.resolve()}  ({size_mb:.2f} MB)")
    return OUTPUT_GCODE
    # WHY return: main() uses this path in the final summary so the
    # user sees the exact location of the finished G-code file.


# ─────────────────────────────────────────────────────────────────────
# MAIN — orchestrates the three steps in order
# ─────────────────────────────────────────────────────────────────────

def main() -> None:

    print("\n" + "═" * 52)
    print("  Onshape → PrusaSlicer Pipeline")
    print("═" * 52 + "\n")
    # WHY: A visible header that confirms the script started.  Without
    # it the first output the user sees is a progress line deep into
    # the run, which can look confusing if they ran the wrong script.

    # ── Pre-flight: check for unfilled configuration values ──────────
    placeholders = {
        "ACCESS_KEY":  ACCESS_KEY,
        "SECRET_KEY":  SECRET_KEY,
        "DOCUMENT_ID": DOCUMENT_ID,
        "WORKSPACE_ID":WORKSPACE_ID,
        "ELEMENT_ID":  ELEMENT_ID,
    }
    # WHY this dict: Groups every user-fillable string value so we can
    # iterate over them with one loop.  Without centralising them here
    # we would need five separate if-statements, each of which a future
    # maintainer might accidentally omit when adding a new config field.

    missing = [k for k, v in placeholders.items() if v.startswith("YOUR_")]
    # WHY a list comprehension: Collects the names of every config key
    # whose value still contains the placeholder text "YOUR_".
    # .startswith("YOUR_") is the signal that the user did not fill in
    # that value.  Without this check the script would proceed and
    # hit a confusing 401 from Onshape rather than telling the user
    # which lines to edit.

    if missing:
        print("✗  Fill in these values before running:")
        for key in missing:
            print(f"    • {key}")
        sys.exit(1)
    # WHY sys.exit(1): Exits immediately with an error code so the
    # shell (or CI system) knows the script did not succeed.  Without
    # sys.exit() Python would continue to the next line and crash with
    # a confusing 401 or malformed-URL error from Onshape.

    # ── Step 1 ───────────────────────────────────────────────────────
    print("[1/3]  Connecting to Onshape…")
    parts   = get_parts()
    # WHY call get_parts() first: We need the partId before we can
    # call download_stl().  Attempting to export without a partId
    # either exports all bodies merged together or returns 400.

    part    = parts[PART_INDEX]
    # WHY index with PART_INDEX: Selects one part from the list using
    # the user-configured index.  Without indexing we would have the
    # whole list, not a single part dict, and the next line would fail.

    p_id    = part["partId"]
    # WHY ["partId"]: The Onshape API returns a dict per part; the
    # "partId" key holds the short alphanumeric string (e.g. "JHD")
    # that download_stl() must pass as a query parameter.  Without
    # reading this key we would have no part_id to supply.

    p_name  = part.get("name", p_id)
    # WHY .get("name", p_id): Some parts (especially unnamed default
    # bodies) may not have a "name" field in the API response.  .get()
    # returns the default (the partId string) instead of raising
    # KeyError when the key is absent.  Without the default, unnamed
    # parts would crash the script at this display-only line.

    print(f"       Using part [{PART_INDEX}]: '{p_name}'  (id={p_id})")

    # ── Step 2 ───────────────────────────────────────────────────────
    print("\n[2/3]  Downloading STL…")
    stl_path = download_stl(p_id)
    # WHY pass p_id: download_stl() needs the partId to construct the
    # correct query string for the export endpoint.

    # ── Step 3 ───────────────────────────────────────────────────────
    print("\n[3/3]  Slicing with PrusaSlicer…")
    gcode_path = slice_stl(stl_path)
    # WHY pass stl_path (not OUTPUT_STL directly): slice_stl() is
    # written to accept any Path, making it reusable and testable in
    # isolation.  Using the return value of download_stl() also makes
    # the data-flow explicit — slice_stl() receives exactly what
    # download_stl() produced.

    print("\n" + "═" * 52)
    print("  ✓  Complete!")
    print(f"     STL   → {stl_path.resolve()}")
    print(f"     Gcode → {gcode_path.resolve()}")
    print("═" * 52 + "\n")
    # WHY resolve(): Shows full absolute paths in the summary so the
    # user knows exactly where to find both output files regardless of
    # which directory they ran the script from.


# ─────────────────────────────────────────────────────────────────────
# ENTRY-POINT GUARD
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    main()
# WHY this guard: When Python executes a file directly
# (python onshape_to_prusa.py), it sets __name__ to "__main__", so
# main() runs.  When another script imports this file
# (import onshape_to_prusa), __name__ is set to the module name
# ("onshape_to_prusa") — NOT "__main__" — so main() does NOT run
# automatically.  Without this guard, importing the module from any
# other script (e.g. a unit test or a wrapper) would immediately
# trigger API calls and file I/O — almost certainly not what the
# importer wants.  Every Python script that is both importable and
# runnable should have this guard.
