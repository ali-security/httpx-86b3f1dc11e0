# CVE-2026-142228 backport to httpx 0.29.0

Decompression bomb (data amplification): a small, highly compressed response
could decode into a lot of memory at once, and `iter_bytes(chunk_size=...)` only
split the output after it was all in memory. The fix comes from encode/httpx
PR #3889.

## Scope

GHSA-f8mw-528c-5fc8 points at `DeflateDecoder` and `GZipDecoder` in
`httpx/_decoders.py` and at `Response.iter_bytes` in `httpx/_models.py` (httpx
0.29.0, `_decoders.py#L56-L105` and `_models.py#L883-L903`). This backport
covers that code: the gzip and deflate decoders, `MultiDecoder` and the
`iter_bytes`/`aiter_bytes` loops, plus the five-encoding limit of 0fc84c9. The
Brotli and zstd decoders, and the handling of redirect and authentication
challenge responses of streaming requests, are not part of it, see below.

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| f203941 | Decode gzip/deflate in bounded 256 KiB steps; `ContentDecoder.decode` yields chunks; `MultiDecoder` passes each chunk down the chain | Applied for `IdentityDecoder`, `DeflateDecoder`, `GZipDecoder`, `MultiDecoder` and `Response.iter_bytes`/`aiter_bytes`; the Brotli and `pyproject.toml` hunks are left out (see below) |
| 0fc84c9 | Reject responses with more than five content encodings | Applied as-is |

## Hunks left out

- **f203941 Brotli** (bounded steps through `output_buffer_limit`, the guard
  that treats a `brotli`/`brotlicffi` without `can_accept_more_data` as not
  installed, and `brotli>=1.2.0` / `brotlicffi>=1.2.0.0` in `pyproject.toml`):
  the advisory does not cite the Brotli decoder, and the guard would stop
  decoding `br`, and advertising it in `Accept-Encoding`, for every installed
  Brotli older than 1.2. `BrotliDecoder` decodes as in 0.29.0 and only yields
  its one result, to follow the new `decode` contract.
- **f203941 / 76d4342 `README.md`, `docs/`**: documentation only.
- **945fa1e and 47adc23** (`httpx/_client.py`, `Response.aiter_raw`,
  `tests/client/`): streaming requests close the redirect and authentication
  challenge responses they follow without decoding them. The advisory does not
  cite that code, and it changes what `client.stream(..., follow_redirects=True)`
  returns: `.content` of the `response.history` entries raises
  `ResponseNotRead`. Those responses are read as in 0.29.0.
- **76d4342 (PR #3907, zstd)**: left out whole, with its `pyproject.toml` and
  `requirements.txt` hunks. `ZStandardDecoder` decodes as in 0.29.0 and only
  yields its one result.

## Not covered: Brotli and zstd

The Brotli and zstd decoders still decompress a step without an output limit,
as in 0.29.0: one network chunk of a small, highly compressed `br` or `zstd`
response can still expand into a lot of memory. Neither library bounds a step
unless the caller asks for it (`brotli` 1.2 added `output_buffer_limit`;
`zstandard`'s `decompressobj()` has no limit), and the advisory does not cite
these decoders, so bounding them needs a separate fix. When `br` or `zstd` is
stacked with gzip or deflate, the gzip and deflate layers stay bounded and the
Brotli or zstd layer does not.

## Tests

- `test_highly_compressed_content_decodes_in_bounded_chunks` (from f203941, for
  gzip, deflate and gzip stacked on gzip): a 4 MiB body of zeros decodes to
  chunks of at most 512 KiB.
- `test_at_most_five_content_encodings` (from 0fc84c9).
- The existing Brotli and zstd decoder tests are unchanged.

# CVE-2026-142229 backport to httpx 0.29.0

Content-Encoding layer count (allocation without limits): a response with a
huge `Content-Encoding` header, or many `Content-Encoding` fields, was split
into one list element per comma before any check ran, and empty or unknown
elements never counted towards the five-decoder limit of 0fc84c9. The fix
comes from encode/httpx commit 31bac428 (PR #3922).

## Upstream commits ported

| Commit | What it does | Status |
|--------|--------------|--------|
| 31bac428 / PR #3922 | `Response._get_content_decoder` counts the Content-Encoding layers (commas + 1 per field) before splitting the values, and raises `DecodingError("Too many Content-Encoding layers")` when there are more than five; the values are then split lazily | Applied on top of 0fc84c9 (CVE-2026-142228), see below |

## Adaptation

- 31bac428 was written against a tree without 0fc84c9. Here the new pre-split
  bound sits above 0fc84c9's `MAX_CONTENT_ENCODINGS` decoder-count check,
  which is kept. The bound uses the existing `MAX_CONTENT_ENCODINGS` (5)
  constant instead of a literal `5`, and passes `request=self._request` like
  the existing `DecodingError` raise in the same method. `DecodingError` was
  already imported by 0fc84c9.
- 0fc84c9's `test_at_most_five_content_encodings` accepted
  `gzip, gzip, gzip, gzip, gzip, foo,` (seven list elements). Empty and
  unknown elements now count as layers, so that header is now rejected; the
  test's first header is trimmed to `gzip, gzip, gzip, gzip, gzip` and its
  comment updated.

## Tests

- Ported from PR #3922 (the annotated version of 31bac428's test):
  `test_content_encoding_layer_limit`.
- Added: `test_content_encoding_layer_limit_counts_unknown_and_empty_elements`
  (100 000 empty elements, 100 000 unknown elements, six unknown fields, six
  empty fields), which 0fc84c9 alone did not reject.
