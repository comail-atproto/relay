# Comail UI fonts

Use Young Serif Regular for display headings, Atkinson Hyperlegible for body
text and controls, and JetBrains Mono for code. These are the fonts already used
by Comail marketing and the shared UI. This package serves them locally so
standalone and self-hosted pages do not need a Google Fonts request.

Copy this directory from one reviewed branding revision. Link `fonts.css` from
the page head, or import it before the application's other CSS. Its font URLs
are relative to that stylesheet. Keep all three SIL Open Font License notices
with the files. `@comail/branding/fonts/*` also exports the files for npm consumers.

`manifest.json` pins the Google Fonts revision, source paths, input hashes,
output hashes and FontTools version. The WOFF2 files preserve the full source
fonts; they are not subsetted. To rebuild a file, download its pinned TTF from
Google Fonts and run the standard FontTools command:

```sh
uv run --with 'fonttools[woff]' fonttools ttLib.woff2 compress source.ttf -o output.woff2
```

Keep body and code font weights in `fonts.css`. Young Serif has only Regular;
do not synthesize a bold or italic wordmark. Application tests should block
external font hosts and verify the local fonts load through the real page's
content security policy.

Application copy: `comail-atproto/branding` revision
`2ddfc38b08b11c7f77fe032224fa81b5cf96aad6` (`@comail/branding` 0.2.0).
