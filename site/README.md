# site

The landing page at <https://umpio.dev/>, published by
`.github/workflows/pages.yaml`, and a page for a larger feature, why and how, linked from
nowhere on the site but shared as a link: `mounts.html` (<https://umpio.dev/mounts>). No build step beyond `build.sh`, which copies the page and
what it shows from the rest of the repo (the hello cast, the screenshots, the UI's favicon)
into one folder, the stylesheet named for its content (`style.<hash>.css`) so no browser
pairs a new page with a stylesheet it kept.

Preview:

```sh
bash -c 'sh site/build.sh && python3 -m http.server -d target/site'
```

`og.png` is the share image (1200x627). `python3 site/og/make.py` writes it (needs
`rsvg-convert`); its jar mirrors the still frame of `cli/src/splash.rs`, so a change to
the splash is a change to `PIXELS` there.

`fonts/` holds the latin subsets of Inter and Space Grotesk (SIL Open Font License 1.1).
