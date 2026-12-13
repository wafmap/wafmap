# wafmap brand guidelines

How to use the wafmap name, logo, mascot and colours. Paths below are relative to
the brand kit (`wafmap-brand-kit.zip`). Its README covers the export details.

The kit's `preview.png` shows the logo on light and dark backgrounds.

## Name

- Always write **wafmap** in lowercase, including at the start of a sentence and in titles.
- Never write it as WafMap, WAFmap, WAF Map or waf-map.
- The navy and teal split between "waf" and "map" belongs to the logo artwork only. In running
  text, write the name in the surrounding text colour.

## Logo

The logo is the raccoon mascot followed by the wordmark. The raccoon's mask stands for what wafmap
does: it looks at what sits in front of a site.

| Layout | Files | Use it for |
|---|---|---|
| Logo (horizontal) | `wafmap-logo.svg`, `-1920.png`, `-3840.png` | The default: README header, web UI masthead, slides |
| Stacked | `wafmap-stacked.svg`, `-1400.png`, `-2800.png` | Square or tall spaces: title slides, posters, stickers |
| Wordmark | `wafmap-wordmark.svg`, `-1360.png`, `-2720.png` | Tight horizontal space, and single-ink printing |
| Mascot | `wafmap-mascot.svg`, `-512.png`, `-1024.png` | Icons, avatars, favicons, and places where the name is already shown |

Use SVG wherever it is supported. Use PNG only when SVG is not accepted, and pick the
export at least as wide as it will be displayed. PNG filenames give the width in pixels.
The lettering is drawn as paths, so the SVGs need no fonts.

### Choosing a version

| Background | Folder | What changes |
|---|---|---|
| White or pale | `light/` | Navy and teal artwork |
| Navy or dark | `dark/` | White "waf", mint "map", and a white outline around the mascot so it does not disappear into the background |
| Pale, one colour only | `black/` | Black artwork with white details |
| Dark, one colour only | `white/` | White artwork with black details |

- The mascot has details in a second colour (white in `black/`, black in `white/`). For printing with
  one ink on transparent stock, use the wordmark alone, as the kit's README says.
- Never place the `light/` version on a dark background, or the `dark/` version on a pale one.
- On photos or busy backgrounds, put the logo on a solid navy or white panel first.

### Clear space

Keep empty space around the logo on every side at least equal to the height of the
lowercase **a** in the wordmark. Nothing else goes in that space: no text, no edges, no other logos.
The exported files already include a margin, so do not crop them tighter.

### Minimum size

| Layout | On screen | In print |
|---|---|---|
| Logo (horizontal) | 120 px wide | 30 mm wide |
| Stacked | 96 px wide | 24 mm wide |
| Wordmark | 80 px wide | 20 mm wide |
| Mascot | 16 px (use the `web/` favicons below 48 px) | 8 mm wide |

### Don't

- Stretch, squash, skew or rotate any version.
- Recolour the artwork, add gradients, shadows or glows, or put a stroke around the wordmark.
- Retype the wordmark in a font, or change the spacing between its letters.
- Rearrange the layouts, such as putting the mascot to the right of the wordmark or changing their size ratio.
- Change the mascot: no new expressions, accessories, crops through the ears, or partial use.
- Use the `light/` mascot on dark backgrounds. Its navy edge disappears into the background; `dark/` adds the white outline for this case.

## Colour

| Name | Hex | RGB | Role |
|---|---|---|---|
| Navy | `#080F26` | 8, 15, 38 | The base: text on pale backgrounds, dark backgrounds, the "waf" in the logo |
| Teal | `#00BFA6` | 0, 191, 166 | The accent on pale backgrounds: the "map" in the logo, large shapes |
| Mint | `#00DABC` | 0, 218, 188 | Teal's replacement on dark backgrounds |
| White | `#FFFFFF` | 255, 255, 255 | Pale backgrounds, text on navy |

### Contrast

WCAG 2 contrast ratios, which decide where each colour can carry text:

| Foreground on background | Ratio | Use |
|---|---|---|
| White on navy | 18.98 : 1 | Any text |
| Mint on navy | 10.62 : 1 | Any text, links, highlights |
| Navy on teal | 8.14 : 1 | Any text, e.g. a label on a teal button |
| Teal on white | 2.33 : 1 | Logo and decoration only. Fails for text and for UI controls (which need 3 : 1). |
| Mint on white | 1.79 : 1 | Never |

On pale backgrounds, set text and links in navy and keep teal for the logo and large
decorative shapes. On navy, mint can be used for text and interactive elements.

### In the product

- Brand colours identify wafmap. They do not carry results. Never use teal or mint to mean "safe",
  "passed" or "blocked".
- Keep result colours (blocked, got through, error) as separate product tokens, and always pair them
  with a text label so they don't rely on colour alone.
- Dark interfaces use navy as the page background, white for text and mint as the accent.

## Type

The brand has no typeface of its own: the wordmark is custom lettering stored as paths.

- For interface and document text, use the system sans-serif stack
  (`-apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, sans-serif`).
  This needs no font downloads, which suits a security tool.
- Use a system monospace font only for machine values: URLs, headers, payloads, IP addresses, commands.
- Use sentence case for headings, buttons and labels.

## Voice

wafmap reports evidence, so its writing should be precise and plain.

- Say what was observed and how sure it is: "confirmed" and "possible" mean specific things. Never
  imply more certainty than the evidence gives.
- Describe defences neutrally. wafmap maps WAFs and CDNs; it does not "bypass" or "defeat" them.
- Errors say what happened and what to try, in one sentence, without apologising.
- Remind users to test only targets they are authorised to test wherever active tests start.

## Web

Copy the contents of `web/` to the site root and add the links below. For a subdirectory, adjust the paths.

```html
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48 64x64">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon-16.png" sizes="16x16" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#080F26">
```

`site.webmanifest` already sets the theme colour to navy and lists the 192 px, 512 px and maskable 512 px icons.

## GitHub README

Put the `light/` and `dark/` folders under `assets/`, and let GitHub choose by theme:

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dark/wafmap-logo.svg">
  <img src="assets/light/wafmap-logo.svg" alt="wafmap" width="480">
</picture>
```

Copy only the files the repository uses, not the whole kit.

## Social images

| File | Size | Use |
|---|---|---|
| `social/avatar-{light,dark}.png` | 1024 × 1024 | Profile pictures (GitHub org, X, LinkedIn) |
| `social/github-{light,dark}.png` | 1280 × 640 | GitHub repository social preview |
| `social/open-graph-{light,dark}.png` | 1200 × 630 | Link previews (`og:image`) |
| `social/banner-{light,dark}.png` | 1500 × 500 | Profile headers |

Prefer the dark versions where the platform frames images in its own dark UI, and the light
versions otherwise. Use each image at its listed size; don't crop the logo out of it.
