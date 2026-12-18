# Third-party licenses

nos-eye's username site list (`src/nos_eye/username/data/sites.json`) is derived from the data files of the two projects below. Both are MIT licensed. Only the site definitions were converted by `tools/import_sites.py`; no code was copied. Every entry in the site list names its origin project, license, and commit in its `source` field.

WhatsMyName data is not used, because it is licensed under CC BY-SA 4.0.

## Sherlock

- Project: https://github.com/sherlock-project/sherlock
- File: `sherlock_project/resources/data.json`
- Commit: `8d04b636979db6f0895c16e2526e7e21f0184526`

```text
MIT License

Copyright (c) 2019 Sherlock Project

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Maigret

- Project: https://github.com/soxoj/maigret
- File: `maigret/resources/data.json`
- Commit: `54ed38aae427591e53043271c8e4ccd70afdc5c0`

```text
MIT License

Copyright (c) 2020-2026 Soxoj

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## socid-extractor

- Project: https://github.com/soxoj/socid-extractor
- File: `socid_extractor/schemes.py` (master, read on 2026-12-18)
- Used in: `src/nos_eye/profile/data/extractors.json`

The profile extraction schemes were rewritten as data: each one is the site's markers, a regular expression, and the JSON paths or regex groups of its fields. The extraction code in `src/nos_eye/profile/extract.py` is nos-eye's own. Schemes that needed custom code, cookies, extra requests, or that read phone numbers, addresses, birthdays, or gender were left out.

```text
MIT License

Copyright (c) 2019-2026 Soxoj

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Web UI packages

The web UI in `src/nos_eye/web/static/app` bundles code, styles, and fonts from the npm packages below. Their full license texts are in `src/nos_eye/web/static/app/LICENSES.txt`, which `npm run build` writes from the installed packages and the UI serves at `/LICENSES.txt`.

| Package | License |
| --- | --- |
| react, react-dom, react-router | MIT |
| radix-ui | MIT |
| @tanstack/react-table | MIT |
| clsx, tailwind-merge, get-nonce | MIT |
| tailwindcss, tw-animate-css | MIT |
| class-variance-authority | Apache-2.0 |
| lucide-react | ISC |
| @fontsource/atkinson-hyperlegible-next, @fontsource/atkinson-hyperlegible-mono | OFL-1.1 |

Build tools that are not bundled: vite, @vitejs/plugin-react, @tailwindcss/vite, @types/react, and @types/react-dom (MIT), and typescript (Apache-2.0).

The shadcn/ui components in `frontend/src/components/ui` were written for this project following the shadcn/ui patterns, which are MIT licensed.

