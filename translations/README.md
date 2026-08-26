# Translation catalogs

This directory contains the gettext catalogs loaded by YOURLS for the
`wonder-login-for-yourls` text domain.

Supported locales: `en_US`, `zh_CN`, `fr_FR`, `ru_RU`, `ja`, `es_ES`, and
`pt_BR`. Each locale ships both an editable PO file and a compiled MO file.
`wonder-login-for-yourls.pot` is the source template.

Rebuild and validate all catalogs from the repository root:

```bash
python tools/build_translations.py
```

The builder has no third-party dependencies and produces deterministic output.
