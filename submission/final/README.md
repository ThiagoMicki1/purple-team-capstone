# Reviewed manuscript source package

This folder preserves a reviewed source-and-PDF package as a separate manuscript version.

| File | Purpose |
| --- | --- |
| PurpleTeamWeb-Paper.tex | Editable IEEE journal source |
| references.bib | Bibliography used by that source |
| PurpleTeamWeb-Submission.pdf | Rendered 9-page PDF associated with that source |
| Review-Record.md | Historical manuscript review and source identity record |

## Build

The source package was built with Tectonic 0.17.0. From this directory, run:

~~~powershell
tectonic --keep-logs --keep-intermediates --reruns 2 --outdir output PurpleTeamWeb-Paper.tex
~~~

The source, bibliography, editable-source ZIP, and archived PDF hashes are SHA-256 817FAD5D00BB4CBC5DD727C2A3A8B4912611BD81189F1CE89E750EC196A30150, 9CF9B2320FEAACE0344EA2530FE800AB7A2B86F3F1F7BFDF8B803DB0951C1DC9, 105E50F12BC23CDEE3C90962F86BDD788901B770964A126359B3852AACA7D355, and 4CCA14BB7E5E6B72CF14B735E63086264BA51A119F1B351FF1B1B68FF502E643.

A clean Tectonic build completed with version 0.17.0 and produced a 9-page PDF whose extracted text matches the archived PDF. The rebuilt PDF binary hash was E173A56B14553701ED14AC869A448D9BB2FD7EE273AD83C500DC8C1E9C3D4BCF, which differs from the archived PDF hash. The supplied 14-page PurpleTeamWeb-Finalv3.pdf is a separate manuscript version. This source package does not rebuild it. Confirm with the professor which manuscript version should be used for publication.