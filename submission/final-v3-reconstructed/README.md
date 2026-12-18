# Final v3 LaTeX reconstruction

`main.tex` is an editable reconstruction of the 14-page Final v3 paper from the selectable text and rendered tables in [`../PurpleTeamWeb-Finalv3.pdf`](../PurpleTeamWeb-Finalv3.pdf). It includes the paper text, workflow figure, five tables, AI-assistance disclosure, and reference list.

The original Final v3 Overleaf source was not available in the project files. The available Overleaf archive builds the earlier Draft PDF. This source therefore does not claim to be the recovered authoring file and will not reproduce the PDF’s exact page breaks or typography. Wording, reported values, and citations were transcribed from the Final v3 PDF.

Build with Tectonic from this directory using `tectonic -X compile main.tex`, or compile with a TeX distribution that includes IEEEtran, `tabularx`, `booktabs`, `array`, `amsmath`, and `hyperref`.

The generated 14-page PDF from this source is archived at [`build/main.pdf`](build/main.pdf). The submitted PDF remains separately available at [`../PurpleTeamWeb-Finalv3.pdf`](../PurpleTeamWeb-Finalv3.pdf).

Before publication, review references [4] and [16]. The PDF cites the `purple-team-capstone-final` repository slug, which differs from the current private repository slug `purple-team-capstone`. The reconstruction preserves the PDF citation text.
