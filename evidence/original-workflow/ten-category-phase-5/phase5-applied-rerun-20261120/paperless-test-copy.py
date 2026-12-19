"""Security regression for Paperless' real PDF thumbnail process boundary."""

import subprocess

from documents.parsers import rasterize_pdf_page_to_png


def test_pdf_thumbnail_keeps_document_paths_in_separate_argv(mocker, tmp_path):
    input_path = tmp_path / "invoice ; echo SHOULD_NOT_RUN.pdf"
    output_path = tmp_path / "preview ; echo SHOULD_NOT_RUN.png"
    input_path.write_bytes(b"%PDF-1.4\n")
    completed = subprocess.CompletedProcess(args=["pdftoppm"], returncode=0, stdout=b"", stderr=b"")
    runner = mocker.patch("documents.utils.run", return_value=completed)

    rasterize_pdf_page_to_png(input_path, output_path, dpi=72.5)

    args = runner.call_args.kwargs["args"]
    assert args == [
        "pdftoppm", "-f", "1", "-l", "1", "-r", "72.5", "-png", "-singlefile", "-cropbox",
        str(input_path), str(output_path.with_suffix("")),
    ]
    assert runner.call_args.kwargs.get("shell", False) is False
    assert not (tmp_path / "SHOULD_NOT_RUN").exists()
