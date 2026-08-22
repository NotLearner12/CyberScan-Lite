from io import BytesIO
from zipfile import ZipFile

from services.local_analysis import analyze_file, detect_file_type


def make_zip_file(
    files: dict[str, bytes],
) -> bytes:
    buffer = BytesIO()

    with ZipFile(buffer, "w") as archive:
        for file_name, content in files.items():
            archive.writestr(
                file_name,
                content,
            )

    return buffer.getvalue()


def test_exe_signature_detects_exe_with_low_contextual_risk():
    file_bytes = b"MZ" + b"\x00" * 4096

    result = analyze_file(
        filename="GitHubDesktop.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["extension"] == ".exe"
    assert result["detected_type"] == ".exe"
    assert result["file_category"] == "portable_executable"
    assert result["risk_bucket"] == "Low"
    assert result["risk_score"] == 10


def test_dll_extension_finding_names_windows_library_context():
    result = analyze_file(
        filename="library.dll",
        mime_type="application/octet-stream",
        file_size=4096,
        file_bytes=b"MZ" + b"\x00" * 4096,
    )

    assert any(
        ".dll Windows executable/library extension" in finding
        for finding in result["findings"]
    )


def test_small_python_file_is_not_punished_as_suspicious():
    file_bytes = b"print('hello cyberscan')\n"

    result = analyze_file(
        filename="sample.py",
        mime_type="text/plain",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["extension"] == ".py"
    assert result["detected_type"] == ".py"
    assert result["file_category"] == "developer_text"
    assert result["risk_bucket"] == "Low"
    assert result["risk_score"] <= 10


def test_small_text_file_is_not_punished_as_suspicious():
    file_bytes = b"hello\n"

    result = analyze_file(
        filename="notes.txt",
        mime_type="text/plain",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["extension"] == ".txt"
    assert result["detected_type"] == ".txt"
    assert result["file_category"] == "document"
    assert result["risk_bucket"] == "Low"
    assert result["risk_score"] <= 10


def test_docx_container_is_detected_as_docx_not_zip():
    file_bytes = make_zip_file(
        {
            "[Content_Types].xml": b"<Types></Types>",
            "word/document.xml": b"<document></document>",
        }
    )

    detected_type = detect_file_type(
        file_bytes=file_bytes,
        claimed_extension=".docx",
    )

    assert detected_type == ".docx"


def test_xlsx_container_is_detected_as_xlsx_not_zip():
    file_bytes = make_zip_file(
        {
            "[Content_Types].xml": b"<Types></Types>",
            "xl/workbook.xml": b"<workbook></workbook>",
        }
    )

    detected_type = detect_file_type(
        file_bytes=file_bytes,
        claimed_extension=".xlsx",
    )

    assert detected_type == ".xlsx"


def test_pptx_container_is_detected_as_pptx_not_zip():
    file_bytes = make_zip_file(
        {
            "[Content_Types].xml": b"<Types></Types>",
            "ppt/presentation.xml": b"<presentation></presentation>",
        }
    )

    detected_type = detect_file_type(
        file_bytes=file_bytes,
        claimed_extension=".pptx",
    )

    assert detected_type == ".pptx"


def test_double_extension_exe_is_medium_or_high_risk():
    file_bytes = b"MZ" + b"\x00" * 4096

    result = analyze_file(
        filename="invoice.pdf.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["extension"] == ".exe"
    assert result["detected_type"] == ".exe"
    assert result["risk_score"] >= 40
    assert "double extension" in " ".join(result["findings"]).lower()


def test_extension_signature_mismatch_is_flagged():
    file_bytes = b"%PDF-1.7\n"

    result = analyze_file(
        filename="invoice.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["extension"] == ".exe"
    assert result["detected_type"] == ".pdf"
    assert result["risk_score"] >= 40
    assert "mismatch" in " ".join(result["findings"]).lower()


def test_bidirectional_filename_indicator_is_high_severity_and_explainable():
    file_bytes = b"MZ" + b"\x00" * 4096

    result = analyze_file(
        filename="invoice\u202efdp.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["risk_score"] >= 35
    assert any(
        detail["severity"] == "high"
        and "bidirectional" in detail["explanation"].lower()
        for detail in result["finding_details"]
    )
    assert result["risk_score_breakdown"]["has_strong_indicators"] is True


def test_lure_style_executable_filename_is_contextual_not_malware_proof():
    file_bytes = b"MZ" + b"\x00" * 4096

    result = analyze_file(
        filename="urgent_invoice_update.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["risk_bucket"] == "Low"
    assert any(
        detail["severity"] == "medium"
        and "lure wording" in detail["explanation"].lower()
        for detail in result["finding_details"]
    )


def test_static_metadata_reports_entropy_and_windows_pe_indicator():
    file_buffer = bytearray(4096)
    file_buffer[:2] = b"MZ"
    file_buffer[60:64] = (128).to_bytes(4, byteorder="little")
    file_buffer[128:132] = b"PE\x00\x00"
    file_bytes = bytes(file_buffer)

    result = analyze_file(
        filename="sample.exe",
        mime_type="application/x-msdownload",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["windows_executable"] is True
    assert result["entropy"]["sample_size"] == len(file_bytes)
    assert result["entropy"]["bits_per_byte"] is not None
    assert result["risk_score_breakdown"]["final_score"] == result["risk_score"]


def test_archive_runnable_entry_has_structured_severity_detail():
    file_bytes = make_zip_file(
        {
            "runme.exe": b"MZ",
        }
    )

    result = analyze_file(
        filename="download.zip",
        mime_type="application/zip",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert any(
        detail["severity"] == "medium"
        and "runnable entry" in detail["explanation"].lower()
        for detail in result["finding_details"]
    )


def test_encoded_script_command_is_high_severity_static_indicator():
    file_bytes = b"powershell -EncodedCommand SQBFAFgA; Invoke-Expression $x"

    result = analyze_file(
        filename="run.ps1",
        mime_type="text/plain",
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["risk_bucket"] == "High"
    assert any(
        detail["severity"] == "high"
        and "encodedcommand" in detail["explanation"].lower()
        for detail in result["finding_details"]
    )


def test_office_macro_indicator_is_returned_as_high_severity_detail():
    file_bytes = make_zip_file(
        {
            "[Content_Types].xml": b"<Types></Types>",
            "word/document.xml": b"<document></document>",
            "word/vbaProject.bin": b"macro",
        }
    )

    result = analyze_file(
        filename="document.docx",
        mime_type=(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ),
        file_size=len(file_bytes),
        file_bytes=file_bytes,
    )

    assert result["risk_bucket"] == "Medium"
    assert any(
        detail["severity"] == "high"
        and "embedded macros" in detail["explanation"].lower()
        for detail in result["finding_details"]
    )
