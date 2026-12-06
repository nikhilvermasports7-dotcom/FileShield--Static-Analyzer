"""Best-effort educational sanitization. Never treat output as guaranteed safe."""
from __future__ import annotations

import io
import posixpath
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
ET.register_namespace("", REL_NS)
ET.register_namespace("", CT_NS)
ACTIVE_ACTIONS = {"/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/RichMediaExecute"}


def _ooxml_parts_to_remove(name: str) -> bool:
    lowered = name.lower().lstrip("/")
    return "vbaproject.bin" in lowered or "/embeddings/" in f"/{lowered}" or "/activex/" in f"/{lowered}"


def _clean_relationships(content: bytes, removed_parts: set[str]) -> tuple[bytes, bool]:
    root = ET.fromstring(content)
    changed = False
    for relationship in list(root):
        target = relationship.attrib.get("Target", "").replace("\\", "/")
        rel_type = relationship.attrib.get("Type", "").lower()
        if ("vbaproject" in rel_type or "oleobject" in rel_type or "package" in rel_type
                or "activex" in rel_type or "vbaproject.bin" in target.lower()
                or "/embeddings/" in f"/{target.lower().lstrip('/')}"
                or any(posixpath.basename(target).lower() == posixpath.basename(part).lower() for part in removed_parts)):
            root.remove(relationship)
            changed = True
    return (ET.tostring(root, encoding="utf-8", xml_declaration=True), True) if changed else (content, False)


def _clean_content_types(content: bytes, removed_parts: set[str]) -> tuple[bytes, bool]:
    root = ET.fromstring(content)
    changed = False
    macro_type_replacements = {
        "application/vnd.ms-word.document.macroenabled.main+xml": "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "application/vnd.ms-excel.sheet.macroenabled.main+xml": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml": "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    }
    for item in list(root):
        part_name = item.attrib.get("PartName", "").lower()
        if "vbaproject.bin" in part_name or "/embeddings/" in part_name or "/activex/" in part_name:
            root.remove(item)
            changed = True
            continue
        content_type = item.attrib.get("ContentType", "")
        replacement = macro_type_replacements.get(content_type.lower())
        if replacement:
            item.set("ContentType", replacement)
            changed = True
    return (ET.tostring(root, encoding="utf-8", xml_declaration=True), True) if changed else (content, False)


def sanitize_ooxml(data: bytes) -> tuple[bytes | None, list[str], str | None]:
    """Remove VBA, ActiveX and embedded OLE/package parts from OOXML ZIP files."""
    removed: list[str] = []
    try:
        out = io.BytesIO()
        with ZipFile(io.BytesIO(data)) as source, ZipFile(out, "w", ZIP_DEFLATED) as target:
            names = {item.filename for item in source.infolist()}
            removed_parts = {name for name in names if _ooxml_parts_to_remove(name)}
            removed.extend(sorted(removed_parts))
            for item in source.infolist():
                if item.filename in removed_parts:
                    continue
                content = source.read(item)
                lower_name = item.filename.lower()
                changed = False
                if lower_name.endswith(".rels"):
                    content, changed = _clean_relationships(content, removed_parts)
                    if changed:
                        removed.append(f"active relationships in {item.filename}")
                elif lower_name == "[content_types].xml":
                    content, changed = _clean_content_types(content, removed_parts)
                    if changed:
                        removed.append("active content type declarations")
                target.writestr(item, content)
        if not removed:
            return None, [], "No supported active content was found to remove."
        return out.getvalue(), removed, None
    except (BadZipFile, OSError, RuntimeError, ValueError, ET.ParseError) as exc:
        return None, [], f"Could not sanitize this Office package: {exc}"


def sanitize_pdf(data: bytes) -> tuple[bytes | None, list[str], str | None]:
    """Remove selected PDF active-content entries with pikepdf, if installed."""
    try:
        import pikepdf
    except ImportError:
        return None, [], "Install pikepdf to enable PDF sanitization."
    removed: list[str] = []
    try:
        with pikepdf.Pdf.open(io.BytesIO(data)) as pdf:
            root = pdf.Root
            for key in ("/OpenAction", "/AA"):
                if key in root:
                    del root[key]
                    removed.append(key)
            if "/Names" in root:
                names = root["/Names"]
                for key in ("/JavaScript", "/EmbeddedFiles"):
                    if key in names:
                        del names[key]
                        removed.append(f"/Names{key}")
                if not len(names):
                    del root["/Names"]
            for page in pdf.pages:
                if "/AA" in page:
                    del page["/AA"]
                    removed.append("page additional actions")
                if "/Annots" not in page:
                    continue
                for annotation in page["/Annots"]:
                    if "/AA" in annotation:
                        del annotation["/AA"]
                        removed.append("annotation additional actions")
                    if "/A" in annotation:
                        action = annotation["/A"]
                        if str(action.get("/S", "")) in ACTIVE_ACTIONS:
                            del annotation["/A"]
                            removed.append("annotation active action")
            output = io.BytesIO()
            pdf.save(output, object_stream_mode=pikepdf.ObjectStreamMode.generate)
        if not removed:
            return None, [], "No supported active content was found to remove."
        return output.getvalue(), removed, None
    except Exception as exc:
        return None, [], f"PDF sanitization failed: {exc}"
