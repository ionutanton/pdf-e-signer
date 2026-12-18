"""Semnare incrementală locală. Nu se modifică PDF-ul sursă."""
import asyncio
import datetime as dt
import hashlib
import os
import re
import tempfile
import uuid
from dataclasses import dataclass, replace
from io import BytesIO
from pathlib import Path

import fitz
from asn1crypto import x509 as asn_x509
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from PIL import Image, ImageChops, ImageStat
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfStrictReadError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.signers.pdf_byterange import PreparedByteRangeDigest
from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes
from pyhanko.sign.validation.generic_cms import validate_sig_integrity
from pyhanko.sign.validation.status import SignatureCoverageLevel

from signature_layout import VectorStyle, render, stamp_pdf, to_pdf, visual_rect, widget_box


@dataclass(frozen=True)
class SigningTask:
    pdf_path: str
    page_index: int
    box: tuple
    source_hash: bytes
    turn: int = 0  # rotație orară suplimentară, raportată la ecran
    repaired_path: str = ""
    repaired_hash: bytes = b""


@dataclass(frozen=True)
class Prepared:
    task: SigningTask
    field: str
    previous: tuple
    cert: bytes
    when: dt.datetime
    digest: PreparedByteRangeDigest
    revision: bytes
    preview: Image.Image
    appearance_hash: bytes


def fingerprint(data):
    return hashlib.sha256(data).digest()


def _read_source(task):
    data = Path(task.pdf_path).read_bytes()
    if fingerprint(data) != task.source_hash:
        raise ValueError("Fișierul s-a schimbat după selecție. Reîncărcați și redesenați chenarul.")
    if task.repaired_path:
        data = Path(task.repaired_path).read_bytes()
        if fingerprint(data) != task.repaired_hash:
            raise ValueError("Copia reparată a fost modificată. Verificați documentul din nou.")
    return data


class RepairablePageMode(ValueError):
    """Numai declarația duplicată de afișare din catalogul unei planșe nesemnate."""


def _correct_page_mode(data):
    if b"/ByteRange" in data:
        raise ValueError("Reparare exclusă. Documentul conține indicii de semnare.")
    first = b"/PageMode /UseOC"
    second = b"/PageMode /UseThumbs"
    if (data.count(b"/PageMode") != 2 or data.count(first) != 1 or data.count(second) != 1
            or data.index(first) >= data.index(second)):
        raise ValueError("Structură /PageMode necunoscută. Reexportați PDF-ul din aplicația sursă.")
    with fitz.open(stream=data, filetype="pdf") as doc:
        if (doc.needs_pass or doc.is_repaired or doc.version_count != 1
                or doc.get_sigflags() > 0
                or any(k in doc.xref_get_keys(doc.pdf_catalog()) for k in ("AcroForm", "Perms"))
                or any(w.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE for pg in doc for w in pg.widgets())):
            raise ValueError("Reparare exclusă pentru PDF-uri semnate, cu formulare, revizii sau structură incertă.")
        root = doc.pdf_catalog()
        # Ambele declarații trebuie să fie în obiectul catalog, nu în conținutul paginii.
        start = re.search(rb"(?m)^" + str(root).encode() + rb" 0 obj\s*<<\s*/Type\s*/Catalog\b", data)
        if not start or not (start.end() < data.index(first) < data.index(second) < data.find(b"endobj", start.end())):
            raise ValueError("Nu se poate confirma locul dublurii în catalog.")
        fixed = data.replace(first, b" " * len(first))
        reader = PdfFileReader(BytesIO(fixed), strict=True)
        if reader.embedded_signatures or str(reader.root["/PageMode"]) != "/UseThumbs":
            raise ValueError("Nu se poate confirma că PDF-ul este nesemnat și reparabil.")
        with fitz.open(stream=fixed, filetype="pdf") as result:
            keys = set(doc.xref_get_keys(root))
            if (result.is_repaired or len(doc) != len(result) or result.pdf_catalog() != root
                    or set(result.xref_get_keys(root)) != keys
                    or any(doc.xref_get_key(root, k) != result.xref_get_key(root, k) for k in keys)):
                raise ValueError("Catalogul diferă după corecție.")
            for before, after in zip(doc, result):
                scale = min(1.5, 4096 / max(before.rect.width, before.rect.height))
                matrix = fitz.Matrix(scale, scale)
                if (before.rect != after.rect or before.get_pixmap(matrix=matrix).digest
                        != after.get_pixmap(matrix=matrix).digest):
                    raise ValueError("Aspectul paginii diferă după corecție.")
    return fixed


def prepare_for_review(task, settings, cert_der):
    try:
        return prepare(task, settings, cert_der)
    except PdfStrictReadError as exc:
        if task.repaired_path or "Multiple definitions in dictionary" not in str(exc) or not str(exc).endswith("key /PageMode"):
            raise
        _correct_page_mode(_read_source(task))
        raise RepairablePageMode("Opțiunea de afișare /PageMode apare de două ori. "
                                 "Puteți repara o copie nesemnată.") from exc


def repair_copy(task):
    if task.repaired_path:
        raise ValueError("Există deja o copie reparată.")
    fixed = _correct_page_mode(_read_source(task))
    path = Path(task.pdf_path)
    folder = path.parent / "Reparate"
    folder.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=folder, suffix=".tmp", delete=False) as handle:
        temp = Path(handle.name)
    try:
        temp.write_bytes(fixed)
        if temp.read_bytes() != fixed:
            raise ValueError("Copia salvată nu corespunde corecției.")
        dest = _publish(temp, folder, path.stem, "_reparat")
    finally:
        temp.unlink(missing_ok=True)
    return replace(task, repaired_path=str(dest), repaired_hash=fingerprint(fixed))


def certificate_name(cert_der):
    cert = x509.load_der_x509_certificate(cert_der)
    now = dt.datetime.now(dt.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise ValueError("Certificatul nu este în perioada de valabilitate.")
    if not isinstance(cert.public_key(), rsa.RSAPublicKey):
        raise ValueError("Acest driver de semnare acceptă doar chei RSA.")
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage and not (usage.digital_signature or usage.content_commitment):
        raise ValueError("Certificatul selectat nu permite semnarea documentelor.")
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return names[0].value if names else cert.subject.rfc4514_string()


class TokenSigner(signers.Signer):
    def __init__(self, cert_der, token=None):
        super().__init__(signing_cert=asn_x509.Certificate.load(cert_der))
        self.token = token

    async def async_sign_raw(self, data, digest_algorithm, dry_run=False):
        if dry_run:
            return bytes((self.signing_cert.public_key.bit_size + 7) // 8)
        if self.token is None or digest_algorithm != "sha256":
            raise ValueError("Token indisponibil sau algoritm neacceptat.")
        return self.token.sign(data, digest_algorithm)


def _check_hybrid(reader):
    """Acceptăm numai indexul suplimentar fără redefiniri din exporturile Office."""
    for i in range(reader.total_revisions):
        section = reader.xrefs.get_xref_data(i)
        if not section.hybrid:
            continue
        error = ValueError("Tabele PDF hibride ambigue. Reexportați documentul sursă.")
        if i != 1 or section.explicit_refs_in_revision:
            raise error
        base = reader.xrefs.get_xref_data(0)
        extra = section.hybrid.xref_data
        if base.hybrid or extra.freed or base.xrefs_in_objstm:
            raise error
        for key, entry in extra.standard_xrefs.items():
            if base.standard_xrefs.get(key) != entry and not (
                key in base.freed and key in extra.obj_streams_used
            ):
                raise error
        if not set(extra.xrefs_in_objstm).issubset(base.freed):
            raise error


def _reader(data):
    try:
        reader = PdfFileReader(BytesIO(data))
    except PdfStrictReadError as exc:
        # Unele PDF-uri liniarizate Adobe au o intrare liberă de generație 0.
        # Nu se repară și nu se rescrie documentul. Verificările CMS și diff rămân active.
        if "free xref with next generation 0" not in str(exc) or b"/Linearized" not in data[:1024]:
            raise
        reader = PdfFileReader(BytesIO(data), strict=False)
    if reader.xrefs.hybrid_xrefs_present:
        _check_hybrid(reader)
        reader = PdfFileReader(BytesIO(data), strict=False)
    return reader


def _check_signature(sig, data, target):
    if sig.sig_object.get("/SubFilter") not in ("/adbe.pkcs7.detached", "/ETSI.CAdES.detached"):
        raise ValueError("Tip de semnătură sau marcă temporală neverificabilă local.")
    start, size, offset, length = sig.byte_range
    end = offset + length
    if (start != 0 or not 0 < size < offset < end <= len(data)
            or data[size:offset].lower() != b"<" + sig.pkcs7_content.hex().encode() + b">"):
        raise ValueError("Semnătură existentă deteriorată (ByteRange). Folosiți originalul.")
    intact, valid = validate_sig_integrity(sig.signer_info, sig.signer_cert, "data", sig.compute_digest())
    if not intact or not valid:
        raise ValueError("Semnătură digitală nevalidă. Verificați originalul.")
    # În PDF-urile liniarizate prima revizie are două secțiuni xref.
    # Corelăm ambele cu sfârșitul semnat, fără a sări verificarea modificărilor.
    if sig.signed_revision == 0 and sig.reader.total_revisions > 1:
        linear = re.search(rb"/Linearized\s+[\d.]+\s*/L\s+(\d+)\b", data[:1024])
        if linear and int(linear[1]) == end:
            sig.signed_revision = 1
    sig.compute_integrity_info()
    if sig.coverage < SignatureCoverageLevel.ENTIRE_REVISION or not sig.summarise_integrity_info()["docmdp_ok"]:
        raise ValueError("Revizie incompletă ori modificări nepermise după semnare.")
    if target and (sig.docmdp_level == fields.MDPPerm.NO_CHANGES
                   or (sig.fieldmdp and sig.fieldmdp.is_locked(target))):
        raise ValueError("Documentul sau câmpul este blocat de semnătura anterioară.")
    return sig.field_name, tuple(sig.byte_range), fingerprint(sig.pkcs7_content)


def audit(reader, data, target=None):
    if reader.encrypted:
        raise ValueError("Document protejat. Semnarea documentelor criptate nu este acceptată.")
    signatures = reader.embedded_signatures
    if reader.root.get("/Perms", {}).get("/DocMDP") and not any(s.docmdp_level for s in signatures):
        raise ValueError("Certificare PDF neverificabilă.")
    return tuple(_check_signature(sig, data, target) for sig in signatures)


def _close(a, b):
    return max(abs(x-y) for x, y in zip(a, b)) <= 0.1


def _appearance(data, task, field):
    with fitz.open(stream=data, filetype="pdf") as doc:
        page = doc[task.page_index]
        matches = [w for w in page.widgets() if w.field_name == field and w.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE]
        if len(matches) != 1 or not _close(widget_box(page, matches[0]), task.box):
            raise ValueError("Poziția câmpului rezultat diferă de selecție.")
        if doc.xref_get_key(matches[0].xref, "AP/N")[0] != "xref":
            raise ValueError("Câmp fără aspect vizibil.")
        rect = fitz.Rect(task.box)
        image = render(page, rect)
        w, h = rect.width * 3, rect.height * 3
        x = max(0, min(rect.x0 - rect.width, page.rect.width - w))
        y = max(0, min(rect.y0 - rect.height, page.rect.height - h))
        detail = render(page, fitz.Rect(x, y, x+w, y+h) & page.rect, 960, 540)
        return image, detail


def _verify_layout(rendered, stamp, turn):
    with fitz.open(stream=stamp, filetype="pdf") as doc:
        page = doc[0]
        page.set_rotation(turn)
        expected = render(page, page.rect)
    # Marginea poate avea un pixel suplimentar din rotunjirea decupajului.
    size = (240, 100)
    actual = rendered.resize(size).crop((4, 5, 236, 95))
    reference = expected.resize(size).crop((4, 5, 236, 95))
    if max(ImageStat.Stat(ImageChops.difference(actual, reference)).mean) > 15:
        raise ValueError("Aspectul randat diferă de machetă. Verificați amplasarea.")


def prepare(task, settings, cert_der):
    """Produce revizia cu spațiu rezervat pentru CMS, fără acces la token."""
    name = certificate_name(cert_der)
    data = _read_source(task)
    rect = fitz.Rect(task.box)
    if task.turn not in (0, 90, 180, 270):
        raise ValueError("Rotație neacceptată.")
    field = "Semnatura_" + uuid.uuid4().hex
    existing = False
    when = dt.datetime.now().astimezone()
    with fitz.open(stream=data, filetype="pdf") as doc:
        if doc.needs_pass or doc.is_repaired or not 0 <= task.page_index < len(doc):
            raise ValueError("PDF protejat, reparat sau cu pagină lipsă.")
        page = doc[task.page_index]
        box = to_pdf(page, rect)
        if not _close(visual_rect(page, box), rect):
            raise ValueError("Geometria paginii nu permite plasarea sigură.")
        for w in page.widgets():
            if w.field_type != fitz.PDF_WIDGET_TYPE_SIGNATURE:
                continue
            other = widget_box(page, w)
            if not rect.intersects(other):
                continue
            if not w.is_signed and _close(other, rect) and not existing:
                field, existing = w.field_name, True
                flag_type, flags = doc.xref_get_key(w.xref, "F")
                if w.field_flags & 1 or (flag_type == "int" and int(flags) & 123):
                    raise ValueError("Câmp ascuns, blocat sau cu rotație independentă.")
            else:
                raise ValueError("Chenarul intersectează o semnătură. Alegeți o zonă liberă.")
        angle = (page.rotation - task.turn) % 360
    reader = _reader(data)
    previous = audit(reader, data, field)
    if existing and not any(n == field for n, _, _ in fields.enumerate_sig_fields(reader, filled_status=False)):
        raise ValueError("Câmpul nu este disponibil în formular.")
    if not existing and any(s.docmdp_level is not None for s in reader.embedded_signatures):
        raise ValueError("PDF certificat. Selectați un câmp de semnătură liber existent.")
    width, height = (rect.height, rect.width) if task.turn % 180 else (rect.width, rect.height)
    stamp = stamp_pdf(width, height, settings, name, when)
    spec = None if existing else fields.SigFieldSpec(field, on_page=task.page_index, box=tuple(box))
    meta = signers.PdfSignatureMetadata(field_name=field, md_algorithm="sha256",
                                        location=settings["location"], reason=settings["reason"],
                                        contact_info=settings["contact"])
    signer = signers.PdfSigner(meta, TokenSigner(cert_der), stamp_style=VectorStyle(stamp, angle),
                               new_field_spec=spec)
    writer = IncrementalPdfFileWriter(reader.stream, prev=reader, strict=reader.strict)
    digest, _, stream = asyncio.run(signer.async_digest_doc_for_signing(
        writer, existing_fields_only=existing, bytes_reserved=32768))
    unsigned = stream.getvalue()
    if not unsigned.startswith(data):
        raise ValueError("Scrierea incrementală a eșuat.")
    image, preview = _appearance(unsigned, task, field)
    _verify_layout(image, stamp, task.turn)
    return Prepared(task, field, previous, cert_der, when, digest, unsigned[len(data):],
                    preview, fingerprint(image.tobytes()))


def _verify_result(plan, data, source):
    if not data.startswith(source):
        raise ValueError("Originalul nu a fost păstrat.")
    reader = _reader(data)
    signatures = audit(reader, data)
    if (len(signatures) != len(plan.previous) + 1 or signatures[:-1] != plan.previous
            or signatures[-1][0] != plan.field
            or reader.embedded_signatures[-1].coverage != SignatureCoverageLevel.ENTIRE_FILE
            or reader.embedded_signatures[-1].signer_cert.dump() != plan.cert):
        raise ValueError("Semnăturile din fișierul rezultat nu corespund.")
    image, _ = _appearance(data, plan.task, plan.field)
    if fingerprint(image.tobytes()) != plan.appearance_hash:
        raise ValueError("Aspectul rezultat diferă de cel aprobat.")


def _publish(temp, folder, stem, suffix="_semnat"):
    for n in range(1, 10001):
        dest = folder / (f"{stem}{suffix}" + (f"_{n}" if n > 1 else "") + ".pdf")
        try:
            if os.name == "nt":
                os.rename(temp, dest)  # Windows refuză înlocuirea destinației.
            else:
                os.link(temp, dest)
            return dest
        except FileExistsError:
            continue
    raise FileExistsError("Nu s-a găsit un nume liber pentru rezultat.")


def sign_prepared(plan, token):
    """Un apel RSA la token, apoi verificare de pe disc înainte de publicare."""
    source = _read_source(plan.task)
    if token.cert_der != plan.cert:
        raise ValueError("Certificatul din token diferă de cel din previzualizare.")
    certificate_name(token.cert_der)
    path = Path(plan.task.pdf_path)
    folder = path.parent / "Semnate"
    folder.mkdir(exist_ok=True)
    stream = BytesIO(source + plan.revision)
    signer = TokenSigner(plan.cert, token)
    signature = asyncio.run(signer.async_sign(
        plan.digest.document_digest, "sha256",
        signed_attr_settings=PdfCMSSignedAttributes(signing_time=plan.when)))
    plan.digest.fill_with_cms(stream, signature)
    handle = tempfile.NamedTemporaryFile(dir=folder, suffix=".tmp", delete=False)
    temp = Path(handle.name)
    try:
        with handle:
            handle.write(stream.getbuffer())
            handle.flush()
            os.fsync(handle.fileno())
        _verify_result(plan, temp.read_bytes(), source)
        return _publish(temp, folder, path.stem)
    finally:
        temp.unlink(missing_ok=True)
