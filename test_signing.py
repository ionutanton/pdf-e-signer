"""Teste fără token. Folosește exclusiv o cheie efemeră și copii temporare."""
import datetime as dt
import logging
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import fitz
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from PIL import Image, ImageChops

from pdf_signing import SigningTask, fingerprint, prepare, sign_prepared
from signature_layout import Viewport, stamp_pdf
from pdf_signing import prepare_for_review, repair_copy, RepairablePageMode

SETTINGS = dict(contact="", location="București", reason="Aprobat", bg_color="#4abfff",
                outline_color="#09203d", border=0, display_cn=True, display_date=False,
                display_reason=False, display_location=False, display_contact=False,
                fontsize=10, textalign="left", linespacing=1.2, lbl_cn="", lbl_date="",
                lbl_reason="Motiv:", lbl_loc="", lbl_contact="", use_image=False, image_path="")


# PDF /MediaBox, /CropBox, /UserUnit și transformarea lăsată în conținut.
CASES = {
    "standard": ("[0 0 600 800]", None, 1, ""),
    "crop": ("[0 0 600 800]", "[55 60 540 720]", 1, ""),
    "centrat": ("[-300 -400 300 400]", None, 1, ""),
    "scara": ("[0 0 600 800]", None, 2, ""),
    "combinat": ("[-300 -400 300 400]", "[-260 -370 240 350]", 2, ""),
    "continut_cm": ("[0 0 600 800]", None, 1, "0 1 -1 0 600 0 cm"),
}
ROTATIONS = (0, 90, 180, 270)


def fixture(spec, rotation, inherited=False):
    media, crop, unit, cm = spec
    with fitz.open() as doc:
        page = doc.new_page(width=600, height=800)
        for k, v in (("MediaBox", media), ("CropBox", crop), ("UserUnit", str(unit)), ("Rotate", str(rotation))):
            if v is not None:
                doc.xref_set_key(page.xref, k, v)
        if inherited:
            doc.xref_set_key(page.xref, "Rotate", "null")
            parent = int(doc.xref_get_key(page.xref, "Parent")[1].split()[0])
            doc.xref_set_key(parent, "Rotate", str(rotation))
        if cm:
            x = doc.get_new_xref()
            doc.update_object(x, "<<>>")
            doc.update_stream(x, (cm + "\n0 0 5 5 re f\n").encode())
            page.set_contents(x)
        return doc.tobytes()


def duplicate_page_mode():
    with fitz.open() as doc:
        doc.new_page()
        doc.xref_set_key(doc.pdf_catalog(), "Dummy", "/" + "X"*60)
        marker = b"/Dummy/" + b"X"*60
        return doc.tobytes().replace(marker, b"/PageMode /UseOC /PageMode /UseThumbs".ljust(len(marker)))


class TestSigner:
    """Cheia se generează doar în RAM. Nicio sesiune PKCS#11."""
    def __init__(self):
        self.calls = 0
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "TEST ABC")])
        now = dt.datetime.now(dt.timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(101)
                     .not_valid_before(now-dt.timedelta(minutes=1))
                     .not_valid_after(now+dt.timedelta(days=1)).sign(self.key, hashes.SHA256()))
        self.cert_der = self.cert.public_bytes(serialization.Encoding.DER)

    def certificate(self):
        return self.cert_der, self.cert_der

    def sign(self, data, algo):
        self.calls += 1
        assert algo == "sha256"
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def raster(path, poppler=False):
    if poppler:
        prefix = str(path.with_suffix(""))
        subprocess.run(["pdftoppm", "-r", "72", "-cropbox", "-singlefile", "-png", str(path), prefix], check=True, capture_output=True)
        with Image.open(prefix+".png") as im:
            return im.convert("RGB")
    with fitz.open(path) as d:
        pix = d[0].get_pixmap()
        return Image.frombytes("RGB", (pix.width, pix.height), pix.samples)


def inspect_render(im, rect, visible):
    # Poppler poate raporta alți pixeli/punct pentru /UserUnit.
    sx, sy = im.width / visible.width, im.height / visible.height
    target = tuple(round(v * s) for v,s in zip(rect, (sx, sy, sx, sy)))
    red, green, blue = im.split()
    mask = ImageChops.subtract(blue, red).point(lambda v: 255 if v > 150 else 0)
    actual = mask.getbbox()
    if not actual:
        return "absent"
    if any(abs(a-b)>2 for a,b in zip(actual, target)):
        return "deplasat"
    # Text închis asimetric, în stânga sus. Verifică poziția și direcția generală.
    x0,y0,x1,y1 = actual
    core = green.crop((x0+1,y0+1,x1-1,y1-1))
    bounds = core.point(lambda v: 255 if v<145 else 0).getbbox()
    if not bounds:
        return "fara_text"
    l,t,r,b = bounds
    return "ok" if r < core.width*.55 and b < core.height*.5 and r-l > 2*(b-t) else "orientare"


class SigningTests(unittest.TestCase):
    def test_auto_font(self):
        def measure(w, h, **options):
            data = stamp_pdf(w, h, dict(SETTINGS, **options), "Ștefan Popescu", dt.datetime.now())
            with fitz.open(stream=data, filetype="pdf") as doc:
                page = doc[0]
                spans = [s for b in page.get_text("dict")["blocks"]
                         for line in b["lines"] for s in line["spans"]]
                self.assertEqual(" ".join(s["text"] for s in spans), "Ștefan Popescu")
                for span in spans:
                    self.assertTrue(page.rect.contains(fitz.Rect(span["bbox"])))
                return spans[0]["size"]
        self.assertLess(measure(45, 50), measure(160, 50))
        self.assertLess(measure(160, 15), measure(160, 50))
        self.assertEqual(measure(400, 200), 36)
        self.assertEqual(measure(200, 80, auto_font=False), 10)
        with self.assertRaisesRegex(ValueError, "4 pt"):
            measure(10, 10)

    @classmethod
    def setUpClass(cls):
        cls.token = TestSigner()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "plan.pdf"

    def task(self, data, box=(20, 20, 180, 80), turn=0):
        self.path.write_bytes(data)
        return SigningTask(str(self.path), 0, tuple(box), fingerprint(data), turn)

    def test_repair(self):
        original = duplicate_page_mode()
        task = self.task(original)
        with self.assertRaises(RepairablePageMode):
            prepare_for_review(task, SETTINGS, self.token.cert_der)
        repaired = repair_copy(task)
        copy = Path(repaired.repaired_path)
        self.assertNotEqual(repair_copy(task).repaired_path, str(copy))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(copy.read_bytes(), original.replace(b"/PageMode /UseOC", b" "*16))
        plan = prepare_for_review(repaired, SETTINGS, self.token.cert_der)
        signed = sign_prepared(plan, self.token).read_bytes()
        self.assertTrue(signed.startswith(copy.read_bytes()))
        calls = self.token.calls
        copy.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "modificată"):
            sign_prepared(plan, self.token)
        self.assertEqual(calls, self.token.calls)
        self.path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "schimbat"):
            repair_copy(task)
        # Reintroducem dublura într-o copie de test cu o revizie semnată.
        already_signed = original + signed[len(original):]
        with self.assertRaisesRegex(ValueError, "exclusă"):
            repair_copy(self.task(already_signed))
        self.assertEqual(self.path.read_bytes(), already_signed)
        self.assertEqual(len(list(copy.parent.glob("*.pdf"))), 2)

    def verify_case(self, data, x, y):
        with fitz.open(stream=data, filetype="pdf") as doc:
            v = doc[0].rect
        l, t = (v.width-185 if x else 10), (v.height-105 if y else 10)
        rect = fitz.Rect(l, t, l+160, t+60)
        task = self.task(data, rect)
        calls = self.token.calls
        # inspect_render folosește textul fix din stânga sus ca reper de orientare.
        prepared = prepare(task, dict(SETTINGS, auto_font=False), self.token.cert_der)
        self.assertEqual(self.token.calls, calls)
        output = sign_prepared(prepared, self.token)
        self.assertEqual(self.token.calls, calls+1)
        self.assertTrue(output.read_bytes().startswith(data))
        self.assertEqual(inspect_render(raster(output), rect, v), "ok")
        if shutil.which("pdftoppm"):
            self.assertEqual(inspect_render(raster(output, True), rect, v), "ok")

    def test_geometry(self):
        for name, spec in CASES.items():
            for angle in ROTATIONS:
                with self.subTest(case=name, angle=angle):
                    self.verify_case(fixture(spec, angle), True, True)
        for angle, inherited in ((-90, False), (450, False), (270, True)):
            for corner in range(4):
                with self.subTest(angle=angle, corner=corner):
                    self.verify_case(fixture(CASES["crop"], angle, inherited), corner & 1, corner & 2)

    def test_invalid_selection(self):
        for angle, box in ((45,(20,20,180,80)), (0,(-20,10,140,70)), (0,(20,20,20,20)),
                           (0,(20,20,32,28)), (0,(20,20,180,29))):
            with self.assertRaises(ValueError):
                prepare(self.task(fixture(CASES["standard"], angle), box), SETTINGS, self.token.cert_der)
        viewport = Viewport((100, 25), (333, 445), (595.28, 841.89))
        for start,end in [((99,25),(200,75)), ((120,25),(120,25)), ((150,50),(434,55))]:
            with self.assertRaises(ValueError):
                viewport.selection(start, end)
        self.assertEqual(viewport.to_screen(viewport.selection((433,470),(100,25))), (100,25,433,470))

    def test_logo_and_turn(self):
        logo = self.path.with_suffix(".png")
        Image.new("RGB", (95,36), "green").save(logo)
        settings = dict(SETTINGS, use_image=True, image_path=str(logo), display_location=True)
        for angle in ROTATIONS:
            box = (20,20,90,220) if angle % 180 else (20,20,220,90)
            task = self.task(fixture(CASES["crop"], 270), box, angle)
            plan = prepare(task, settings, self.token.cert_der)
            sign_prepared(plan, self.token)
        with self.assertRaisesRegex(ValueError, "Siglă"):
            prepare(task, dict(settings, image_path=""), self.token.cert_der)
        stamp = stamp_pdf(200, 80, settings, "Ștefan Țăran", dt.datetime.now())
        with fitz.open(stream=stamp, filetype="pdf") as doc:
            self.assertIn("Ștefan Țăran", " ".join(doc[0].get_text().split()))
            self.assertIn("București", doc[0].get_text())

    def certified(self, permission, lock=False):
        from io import BytesIO
        from pyhanko.sign import fields, signers
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pdf_signing import TokenSigner

        writer = IncrementalPdfFileWriter(BytesIO(fixture(CASES["standard"], 0)))
        fields.append_signature_field(writer, fields.SigFieldSpec("Liber", box=(20,620,180,680)))
        rule = fields.FieldMDPSpec(fields.FieldMDPAction.INCLUDE, ["Liber"]) if lock else None
        fields.append_signature_field(writer, fields.SigFieldSpec("Prima", field_mdp_spec=rule))
        meta = signers.PdfSignatureMetadata(field_name="Prima", certify=True, md_algorithm="sha256",
                                            docmdp_permissions=permission)
        signer = signers.PdfSigner(meta, TokenSigner(self.token.cert_der, self.token))
        return signer.sign_pdf(writer, bytes_reserved=32768, existing_fields_only=True).getvalue()

    def test_permissions(self):
        from pyhanko.sign.fields import MDPPerm
        for perm, lock in ((MDPPerm.NO_CHANGES, False), (MDPPerm.FILL_FORMS, True)):
            data = self.certified(perm, lock)
            calls = self.token.calls
            with self.assertRaisesRegex(ValueError, "blocat"):
                prepare(self.task(data, (20,120,180,180)), SETTINGS, self.token.cert_der)
            self.assertEqual(self.token.calls, calls)
        data = self.certified(MDPPerm.FILL_FORMS)
        with self.assertRaisesRegex(ValueError, "certificat"):
            prepare(self.task(data), SETTINGS, self.token.cert_der)
        plan = prepare(self.task(data, (20,120,180,180)), SETTINGS, self.token.cert_der)
        self.assertEqual(plan.field, "Liber")
        self.assertEqual(len(plan.previous), 1)
        self.assertTrue(sign_prepared(plan, self.token).read_bytes().startswith(data))

    def test_failed_token_no_output(self):
        task = self.task(fixture(CASES["standard"], 0))
        plan = prepare(task, SETTINGS, self.token.cert_der)
        bad = TestSigner()
        with self.assertRaisesRegex(ValueError, "diferă"):
            sign_prepared(plan, bad)
        bad.cert_der = self.token.cert_der
        with self.assertRaises(Exception):
            sign_prepared(plan, bad)
        self.assertFalse(list((self.path.parent / "Semnate").glob("*")))

    def test_integrity_and_collision(self):
        task = self.task(fixture(CASES["standard"], 0))
        plan = prepare(task, SETTINGS, self.token.cert_der)
        first = sign_prepared(plan, self.token)
        original = first.read_bytes()
        other = sign_prepared(plan, self.token)
        self.assertNotEqual(first, other)
        self.assertEqual(first.read_bytes(), original)
        again = self.task(original, (20,120,180,180))
        next_plan = prepare(again, SETTINGS, self.token.cert_der)
        self.assertEqual(len(next_plan.previous), 1)
        second = sign_prepared(next_plan, self.token)
        self.assertTrue(second.read_bytes().startswith(original))
        with self.assertRaisesRegex(ValueError, "intersectează"):
            prepare(self.task(original), SETTINGS, self.token.cert_der)
        self.path.write_bytes(original.replace(b"%PDF-1.", b"%PDF-2.", 1))
        with self.assertRaisesRegex(ValueError, "schimbat"):
            sign_prepared(next_plan, self.token)
        with self.assertRaises(ValueError):
            prepare(self.task(self.path.read_bytes(), (20,120,180,180)), SETTINGS, self.token.cert_der)


if __name__ == "__main__":
    logging.disable(logging.WARNING)
    unittest.main()
