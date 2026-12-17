"""Test local pe copii. Nu folosește tokenul și nu păstrează PDF-urile create."""
import logging
from pathlib import Path
import shutil
import tempfile

import fitz
from PIL import Image, ImageStat

from pdf_signing import SigningTask, fingerprint, prepare, sign_prepared
from test_signing import SETTINGS, TestSigner
from signature_layout import widget_box


def run(folder):
    logging.disable(logging.WARNING)
    files = sorted(folder.rglob("*.pdf"))
    if not files:
        raise ValueError("Nu există PDF-uri de test.")
    snapshots = {path: fingerprint(path.read_bytes()) for path in files}
    token = TestSigner()
    signed = preserved = blocked = failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        logo = Path(tmp) / "test.png"
        Image.new("RGB", (78, 42), "#007f48").save(logo)
        settings = dict(SETTINGS, use_image=True, image_path=str(logo), fontsize=7,
                        display_reason=True, display_date=True, display_location=True)
        for i, path in enumerate(files):
            copy = Path(tmp) / f"test_{i:02}.pdf"
            shutil.copyfile(path, copy)
            with fitz.open(copy) as doc:
                page = doc[-1]
                width, height = page.rect.width, page.rect.height
                regions = [widget_box(page, w) for w in page.widgets() if w.field_type == 6]
                box = next(fitz.Rect(x,y,x+225,y+75) for y in (height-90,15,height/2)
                           for x in (width-240,15) if not any(r.intersects((x,y,x+225,y+75)) for r in regions))
                task = SigningTask(str(copy), page.number, tuple(box), snapshots[path])
                print(f"{i:02} p.{page.number+1} {page.rotation:3}°", end=" ", flush=True)
            calls = token.calls
            try:
                plan = prepare(task, settings, token.cert_der)
                result = sign_prepared(plan, token)
                assert result.read_bytes().startswith(path.read_bytes())
                assert token.calls == calls + 1
                with fitz.open(result) as doc:
                    assert sum(w.is_signed for p in doc for w in p.widgets() if w.field_type == 6) == len(plan.previous)+1
                if shutil.which("pdftoppm"):
                    # Motor independent de PyMuPDF. Ultima pagină din fișier.
                    import subprocess
                    prefix = str(result.with_suffix(""))
                    subprocess.run(["pdftoppm","-f",str(task.page_index+1),"-l",str(task.page_index+1),
                                    "-singlefile","-cropbox","-r","72","-png",str(result),prefix],
                                   capture_output=True, check=True)
                    with Image.open(prefix+".png") as im:
                        x, y = round(box.x0), round(box.y0)
                        logo_pixel = im.getpixel((x+55,y+37))
                        background = im.getpixel((x+214,y+65))
                        assert max(abs(a-b) for a,b in zip(logo_pixel,(0,127,72))) < 8, logo_pixel
                        assert max(abs(a-b) for a,b in zip(background,(74,191,255))) < 8, background
                        dark = im.crop((x+114,y+2,x+220,y+55)).convert("L")
                        assert ImageStat.Stat(dark).extrema[0][0] < 110
                signed += 1
                preserved += len(plan.previous)
                print("OK", len(plan.previous), "+ 1")
            except Exception as exc:
                if ("deteriorată (ByteRange)" in str(exc) or "digitală nevalidă" in str(exc)) and token.calls == calls:
                    print("BLOCAT", exc)
                    blocked += 1
                else:
                    failed += 1
                    print("EROARE", type(exc).__name__, exc)
    assert snapshots == {p:fingerprint(p.read_bytes()) for p in sorted(folder.rglob("*.pdf"))}
    print(f"Total {len(files)}, semnate {signed}, semnături păstrate {preserved}, blocate {blocked}, erori {failed}. Surse intacte.")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    run(Path(__file__).parent / "tst")
