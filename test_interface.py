"""Flux Tk real, invizibil. Token fictiv și fișiere temporare."""
import runpy
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_signing import fixture, CASES, TestSigner, SETTINGS


class InterfaceTests(unittest.TestCase):
    def test_batch(self):
        module = runpy.run_path(str(Path(__file__).with_name("pdf-e-sign.py")))
        app_cls = module["PDFSignerApp"]
        tk = module["tk"]
        token = TestSigner()
        token.logout = lambda: None
        with tempfile.TemporaryDirectory() as tmp, patch.object(app_cls, "_load_settings", return_value=SETTINGS):
            app = app_cls()
            self.addCleanup(app.destroy)
            app.attributes("-alpha", 0)
            app.update()
            errors = []
            app.report_callback_exception = lambda typ, val, tb: errors.append(val)
            def wait_for_worker():
                end = time.monotonic() + 30
                while app._working and time.monotonic() < end and not errors:
                    app.update()
                    time.sleep(.02)
                self.assertFalse(errors)
                self.assertFalse(app._working)

            path = Path(tmp) / "Document de test.pdf"
            path.write_bytes(fixture(CASES["crop"], 90))
            broken = Path(tmp) / "gol.pdf"
            broken.write_bytes(b"")
            for file in (path, broken):
                app.pdf_paths.append(str(file))
                app.listb.insert("end", file.name)
            app._load_pdf_preview(0)
            self.assertIsNotNone(app.viewport)
            app._load_pdf_preview(1)
            self.assertIsNone(app.viewport)
            self.assertFalse(app.canvas.find_all())
            app._delete_pdf(1)
            app.update()
            app._update_cert_dropdown([dict(cn="TEST ABC", token_label="Fake",
                                             cert_der=token.cert_der, slot=1, cka_id=(1,))])
            x, y = app.viewport.offset
            app._on_mouse_press(SimpleNamespace(x=x-1, y=y+5))
            app._on_mouse_release(SimpleNamespace(x=x+15, y=y+20))
            self.assertFalse(app.tasks)
            x1,y1,x2,y2 = map(round, app.viewport.to_screen((50,50,215,140)))
            app._on_mouse_press(SimpleNamespace(x=x2,y=y2))
            app._on_mouse_release(SimpleNamespace(x=x1,y=y1))
            self.assertEqual(len(app.tasks),1)
            self.assertEqual(len(app.canvas.find_withtag("sig_rect")),2)
            for _ in range(4):
                app._rotate_stamp()
            self.assertEqual(app.tasks[0].turn,0)
            def widgets(parent):
                for child in parent.winfo_children():
                    yield child
                    yield from widgets(child)

            initial_traces = app.pin_var.trace_info()
            with patch.dict(app_cls._worker.__globals__, HardwareTokenHSM=lambda *args: token), \
                    patch.object(module["messagebox"], "showinfo") as info, \
                    patch.object(module["messagebox"], "showwarning") as warn:
                for i in range(2):
                    app._start_batch()
                    app._review.attributes("-alpha",0)
                    wait_for_worker()
                    self.assertEqual(token.calls, 0)
                    dialog = app._review
                    entry = next(w for w in widgets(dialog) if isinstance(w, tk.Entry))
                    sign = next(w for w in widgets(dialog)
                                if isinstance(w, tk.Button) and w.cget("text").startswith("Semnează"))
                    self.assertTrue(entry.cget("show"))
                    self.assertEqual(sign.cget("state"), "disabled")
                    for geometry in ("800x640", "980x720", "580x540"):
                        dialog.geometry(geometry)
                        app.update()
                        for axis in ("x", "y"):
                            size = "width" if axis == "x" else "height"
                            def center(widget):
                                return (getattr(widget, "winfo_root" + axis)()
                                        + getattr(widget, "winfo_" + size)() / 2)
                            self.assertAlmostEqual(center(entry), center(dialog), delta=12)
                    entry.insert(0, "   ")
                    self.assertEqual(sign.cget("state"), "disabled")
                    sign.invoke()
                    self.assertFalse(app._working)
                    entry.delete(0, "end")
                    entry.insert(0, "fake")
                    self.assertEqual(sign.cget("state"), "normal")
                    if i == 0:
                        app._end_review()
                        self.assertFalse(app._busy)
                        self.assertFalse(app.pin_var.get())
                        self.assertEqual(app.pin_var.trace_info(), initial_traces)
                        continue
                    entry.delete(0, "end")
                    self.assertEqual(sign.cget("state"), "disabled")
                    app.pin_var.set("fake")
                    sign.invoke()
                    wait_for_worker()
                self.assertFalse(warn.called, warn.call_args)
                self.assertTrue(info.called)
            self.assertFalse(app._busy)
            self.assertFalse(app.pin_var.get())
            self.assertEqual(app.pin_var.trace_info(), initial_traces)
            self.assertEqual(token.calls,1)
            self.assertTrue((path.parent / "Semnate" / "Document de test_semnat.pdf").is_file())
            app._clear_all()
            self.assertFalse(app.tasks)
            self.assertIsNone(app.viewport)
            self.assertFalse(errors)


if __name__ == "__main__":
    unittest.main()
