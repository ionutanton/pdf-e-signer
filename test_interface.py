"""Flux Tk real, invizibil. Token fictiv și fișiere temporare."""
import runpy
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_signing import duplicate_page_mode, fixture, CASES, TestSigner, SETTINGS


class InterfaceTests(unittest.TestCase):
    @staticmethod
    def close_app(app):
        # Două instanțe Tk succesive împart coada de evenimente Tcl.
        for job in app.tk.splitlist(app.tk.call("after", "info")):
            app.tk.call("after", "cancel", job)
        app.destroy()

    def test_repair_review(self):
        module = runpy.run_path(str(Path(__file__).with_name("pdf-e-sign.py")))
        cls, tk = module["PDFSignerApp"], module["tk"]
        token = TestSigner()
        with tempfile.TemporaryDirectory() as tmp, patch.object(cls, "_load_settings", return_value=SETTINGS), \
                patch.object(module["messagebox"], "showinfo") as info:
            app = cls()
            self.addCleanup(self.close_app, app)
            app.attributes("-alpha", 0)
            app.update()
            errors = []
            app.report_callback_exception = lambda typ, val, tb: errors.append(val)
            app._update_cert_dropdown([dict(cn="TEST ABC", token_label="Fake",
                                             cert_der=token.cert_der, slot=1, cka_id=(1,))])

            def widgets(parent):
                for child in parent.winfo_children():
                    yield child
                    yield from widgets(child)

            def wait():
                limit = time.monotonic() + 15
                while app._working and time.monotonic() < limit and not errors:
                    app.update()
                    time.sleep(.02)
                app.update()
                self.assertFalse(errors)
                self.assertFalse(app._working)

            self.assertTrue(app.auto_repair.get())
            for auto in (False, True):
                info.reset_mock()
                path = Path(tmp) / f"plan-{auto}.pdf"
                data = duplicate_page_mode()
                path.write_bytes(data)
                app.pdf_paths.append(str(path))
                app.listb.insert("end", path.name)
                app.tasks.append(module["SigningTask"](str(path), 0, (20,20,180,80), module["fingerprint"](data)))
                app.auto_repair.set(auto)
                app._start_batch()
                wait()
                if not auto:
                    self.assertFalse((path.parent / "Reparate").exists())
                    repair = next(w for w in widgets(app._review) if isinstance(w,tk.Button)
                                  and w.cget("text") == "Repară documentele blocate")
                    repair.invoke()
                    wait()
                self.assertTrue(info.called)
                self.assertEqual(len(list((path.parent / "Reparate").glob("*.pdf"))), 1+int(auto))
                files = next(w for w in widgets(app._review) if isinstance(w,tk.Listbox))
                self.assertTrue(all("copie reparată" in row for row in files.get(0, "end")))
                self.assertEqual(path.read_bytes(), data)
                self.assertTrue(Path(app._report[str(path)][-1]).is_file())
                self.assertEqual(app._report[str(path)][1], "Pregătit")
                self.assertEqual(token.calls, 0)
                app._end_review()
                self.assertFalse(app.pin_var.trace_info())

    def test_rotated_page_and_scroll(self):
        import fitz
        from pdf_signing import prepare, sign_prepared
        from signature_layout import widget_box

        module = runpy.run_path(str(Path(__file__).with_name("pdf-e-sign.py")))
        cls = module["PDFSignerApp"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(cls, "_load_settings", return_value=SETTINGS):
            app = cls()
            self.addCleanup(self.close_app, app)
            app.attributes("-alpha", 0)
            app.update()
            path = Path(tmp) / "pages.pdf"
            with fitz.open() as doc:
                for _ in range(3):
                    doc.new_page(width=600, height=800)
                doc.new_page(width=800, height=600)
                doc.save(path)
            data = path.read_bytes()
            app.pdf_paths.append(str(path))
            app.listb.insert("end", path.name)
            single = Path(tmp) / "single.pdf"
            single.write_bytes(fixture(CASES["standard"], 0))
            app.pdf_paths.append(str(single))
            app.listb.insert("end", single.name)
            app._load_pdf_preview(0)
            app.update()
            self.assertTrue(app.page_scroll.winfo_ismapped())
            self.assertEqual(len(set(app._formats)), 1)
            app.group.current(2)
            app._check_group(None)
            app.listb.items[1]["checked"].set(False)
            selected_format = app.group.get()
            header = app.listb.headers[0]
            app._scroll_pages("moveto", "1")
            self.assertEqual(app.current_page, 3)
            self.assertEqual(app._formats, [selected_format, selected_format])
            self.assertIs(app.listb.headers[0], header)
            self.assertEqual(app.group.get(), selected_format)
            self.assertFalse(app.listb.items[1]["checked"].get())
            app._scroll_pages("scroll", "-2", "units")
            app._rotate_page()
            view = app.viewport
            self.assertEqual(view.points, (800, 600))
            x, y = view.offset
            w, h = view.pixels
            app._on_mouse_press(SimpleNamespace(x=x+w/8, y=y+h/6))
            app._on_mouse_release(SimpleNamespace(x=x+3*w/8, y=y+h/3))
            task = app.tasks[0]
            self.assertEqual((task.page_index,task.turn), (1,270))
            for actual, expected in zip(task.box, (100,500,200,700)):
                self.assertAlmostEqual(actual, expected, delta=1)
            app._page_first()
            self.assertEqual(app.viewport.rotation, 0)
            app._page_next()
            self.assertEqual(app.viewport.rotation, 90)
            token = TestSigner()
            output = sign_prepared(prepare(task, SETTINGS, token.cert_der), token)
            with fitz.open(output) as doc:
                page = doc[1]
                self.assertEqual(page.rotation, 0)
                rect = widget_box(page, next(page.widgets()))
                for actual, expected in zip(rect, task.box):
                    self.assertAlmostEqual(actual, expected, places=2)
            self.assertEqual(path.read_bytes(), data)
            app._clear_all()
            self.assertFalse(app.page_scroll.winfo_manager())

    def test_file_list_wheel(self):
        module = runpy.run_path(str(Path(__file__).with_name("pdf-e-sign.py")))
        cls = module["PDFSignerApp"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(cls, "_load_settings", return_value=SETTINGS):
            app = cls()
            self.addCleanup(self.close_app, app)
            app.attributes("-alpha", 0)
            app.geometry("1024x650")
            app.update()
            for i in range(6):
                path = Path(tmp) / f"plan-{i}.pdf"
                path.write_bytes(fixture(CASES["standard"], 90 if i % 2 else 0))
                app.pdf_paths.append(str(path))
                app.listb.insert("end", path.name)
            app._load_pdf_preview(0)
            app.update()
            listing = app.listb
            listing.items[2]["checked"].set(False)
            for widget, delta, expected in (
                (listing.items[0]["label"], 120, 0), (listing.headers[0], -120, 2),
                (listing.canvas, -120, 4), (listing.items[4]["button"], -120, 1),
                (listing.scrollbar, -120, 3), (listing.scrollable_frame, -120, 5),
                (listing.canvas, -120, 5), (listing.items[5]["label"], 120, 3)
            ):
                widget.event_generate("<MouseWheel>", delta=delta)
                app.update()
                self.assertEqual(app.current_idx, expected)
                self.assertEqual(listing.curselection(), [expected])
                self.assertFalse(listing.items[2]["checked"].get())
                row = listing.items[expected]["frame"]
                y = row.winfo_y() - listing.canvas.canvasy(0)
                self.assertGreaterEqual(y, -1)
                self.assertLessEqual(y+row.winfo_height(), listing.canvas.winfo_height()+1)

            app.canvas.focus_force()
            app.update()
            for key, expected in (("Up", 1), ("Up", 4), ("Down", 1), ("Down", 3), ("Down", 5), ("Down", 5)):
                app.canvas.event_generate(f"<{key}>")
                app.update()
                self.assertEqual(app.current_idx, expected)
                self.assertFalse(listing.items[2]["checked"].get())
            app.page_entry.focus_force()
            app.update()
            app.page_entry.event_generate("<Up>")
            app.update()
            self.assertEqual(app.current_idx, 5)

    def test_batch(self):
        module = runpy.run_path(str(Path(__file__).with_name("pdf-e-sign.py")))
        app_cls = module["PDFSignerApp"]
        tk = module["tk"]
        token = TestSigner()
        token.logout = lambda: None
        with tempfile.TemporaryDirectory() as tmp, patch.object(app_cls, "_load_settings", return_value=SETTINGS):
            app = app_cls()
            self.addCleanup(self.close_app, app)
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
            original_task = app.tasks[0]
            for angle in (90, 180, 270, 0):
                app._rotate_page()
                self.assertEqual(app.viewport.rotation, angle)
                self.assertEqual(app.tasks[0], original_task)
                coords = app.viewport.to_screen(original_task.box)
                for a,b in zip(app.viewport.selection(coords[:2], coords[2:]), original_task.box):
                    self.assertAlmostEqual(a,b,places=3)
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
            other = Path(tmp) / "Al doilea.pdf"
            other.write_bytes(path.read_bytes())
            app.pdf_paths.append(str(other))
            app.listb.insert("end", other.name)
            app._load_pdf_preview(0)
            app.group.current(2)
            app._check_group(None)
            self.assertTrue(all(i["checked"].get() for i in app.listb.items))
            original = app.tasks[0].box
            app._on_mouse_wheel(SimpleNamespace(x=200,y=180,state=4,delta=120,num=0))
            self.assertGreater(app._zoom, 1)
            def drag(x,y):
                a,b = app.viewport.to_screen((x,y))
                a -= app.canvas.canvasx(0)
                b -= app.canvas.canvasy(0)
                app._on_mouse_press(SimpleNamespace(x=a,y=b))
                end = SimpleNamespace(x=a+15,y=b+10)
                app._on_mouse_drag(end)
                app._on_mouse_release(end)
            drag(100,100)
            moved = app.tasks[0].box
            self.assertGreater(moved[0], original[0])
            self.assertAlmostEqual(moved[2]-moved[0], original[2]-original[0], places=3)
            drag(*moved[2:])
            self.assertGreater(app.tasks[0].box[2], moved[2])
            app._apply_position()
            self.assertEqual(app.tasks[0].box, app.tasks[1].box)
            calls = []
            def simulate(plan, token):
                calls.append(plan.task.pdf_path)
                if len(calls) == 2:
                    raise ValueError("eroare simulată")
                return "rezultat.pdf"
            with patch.dict(app_cls._worker.__globals__, HardwareTokenHSM=lambda *args: token,
                            sign_prepared=simulate), patch.object(module["messagebox"], "showinfo"), \
                    patch.object(module["messagebox"], "showwarning"):
                for retry in (False, True):
                    app._start_batch(retry=retry)
                    wait_for_worker()
                    app.update()
                    dialog = app._review
                    buttons = [w for w in widgets(dialog) if isinstance(w, tk.Button)]
                    self.assertTrue(all(w.hint for w in buttons))
                    self.assertFalse(any("Galerie" in w.cget("text") for w in buttons))
                    app.pin_var.set("fake")
                    for key in ("bg", "font", "padx", "pady", "relief"):
                        self.assertEqual(len({w.cget(key) for w in buttons}), 1)
                    next(w for w in widgets(dialog) if isinstance(w,tk.Button)
                         and w.cget("text").startswith("Semnează")).invoke()
                    wait_for_worker()
                    self.assertEqual(app._failed, set() if retry else {str(other)})
            self.assertEqual(calls, [str(path), str(other), str(other)])
            report = Path(tmp) / "raport.csv"
            with patch.object(module["filedialog"], "asksaveasfilename", return_value=str(report)):
                app._export_report()
            self.assertEqual(report.read_text("utf-8-sig").count(";Semnat;"), 2)
            signed = path.parent / "Semnate" / "Document de test_semnat.pdf"
            app.pdf_paths.append(str(signed))
            app.listb.insert("end", signed.name)
            app._load_pdf_preview(2)
            self.assertEqual(len(app._occupied), 1)
            a,b,c,d = app.viewport.to_screen(original)
            app._on_mouse_press(SimpleNamespace(x=a,y=b))
            app._on_mouse_release(SimpleNamespace(x=c,y=d))
            self.assertIn("Suprapunere", app.status.get())
            app._start_batch()
            wait_for_worker()
            app.update()
            reason = next(w for w in widgets(app._review) if isinstance(w, tk.Text))
            self.assertTrue(reason.winfo_ismapped())
            self.assertIn("intersectează", reason.get("1.0", "end"))
            files = next(w for w in widgets(app._review) if isinstance(w, tk.Listbox))
            self.assertEqual(files.curselection(), (2,))
            for widget, delta, expected in ((reason, 120, 1), (files, 120, 0), (files, 120, 0),
                                            (app._review, -120, 1), (files, -120, 2), (files, -120, 2)):
                widget.event_generate("<MouseWheel>", delta=delta)
                app.update()
                self.assertEqual(files.curselection(), (expected,))
                self.assertEqual(reason.winfo_ismapped(), expected == 2)
            pin = next(w for w in widgets(app._review) if isinstance(w, tk.Entry))
            app.pin_var.set("fake")
            for widget, key, expected in ((pin, "Up", 1), (files, "Up", 0), (files, "Up", 0),
                                          (files, "Down", 1), (pin, "Down", 2), (reason, "Down", 2)):
                widget.focus_force()
                app.update()
                widget.event_generate(f"<{key}>")
                app.update()
                self.assertEqual(files.curselection(), (expected,))
                self.assertEqual(reason.winfo_ismapped(), expected == 2)
                self.assertEqual(app.pin_var.get(), "fake")
            for idx in (0, 2):
                files.selection_clear(0, "end")
                files.selection_set(idx)
                files.event_generate("<<ListboxSelect>>")
                app.update()
                self.assertEqual(reason.winfo_ismapped(), idx == 2)
            app._end_review()
            app._load_pdf_preview(2)
            self.assertIn("intersectează", app.status.get())
            self.assertTrue(all(w.hint for w in widgets(app) if isinstance(w, tk.Button)))
            app._clear_all()
            self.assertFalse(app.tasks)
            self.assertIsNone(app.viewport)
            self.assertFalse(errors)


if __name__ == "__main__":
    unittest.main()
