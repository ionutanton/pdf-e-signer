import tkinter as tk
from tkinter import ttk, filedialog, messagebox, colorchooser
import csv
import threading
import os
import logging
import datetime
import queue
import json
import platform
from pathlib import Path
from dataclasses import replace
from PIL import Image, ImageTk
import fitz  # PyMuPDF
from tkinterdnd2 import DND_FILES, TkinterDnD

import PyKCS11
from pdf_signing import (SigningTask, fingerprint, prepare_for_review, sign_prepared,
                         RepairablePageMode, repair_copy)
from signature_layout import Viewport, render, stamp_pdf, widget_box
from cryptography import x509
from cryptography.hazmat.backends import default_backend

# --- PLATFORMĂ ---
IS_WINDOWS = platform.system() == "Windows"

# --- CONFIGURARE LOGGING ---
if __name__ == "__main__":
    logging.basicConfig(filename="app_debug.log", encoding="utf-8", level=logging.WARNING,
                        format="%(asctime)s - %(levelname)s - %(message)s")

SETTINGS_FILE = "signature_settings.json"

DEFAULT_SETTINGS = {
    "contact": "",
    "location": "România",
    "reason": "Aprobat",
    "bg_color": "#ffffff",
    "outline_color": "#000000",
    "border": 1,
    "display_cn": True,
    "display_date": True,
    "display_reason": True,
    "display_location": False,
    "display_contact": False,
    "fontsize": 8,
    "auto_font": True,
    "textalign": "left",
    "linespacing": 1.2,
    "lbl_cn": "",
    "lbl_date": "",
    "lbl_reason": "Motiv:",
    "lbl_loc": "",
    "lbl_contact": "",
    "use_image": False,
    "image_path": ""
}

# --- PROFILURI DRIVERE PKCS#11 ---
if IS_WINDOWS:
    DLL_PRESETS = {
        "Alfasign / SafeNet (eToken.dll)": r"C:\Windows\System32\eToken.dll",
        "DigiSign / SafeNet (eToken.dll)": r"C:\Windows\System32\eToken.dll",
        "DigiSign / ePass2003 (eps2003csp11.dll)": r"C:\Windows\System32\eps2003csp11.dll",
        "certSign / SafeNet (eToken.dll)": r"C:\Windows\System32\eToken.dll",
        "certSIGN / Athena (acpkcs211.dll)": r"C:\Windows\System32\acpkcs211.dll",
        "certSIGN / Bit4Id (bit4xpki.dll)": r"C:\Windows\System32\bit4xpki.dll",
        "certSIGN / Oberthur (OcsCryptoki.dll)": r"C:\Windows\System32\OcsCryptoki.dll",
        "CertDigital / Bit4Id (bit4xpki.dll)": r"C:\Windows\System32\bit4xpki.dll",
        "mCrypto / TSP (lm_cryptoide_pkcs11.dll)": r"C:\Windows\System32\lm_cryptoide_pkcs11.dll"
    }
    DEFAULT_DLL = "Alfasign / SafeNet (eToken.dll)"
else:
    # Linux / Ubuntu
    DLL_PRESETS = {
        "Alfasign / SafeNet (libeToken.so)":       "/usr/lib/libeToken.so",
        "DigiSign / SafeNet (libeToken.so)":        "/usr/lib/libeToken.so",
        "DigiSign / ePass2003 (libepsng_p11.so)":   "/usr/lib/libepsng_p11.so",
        "certSIGN / Athena (libacpkcs211.so)":      "/usr/lib/libacpkcs211.so",
        "certSIGN / Bit4Id (libbit4xpki.so)":       "/usr/lib/libbit4xpki.so",
        "certSIGN / Oberthur (libocscryptoki.so)":  "/usr/lib/libocscryptoki.so",
        "CertDigital / Bit4Id (libbit4xpki.so)":    "/usr/lib/libbit4xpki.so",
        "OpenSC (opensc-pkcs11.so)":                "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    }
    DEFAULT_DLL = "Alfasign / SafeNet (libeToken.so)"

class HardwareTokenHSM:
    """Gestionarea Hardware-ului (PKCS#11) cu suport Universal Multi-Token"""
    
    @staticmethod
    def list_all_certificates(dll_path):
        if not os.path.exists(dll_path):
            raise FileNotFoundError(f"Fișierul driver nu a fost găsit la: {dll_path}")

        pkcs11 = PyKCS11.PyKCS11Lib()
        try:
            pkcs11.load(dll_path)
        except Exception as e:
            raise Exception(f"Eroare la încărcarea driver-ului: {e}")
        
        slots = pkcs11.getSlotList(tokenPresent=True)
        if not slots:
            raise Exception("Nu s-a detectat niciun token USB conectat valid pentru acest driver!")
        
        certs_info = []
        for slot in slots:
            session = None
            try:
                token_info = pkcs11.getTokenInfo(slot)
                label = token_info.label.strip() if isinstance(token_info.label, str) else str(token_info.label)
                
                session = pkcs11.openSession(slot, PyKCS11.CKF_SERIAL_SESSION)
                certs = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])
                
                for cert in certs:
                    cka_id = session.getAttributeValue(cert, [PyKCS11.CKA_ID])[0]
                    cert_val = session.getAttributeValue(cert, [PyKCS11.CKA_VALUE])[0]
                    cert_bytes = bytes(cert_val)
                    
                    try:
                        cert_obj = x509.load_der_x509_certificate(cert_bytes, default_backend())
                        cn = cert_obj.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
                    except:
                        cn = "Certificat Necunoscut"

                    certs_info.append({
                        'slot': slot,
                        'token_label': label,
                        'cka_id': tuple(cka_id),
                        'cn': cn,
                        'cert_der': cert_bytes
                    })
            except Exception as e:
                logging.warning(f"Eroare citire slot {slot}: {e}")
            finally:
                if session is not None:
                    session.closeSession()
                
        return certs_info

    def __init__(self, dll_path, pin, target_slot, target_cka_id):
        logging.info(f"--- INIȚIALIZARE HSM PE SLOTUL {target_slot} ---")
        
        self.pkcs11 = PyKCS11.PyKCS11Lib()
        self.pkcs11.load(dll_path)
            
        self.session = self.pkcs11.openSession(target_slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
        try:
            self.session.login(pin)
            logging.info("Autentificare hardware reușită pe token-ul țintă!")
        except PyKCS11.PyKCS11Error as e:
            self.session.closeSession()
            raise Exception(f"Autentificare eșuată! PIN greșit pentru token-ul ales? Detalii: {e}")

        try:
            self._select_key(target_cka_id)
        except Exception:
            self.logout()
            raise

    def _select_key(self, target_cka_id):
        priv_keys = self.session.findObjects([
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY), 
            (PyKCS11.CKA_ID, list(target_cka_id))
        ])
        if len(priv_keys) != 1:
            raise ValueError("Tokenul nu a returnat o singură cheie privată pentru certificat.")
        
        self.priv_key = priv_keys[0]

        certs = self.session.findObjects([
            (PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE), 
            (PyKCS11.CKA_ID, list(target_cka_id))
        ])
        
        if len(certs) == 1:
            self.cert_der = bytes(self.session.getAttributeValue(certs[0], [PyKCS11.CKA_VALUE])[0])
        else:
            raise ValueError("Certificatul din token nu poate fi identificat fără ambiguități.")

    def sign(self, data, algo):
        if algo != "sha256":
            raise ValueError(f"Algoritm nesuportat: {algo}")
        mech = PyKCS11.Mechanism(PyKCS11.CKM_SHA256_RSA_PKCS, None)
        return bytes(self.session.sign(self.priv_key, data, mech))

    def logout(self):
        try:
            self.session.logout()
        finally:
            self.session.closeSession()


BUTTON_COLOR = "#205782"


def tooltip(widget, text):
    widget.hint = text
    timer = popup = None

    def hide(event=None):
        nonlocal timer, popup
        if timer:
            widget.after_cancel(timer)
            timer = None
        if popup:
            popup.destroy()
            popup = None

    def show():
        nonlocal timer, popup
        timer = None
        popup = tk.Toplevel(widget)
        popup.withdraw()
        popup.overrideredirect(True)
        tk.Label(popup, text=text, wraplength=320, justify="left", bg="#fff5cf",
                 fg="#101a30", padx=9, pady=6).pack()
        popup.update_idletasks()
        x, y = widget.winfo_pointerxy()
        x = min(x+10, widget.winfo_screenwidth()-popup.winfo_reqwidth()-6)
        y = y+20 if y+24+popup.winfo_reqheight() < widget.winfo_screenheight() else y-popup.winfo_reqheight()-10
        popup.geometry(f"+{max(0,x)}+{max(0,y)}")
        popup.deiconify()
        popup.lift()

    def enter(event):
        nonlocal timer
        hide()
        timer = widget.after(450, show)

    widget.bind("<Enter>", enter, add="+")
    for event in ("<Leave>", "<ButtonPress>", "<Destroy>", "<Unmap>"):
        widget.bind(event, hide, add="+")


def button(parent, text, command, hint):
    control = tk.Button(parent, text=text, command=command, bg=BUTTON_COLOR, fg="white",
                        activebackground="#3073a5", activeforeground="white", disabledforeground="#cbd5e1",
                        font=("Segoe UI", 9, "bold"), bd=0, relief="flat", padx=8, pady=5, cursor="hand2")
    tooltip(control, hint)
    return control


def document_step(event):
    if event.keysym in ("Up", "Down"):
        return 1 if event.keysym == "Down" else -1
    return 1 if event.num == 5 or event.delta < 0 else -1


class FileListWidget(tk.Frame):
    def __init__(self, parent, app, *args, **kwargs):
        super().__init__(parent, *args, **kwargs)
        self.app = app
        
        self.canvas = tk.Canvas(self, bg="#1a1a2e", bd=0, highlightthickness=0, height=52)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.scrollable_frame = tk.Frame(self.canvas, bg="#1a1a2e")
        
        self.scrollable_frame.bind("<Configure>", self._on_frame_configure)
        self.canvas_window = self.canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw")
        self.canvas.bind('<Configure>', self._on_canvas_configure)

        self._order = []
        self._bind_wheel(self, self.canvas, self.scrollable_frame, self.scrollbar)

        self.scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        
        self.items = []
        self.selected_idx = -1

    def _bind_wheel(self, *widgets):
        for widget in widgets:
            for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                widget.bind(sequence, self.navigate)

    def navigate(self, event):
        if event.keysym in ("Up", "Down") and isinstance(event.widget, (tk.Entry, ttk.Combobox, tk.Menubutton, tk.Menu)):
            return
        if self.app._busy or self.app._drag_start or not self._order:
            return "break"
        step = document_step(event)
        position = self._order.index(self.selected_idx) + step if self.selected_idx in self._order else 0
        if 0 <= position < len(self._order):
            self.select_idx(self._order[position])
            self.app._on_list_select(event)
        self._show_selected()
        return "break"

    def _show_selected(self):
        if not 0 <= self.selected_idx < len(self.items):
            return
        row = self.items[self.selected_idx]["frame"]
        top = row.winfo_y()
        bottom = top + row.winfo_height()
        start = self.canvas.canvasy(0)
        height = self.canvas.winfo_height()
        total = max(1, self.scrollable_frame.winfo_height())
        if top < start:
            self.canvas.yview_moveto(top / total)
        elif bottom > start + height:
            self.canvas.yview_moveto((bottom - height) / total)

    def _on_frame_configure(self, event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        self.canvas.itemconfig(self.canvas_window, width=event.width)

    def _update_scroll(self):
        self.scrollable_frame.update_idletasks()
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        self._show_selected()

    def insert(self, idx, text):
        if idx == "end":
            idx = len(self.items)
            
        f = tk.Frame(self.scrollable_frame, bg="#1a1a2e")
        
        btn = button(f, '🗑', None,
               "Elimină acest PDF din listă. Fișierul de pe disc rămâne intact.")
        btn.pack(side="right", padx=5)

        checked = tk.BooleanVar(value=True)
        check = tk.Checkbutton(f, variable=checked, bg="#1a1a2e", selectcolor="white", bd=0)
        check.pack(side="left")
        tooltip(check, "Include documentul la copierea poziției. Semnarea depinde de existența chenarului.")
        lbl = tk.Label(f, text=text, bg="#1a1a2e", fg="#eaeaea", anchor="w", cursor="hand2")
        lbl.pack(side="left", fill="x", expand=True, padx=5, pady=2)

        self._bind_wheel(f, lbl, btn, check)
        self.items.insert(idx, {"checked": checked, "frame": f, "label": lbl, "button": btn})
        self._repack()

    def _repack(self):
        for header in getattr(self, "headers", []):
            header.destroy()
        self.headers = []
        previous = None
        self._order = sorted(range(len(self.items)), key=lambda i: self.items[i].get("format", ""))
        for i in self._order:
            item = self.items[i]
            item["frame"].pack_forget()
            fmt = item.get("format")
            if fmt and fmt != previous:
                header = tk.Label(self.scrollable_frame, text=fmt, anchor="w", padx=6,
                                  bg="#0f3460", fg="#a6c4e5")
                header.pack(fill="x")
                self._bind_wheel(header)
                self.headers.append(header)
            previous = fmt
            item["frame"].pack(fill="x", pady=1)
            
            item["button"].config(command=lambda idx=i: self.app._delete_pdf(idx))
            
            def make_on_click(idx):
                def on_click(e):
                    self.canvas.focus_set()
                    self.select_idx(idx)
                    self.app._on_list_select(None)
                return on_click
                
            on_click_handler = make_on_click(i)
            item["label"].bind("<Button-1>", on_click_handler)
            item["frame"].bind("<Button-1>", on_click_handler)
            
            self._highlight(i)

        self.after(10, self._update_scroll)

    def _highlight(self, idx):
        color = "#e94560" if idx == self.selected_idx else "#1a1a2e"
        for key in ("frame", "label"):
            self.items[idx][key].config(bg=color)

    def select_idx(self, idx):
        if self.selected_idx == idx:
            return
        previous = self.selected_idx
        self.selected_idx = idx
        if 0 <= previous < len(self.items):
            self._highlight(previous)
        self._highlight(idx)

    def delete(self, idx, end=None):
        if idx == 0 and end == "end":
            for item in self.items:
                item["frame"].destroy()
            self.items.clear()
            self._repack()
            self.selected_idx = -1
        else:
            if idx < len(self.items):
                self.items[idx]["frame"].destroy()
                self.items.pop(idx)
                if self.selected_idx == idx:
                    self.selected_idx = -1
                elif self.selected_idx > idx:
                    self.selected_idx -= 1
                self._repack()

    def curselection(self):
        return [self.selected_idx] if self.selected_idx != -1 else []
        
    def drop_target_register(self, dnd_type):
        self.canvas.drop_target_register(dnd_type)
        
    def dnd_bind(self, sequence, func):
        self.canvas.dnd_bind(sequence, func)


class PDFSignerApp(TkinterDnD.Tk):
    def __init__(self):
        super().__init__()
        self.title("Semnătură Digitală PDF Pro · v1.04")
        self.geometry("1300x850")
        self.configure(bg="#1a1a2e")

        self.pdf_paths, self.tasks = [], []
        self.current_idx = -1
        self.current_page = 0
        self.total_pages = 0
        
        self.pin_var = tk.StringVar()
        self.dll_combo_var = tk.StringVar(value=DEFAULT_DLL)
        self.progress_val = tk.DoubleVar(value=0.0)
        self.cert_mapping = {}
        
        self.settings = self._load_settings()
        
        self._current_photoimg = None
        self.viewport = self._drag_start = self._resize_job = None
        self._repairs = {}
        self._issues = {}
        self._failed = set()
        self._report = {}
        self._zoom = 1
        self._busy = False
        self._reading = False
        self._source_hash = None
        self._empty_fields = []
        self._view_angles = {}
        self.dll_combo_var.trace_add("write", self._reset_certificates)
        self.protocol("WM_DELETE_WINDOW", self._close_app)

        self._build_ui()
        self.cert_combo_var.trace_add("write", self._refresh_stamp)
        self._style_widgets()
        tooltip(self.dll_combo, "Alege driverul pentru tokenul USB.")
        tooltip(self.cert_combo, "Alege certificatul cu care vei semna lotul.")
        logging.info("Aplicația UI a pornit cu succes.")

    def _load_settings(self):
        logging.info("Citire setări semnătură din fișier (sau inițializare cu default).")
        if os.path.exists(SETTINGS_FILE):
            try:
                with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:
                    loaded_settings = json.load(f)
                    return {**DEFAULT_SETTINGS, **loaded_settings}
            except Exception as e:
                logging.error(f"Eroare la citirea JSON: {e}")
        return DEFAULT_SETTINGS.copy()

    def _save_settings(self, new_settings):
        self.settings = new_settings
        try:
            with open(SETTINGS_FILE, 'w', encoding='utf-8') as f:
                json.dump(self.settings, f, indent=4)
        except Exception as e:
            logging.error(f"Eroare la salvarea JSON: {e}")

    def _get_active_dll_path(self):
        """Preia calea DLL-ului fie din dicționarul de presetări, fie pe cea introdusă manual."""
        user_val = self.dll_combo_var.get()
        return DLL_PRESETS.get(user_val, user_val)

    def _browse_dll(self):
        """Permite utilizatorului să caute un fișier driver manual în calculator"""
        logging.info("Buton apăsat: _browse_dll (Căutare driver manual)")
        if IS_WINDOWS:
            filetypes = [("Fișiere DLL", "*.dll"), ("Toate fișierele", "*.*")]
        else:
            filetypes = [("PKCS#11 Driver Linux", "*.so *.so.*"), ("Toate fișierele", "*.*")]
        file = filedialog.askopenfilename(filetypes=filetypes)
        if file:
            logging.info(f"S-a selectat fișierul driver: {file}")
            self.dll_combo_var.set(file)

    def _build_ui(self):
        top = tk.Frame(self, bg="#0f3460", height=60)
        top.pack(fill="x")
        tk.Label(top, text="✦ SEMNĂTURĂ DIGITALĂ PDF PRO    v1.04", font=("Segoe UI", 16, "bold"), bg="#0f3460", fg="#eaeaea").pack(side="left", padx=20)

        def open_support_link():
            logging.info("Buton apăsat: open_support_link (Susține proiectul)")
            import webbrowser
            webbrowser.open("https://buymeacoffee.com/ionutanton")

        btn_support = button(top, '☕ Susține proiectul', open_support_link,
               "Deschide pagina de susținere a proiectului în browser.")
        btn_support.pack(side="right", padx=20)

        container = tk.Frame(self, bg="#1a1a2e")
        container.pack(fill="both", expand=True)

        self.sidebar = tk.Frame(container, bg="#16213e", width=350)
        self.sidebar.pack(side="left", fill="y", padx=10, pady=10)
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="① DOCUMENTE PDF", font=("Segoe UI", 10, "bold"), bg="#16213e", fg="#e94560").pack(anchor="w", padx=15, pady=(10,0))
        f_btns = tk.Frame(self.sidebar, bg="#16213e")
        f_btns.pack(fill="x", padx=15, pady=5)
        button(f_btns, '＋ ADAUGĂ', self._add_pdfs,
               "Adaugă unul sau mai multe PDF-uri în lot.").pack(side="left", expand=True, fill="x", padx=(0,2))
        button(f_btns, '✕ GOLEȘTE', self._clear_all,
               "Elimină toate documentele și chenarele din listă.").pack(side="left", expand=True, fill="x")
        
        self.listb = FileListWidget(self.sidebar, self, bg="#1a1a2e")
        self.listb.pack(fill="both", expand=True, padx=15, pady=5)
        for key in ("<Up>", "<Down>"):
            self.bind(key, self.listb.navigate)
        self.group_label = tk.Label(self.sidebar, text="Bifează după formatul primei pagini",
                                    bg="#16213e", fg="#a6c4e5")
        self.group_label.pack(anchor="w", padx=15)
        bar = tk.Frame(self.sidebar, bg="#16213e")
        bar.pack(fill="x", padx=15, pady=3)
        button(bar, "Aplică la bifate", self._apply_position,
               "Copiază pagina, poziția, dimensiunile și rotația chenarului pe documentele bifate.").pack(side="right")
        self.group = ttk.Combobox(bar, state="readonly", width=16)
        self.group.pack(side="left", fill="x", expand=True, padx=(0, 5))
        self.group.bind("<<ComboboxSelected>>", self._check_group)
        tooltip(self.group, "Bifează PDF-urile cu aceleași dimensiuni pe prima pagină. Bifele controlează doar copierea chenarului.")
        
        try:
            self.listb.drop_target_register(DND_FILES)
            self.listb.dnd_bind('<<Drop>>', self._on_drop)
            self.sidebar.drop_target_register(DND_FILES)
            self.sidebar.dnd_bind('<<Drop>>', self._on_drop)
            self.drop_target_register(DND_FILES)
            self.dnd_bind('<<Drop>>', self._on_drop)
        except Exception as e:
            logging.error(f"Eroare la activarea drag and drop: {e}")

        button(self.sidebar, '⚙ SETĂRI ASPECT SEMNĂTURĂ', self._open_settings_dialog,
               "Modifică textul, culorile, sigla și dimensiunea fontului.").pack(fill="x", padx=15, pady=(10, 10))

        tk.Label(self.sidebar, text="② CONECTARE TOKEN USB", font=("Segoe UI", 10, "bold"), bg="#16213e", fg="#e94560").pack(anchor="w", padx=15, pady=(10,0))
        
        tk.Label(self.sidebar, text="Furnizor / Driver:" if IS_WINDOWS else "Furnizor / Driver (.so):", font=("Segoe UI", 8), bg="#16213e", fg="#8892a4").pack(anchor="w", padx=15, pady=(5,0))
        
        f_dll = tk.Frame(self.sidebar, bg="#16213e")
        f_dll.pack(fill="x", padx=15, pady=(0, 5))
        
        # OptionMenu (inlocuieste ttk.Combobox care cauzeaza segfault pe Ubuntu)
        self.dll_combo = tk.OptionMenu(f_dll, self.dll_combo_var, *list(DLL_PRESETS.keys()))
        self.dll_combo.config(bg="#1a1a2e", fg="#eaeaea", activebackground="#0f3460",
                              activeforeground="#eaeaea", highlightthickness=0, bd=0, anchor="w")
        self.dll_combo["menu"].config(bg="#1a1a2e", fg="#eaeaea")
        self.dll_combo.pack(side="left", fill="x", expand=True, padx=(0, 5))
        button(f_dll, '📂', self._browse_dll,
               "Alege biblioteca PKCS#11 a tokenului USB.").pack(side="right")

        f_action = tk.Frame(self.sidebar, bg="#16213e")
        f_action.pack(fill="x", padx=15, pady=(5,10))
        button(f_action, '🔍 CITEȘTE CERTIFICATE (FĂRĂ PIN)', self._list_token_certs,
               "Citește certificatele de pe token fără PIN.").pack(fill="x")

        tk.Label(self.sidebar, text="Certificat Găsit:", font=("Segoe UI", 8, "bold"), bg="#16213e", fg="#eaeaea").pack(anchor="w", padx=15)
        self.cert_combo_var = tk.StringVar(value="")
        self.cert_combo = tk.OptionMenu(self.sidebar, self.cert_combo_var, "")
        self.cert_combo.config(bg="#1a1a2e", fg="#eaeaea", activebackground="#0f3460",
                               activeforeground="#eaeaea", highlightthickness=0, bd=0, anchor="w")
        self.cert_combo["menu"].config(bg="#1a1a2e", fg="#eaeaea")
        self.cert_combo.pack(fill="x", padx=15, pady=(0,10))

        tk.Label(self.sidebar, text="Progres lot", font=("Segoe UI", 9, "bold"), bg="#16213e", fg="#eaeaea").pack(anchor="w", padx=15)
        self.p_bar = ttk.Progressbar(self.sidebar, variable=self.progress_val, maximum=100)
        self.p_bar.pack(fill="x", padx=15, pady=(2, 5))
        self.auto_repair = tk.BooleanVar(value=True)
        auto = tk.Checkbutton(self.sidebar, text="Reparare automată cu notificare",
                              variable=self.auto_repair, bg="#16213e", fg="white",
                              selectcolor="#0f3460", activebackground="#16213e", activeforeground="white")
        auto.pack(anchor="w", padx=15, pady=(0, 4))
        tooltip(auto, "În această sesiune, creează copii în Reparate doar pentru dubluri /PageMode din PDF-uri nesemnate.")
        self.btn_sign = button(self.sidebar, 'VERIFICĂ LOTUL ȘI SEMNEAZĂ', self._start_batch,
               "Verifică toate documentele cu chenar. Confirmi semnarea după previzualizare.")
        self.btn_sign.pack(fill="x", padx=15)
        actions = tk.Frame(self.sidebar, bg="#16213e")
        actions.pack(fill="x", padx=15, pady=5)
        button(actions, "Reia eșuate", lambda: self._start_batch(retry=True),
               "Reverifică doar documentele blocate sau eșuate din ultimul lot.").pack(side="left", fill="x", expand=True, padx=(0, 3))
        button(actions, "Raport CSV", self._export_report,
               "Salvează rezultatele ultimului lot, inclusiv erorile și reluările.").pack(side="left", fill="x", expand=True)

        self.c_area = tk.Frame(container, bg="#1a1a2e")
        self.c_area.pack(side="left", fill="both", expand=True, padx=(0,10), pady=10)

        self.page_frame = tk.Frame(self.c_area, bg="#1a1a2e")
        self.page_frame.pack(fill="x", pady=(0, 5))
        
        button(self.page_frame, '⏮ Prima', self._page_first,
               "Afișează prima pagină.").pack(side="left", padx=2)
        button(self.page_frame, '◀ Ant.', self._page_prev,
               "Afișează pagina anterioară.").pack(side="left", padx=2)
        
        self.page_entry_var = tk.StringVar(value="1")
        self.page_entry = tk.Entry(self.page_frame, textvariable=self.page_entry_var, width=5, justify="center")
        self.page_entry.pack(side="left", padx=5)
        self.page_entry.bind("<Return>", self._page_goto)
        
        self.page_label = tk.Label(self.page_frame, text="/ 1", bg="#1a1a2e", fg="#eaeaea")
        self.page_label.pack(side="left", padx=(0, 5))

        button(self.page_frame, 'Urm. ▶', self._page_next,
               "Afișează pagina următoare.").pack(side="left", padx=2)
        button(self.page_frame, 'Ultima ⏭', self._page_last,
               "Afișează ultima pagină.").pack(side="left", padx=2)

        button(self.page_frame, "⛶ Încadrează pagina", self._fit,
               "Readuce pagina întreagă în centrul ferestrei, fără să modifice semnătura.").pack(side="left", padx=2)
        button(self.page_frame, "↻ Rotire pagină", self._rotate_page,
               "Rotește vizualizarea paginii curente cu 90° în sens orar. PDF-ul rămâne neschimbat.").pack(side="left", padx=2)
        self.status = tk.StringVar(value="Adăugați un PDF și trasați chenarul pe pagină.")
        tk.Label(self.c_area, textvariable=self.status, bg="#16213e", fg="#eaeaea",
                 anchor="w", padx=10, pady=6, wraplength=780).pack(side="bottom", fill="x")
        tk.Label(self.c_area, bg="#1a1a2e", fg="#a6c4e5",
                 text="Ctrl + rotiță pentru zoom   ·   Rotiță pentru derulare   ·   Trage cu dreapta pentru deplasare   ·   Trage de colțuri pentru redimensionare").pack()
        self.page_scroll = ttk.Scrollbar(self.c_area, orient="vertical", command=self._scroll_pages)
        tooltip(self.page_scroll, "Trage pentru a naviga între paginile documentului.")
        self.canvas = tk.Canvas(self.c_area, bg="#2d2d2d", bd=0, highlightthickness=0, cursor="crosshair")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", self._schedule_resize)
        self.canvas.bind("<ButtonPress-1>", self._on_mouse_press)
        self.canvas.bind("<B1-Motion>", self._on_mouse_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_mouse_release)
        
        self.canvas.bind("<MouseWheel>", self._on_mouse_wheel)
        self.canvas.bind("<Button-4>", self._on_mouse_wheel)
        self.canvas.bind("<Button-5>", self._on_mouse_wheel)

        for mouse_button in (2, 3):
            self.canvas.bind(f"<ButtonPress-{mouse_button}>", lambda e: self.canvas.scan_mark(e.x, e.y))
            self.canvas.bind(f"<B{mouse_button}-Motion>", lambda e: self.canvas.scan_dragto(e.x, e.y, gain=1))

    def _fit(self):
        if self.viewport:
            self._zoom = 1
            self._load_pdf_preview(self.current_idx, self.current_page)

    def _on_mouse_wheel(self, event):
        if self._busy or self._drag_start or self.current_idx < 0:
            return
        direction = 1 if event.num == 4 or event.delta > 0 else -1
        if event.state & 4 and self.viewport:
            x, y = self._point(event)
            view = self.viewport
            u = (x-view.offset[0])/view.pixels[0]
            v = (y-view.offset[1])/view.pixels[1]
            pw, ph = view.points
            fit = min(self.canvas.winfo_width()/pw, self.canvas.winfo_height()/ph, 2)
            limit = min(12, (16000000/(pw*ph))**.5 / fit)
            self._zoom = max(1, min(limit, self._zoom * 1.25**direction))
            self._load_pdf_preview(self.current_idx, self.current_page)
            if self.viewport:
                w, h = self.viewport.pixels
                self.canvas.xview_moveto((u*w-event.x)/max(w, self.canvas.winfo_width()))
                self.canvas.yview_moveto((v*h-event.y)/max(h, self.canvas.winfo_height()))
        elif self.viewport and self.viewport.pixels[1] > self.canvas.winfo_height()+1:
            self.canvas.yview_scroll(-direction, "units")
        elif direction > 0:
            self._page_prev()
        else:
            self._page_next()

    def _groups(self):
        self._formats = []
        for path in self.pdf_paths:
            try:
                with fitz.open(path) as doc:
                    if doc.needs_pass:
                        self._formats.append("PDF protejat")
                        continue
                    rect = doc[0].rect
                    w, h = (round(n * 25.4/72) for n in (rect.width, rect.height))
                    sizes = [(841,1189), (594,841), (420,594), (297,420), (210,297), (148,210)]
                    iso = next((f"A{i} · " for i, size in enumerate(sizes)
                                if tuple(sorted((w,h))) == size), "")
                    self._formats.append(f"{iso}{w} × {h} mm")
            except Exception:
                self._formats.append("PDF ilizibil")
        for item, fmt in zip(self.listb.items, self._formats):
            item["format"] = fmt
        self.listb._repack()
        self.group["values"] = ["Toate", "Niciunul", *sorted(set(self._formats))]
        self._group_key = tuple(self.pdf_paths)
        self.group.set("Alege formatul")

    def _check_group(self, event):
        for item, fmt in zip(self.listb.items, self._formats):
            item["checked"].set(self.group.get() in ("Toate", fmt))

    def _apply_position(self):
        source = self._current_task()
        if not source or source.source_hash != self._source_hash:
            messagebox.showwarning("Poziție", "Trasați mai întâi chenarul pe pagina curentă.")
            return
        failures = []
        count = 0
        for path, item in zip(self.pdf_paths, self.listb.items):
            if not item["checked"].get() or path == source.pdf_path:
                continue
            try:
                data = Path(path).read_bytes()
                with fitz.open(stream=data, filetype="pdf") as doc:
                    if doc.needs_pass or doc.is_repaired or len(doc) <= source.page_index:
                        raise ValueError("PDF indisponibil sau pagină lipsă")
                    page = doc[source.page_index]
                    if not page.rect.contains(fitz.Rect(source.box)):
                        raise ValueError("Chenar în afara foii")
                    conflict = any(w.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE and w.is_signed
                                   and widget_box(page, w).intersects(fitz.Rect(source.box))
                                   for w in page.widgets())
                self.tasks = [t for t in self.tasks if t.pdf_path != path]
                self.tasks.append(replace(source, pdf_path=path, source_hash=fingerprint(data)))
                self._update_ui_list(path, "⚠" if conflict else "▣")
                count += 1
                if conflict:
                    failures.append(f"{path} — suprapunere, mutați chenarul")
            except Exception as exc:
                failures.append(f"{path} — poziție neschimbată ({exc})")
        self.status.set(f"Poziție copiată pe {count} documente. Bifele controlează doar copierea.")
        if failures:
            messagebox.showwarning("Verificați pozițiile", "\n".join(failures))

    def _close_app(self):
        if not self._busy and not self._reading:
            self.destroy()

    def _reset_certificates(self, *args):
        self.cert_mapping.clear()
        self.cert_combo_var.set("")
        self.cert_combo["menu"].delete(0, "end")

    def _list_token_certs(self):
        if self._busy or self._reading:
            return
        self._reset_certificates()
        self._reading = True
        dll_path = self._get_active_dll_path()
        self.cert_combo_var.set("Caut certificate...")
        results = queue.Queue()

        def fetch():
            try:
                results.put(HardwareTokenHSM.list_all_certificates(dll_path))
            except Exception as exc:
                results.put(exc)

        def finish():
            try:
                result = results.get_nowait()
            except queue.Empty:
                self.after(60, finish)
                return
            self._reading = False
            self.cert_combo_var.set("")
            if dll_path != self._get_active_dll_path():
                return
            if isinstance(result, Exception):
                messagebox.showerror("Eroare driver", str(result))
            else:
                self._update_cert_dropdown(result)

        threading.Thread(target=fetch, daemon=True).start()
        finish()

    def _update_cert_dropdown(self, certs):
        self.cert_mapping.clear()
        menu = self.cert_combo["menu"]
        menu.delete(0, "end")
        if not certs:
            self.cert_combo_var.set("")
            messagebox.showwarning("Atenție", "Nu a fost găsit niciun certificat pe token-urile conectate.")
            return

        for c in certs:
            hex_id = fingerprint(c['cert_der']).hex()[:12].upper()
            display_name = f"{c['cn']} ({c['token_label']}, slot {c['slot']}) [{hex_id}]"
            self.cert_mapping[display_name] = c

        for name in self.cert_mapping.keys():
            menu.add_command(label=name, command=lambda v=name: self.cert_combo_var.set(v))
        self.cert_combo_var.set(list(self.cert_mapping.keys())[0])

    # --- GUI SETĂRI ASPECT ---
    def _open_settings_dialog(self):
        if self._busy:
            return
        logging.info("Buton apăsat: _open_settings_dialog (Setări aspect semnătură)")
        diag = tk.Toplevel(self)
        diag.title("Personalizare Semnătură")
        diag.geometry("900x550")
        diag.configure(bg="#1a1a2e")
        diag.grab_set()
        
        diag._preview_logo = None

        v_contact = tk.StringVar(value=self.settings.get("contact", ""))
        v_location = tk.StringVar(value=self.settings.get("location", ""))
        v_reason = tk.StringVar(value=self.settings.get("reason", ""))
        v_border = tk.IntVar(value=self.settings.get("border", 1))
        v_bg = tk.StringVar(value=self.settings.get("bg_color", "#ffffff"))
        v_out = tk.StringVar(value=self.settings.get("outline_color", "#000000"))
        
        v_d_cn = tk.BooleanVar(value=self.settings.get("display_cn", True))
        v_d_date = tk.BooleanVar(value=self.settings.get("display_date", True))
        v_d_reason = tk.BooleanVar(value=self.settings.get("display_reason", True))
        v_d_loc = tk.BooleanVar(value=self.settings.get("display_location", False))
        v_d_cont = tk.BooleanVar(value=self.settings.get("display_contact", False))

        v_auto = tk.BooleanVar(value=self.settings.get("auto_font", True))
        v_fontsize = tk.IntVar(value=self.settings.get("fontsize", 8))
        v_textalign = tk.StringVar(value=self.settings.get("textalign", "left"))
        v_linespacing = tk.DoubleVar(value=self.settings.get("linespacing", 1.2))
        
        v_lbl_cn = tk.StringVar(value=self.settings.get("lbl_cn", ""))
        v_lbl_date = tk.StringVar(value=self.settings.get("lbl_date", ""))
        v_lbl_reason = tk.StringVar(value=self.settings.get("lbl_reason", "Motiv:"))
        v_lbl_loc = tk.StringVar(value=self.settings.get("lbl_loc", ""))
        v_lbl_contact = tk.StringVar(value=self.settings.get("lbl_contact", ""))

        v_use_img = tk.BooleanVar(value=self.settings.get("use_image", False))
        v_img_path = tk.StringVar(value=self.settings.get("image_path", ""))

        def choose_color(var):
            logging.info("Buton apăsat: choose_color (Alege culoare)")
            color = colorchooser.askcolor(initialcolor=var.get(), title="Alege Culoare")
            if color[1]:
                logging.info(f"Culoare aleasă: {color[1]}")
                var.set(color[1])
            update_preview()

        def form_settings():
            return {
                "contact": v_contact.get(), "location": v_location.get(), "reason": v_reason.get(),
                "border": v_border.get(), "bg_color": v_bg.get(), "outline_color": v_out.get(),
                "display_cn": v_d_cn.get(), "display_date": v_d_date.get(), 
                "display_reason": v_d_reason.get(), "display_location": v_d_loc.get(), "display_contact": v_d_cont.get(),
                "auto_font": v_auto.get(), "fontsize": v_fontsize.get(), "textalign": v_textalign.get(), "linespacing": v_linespacing.get(),
                "lbl_cn": v_lbl_cn.get(), "lbl_date": v_lbl_date.get(), "lbl_reason": v_lbl_reason.get(),
                "lbl_loc": v_lbl_loc.get(), "lbl_contact": v_lbl_contact.get(),
                "use_image": v_use_img.get(), "image_path": v_img_path.get()
            }
        def save():
            try:
                new_s = form_settings()
                stamp_pdf(240, 110, new_s, "TEST", datetime.datetime.now())
            except Exception as exc:
                messagebox.showwarning("Verificați setările", str(exc), parent=diag)
                return
            self._save_settings(new_s)
            self._refresh_stamp()
            diag.destroy()

        left_f = tk.Frame(diag, bg="#1a1a2e")
        left_f.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        
        notebook = ttk.Notebook(left_f)
        notebook.pack(fill="both", expand=True)

        t1 = tk.Frame(notebook, bg="#1a1a2e", padx=15, pady=15)
        notebook.add(t1, text="Date & Câmpuri")
        tk.Label(t1, text="Valorile Metadata:", font=("Segoe UI", 10, "bold"), bg="#1a1a2e", fg="#e94560").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0,5))
        tk.Label(t1, text="Motiv (Reason):", bg="#1a1a2e", fg="#eaeaea").grid(row=1, column=0, sticky="w")
        tk.Entry(t1, textvariable=v_reason, width=30).grid(row=1, column=1, pady=2)
        tk.Label(t1, text="Locație (Location):", bg="#1a1a2e", fg="#eaeaea").grid(row=2, column=0, sticky="w")
        tk.Entry(t1, textvariable=v_location, width=30).grid(row=2, column=1, pady=2)
        tk.Label(t1, text="Contact:", bg="#1a1a2e", fg="#eaeaea").grid(row=3, column=0, sticky="w")
        tk.Entry(t1, textvariable=v_contact, width=30).grid(row=3, column=1, pady=2)

        tk.Label(t1, text="Elemente vizibile pe PDF:", font=("Segoe UI", 10, "bold"), bg="#1a1a2e", fg="#e94560").grid(row=4, column=0, columnspan=2, sticky="w", pady=(15,5))
        tk.Checkbutton(t1, text="Numele (CN)", variable=v_d_cn, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").grid(row=5, column=0, sticky="w")
        tk.Checkbutton(t1, text="Data Semnării", variable=v_d_date, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").grid(row=5, column=1, sticky="w")
        tk.Checkbutton(t1, text="Motivul", variable=v_d_reason, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").grid(row=6, column=0, sticky="w")
        tk.Checkbutton(t1, text="Locația", variable=v_d_loc, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").grid(row=6, column=1, sticky="w")
        tk.Checkbutton(t1, text="Contactul", variable=v_d_cont, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").grid(row=7, column=0, sticky="w")

        t2 = tk.Frame(notebook, bg="#1a1a2e", padx=15, pady=15)
        notebook.add(t2, text="Aspect Vizual")
        tk.Label(t2, text="Culori și Contur:", font=("Segoe UI", 10, "bold"), bg="#1a1a2e", fg="#e94560").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0,5))
        tk.Label(t2, text="Grosime chenar:", bg="#1a1a2e", fg="#eaeaea").grid(row=1, column=0, sticky="w")
        tk.Spinbox(t2, from_=0, to=5, textvariable=v_border, width=10).grid(row=1, column=1, sticky="w", pady=2)
        button(t2, '🎨 Fundal', lambda: choose_color(v_bg),
               "Alege culoarea de fundal.").grid(row=2, column=0, pady=5, sticky="w")
        button(t2, '🎨 Text/Contur', lambda: choose_color(v_out),
               "Alege culoarea textului și a conturului.").grid(row=2, column=1, pady=5, sticky="w")

        tk.Label(t2, text="Formatare Text:", font=("Segoe UI", 10, "bold"), bg="#1a1a2e", fg="#e94560").grid(row=3, column=0, columnspan=2, sticky="w", pady=(15,5))
        tk.Label(t2, text="Mărime fixă (pt)", bg="#1a1a2e", fg="#eaeaea").grid(row=4, column=0, sticky="w")
        font_box = tk.Spinbox(t2, from_=4, to=36, textvariable=v_fontsize, width=10,
                              state="disabled" if v_auto.get() else "normal")
        font_box.grid(row=4, column=1, sticky="w", pady=2)
        tk.Checkbutton(t2, text="Adaptează textul la chenar", variable=v_auto,
                       command=lambda: font_box.config(state="disabled" if v_auto.get() else "normal"),
                       bg="#1a1a2e", fg="white", selectcolor="#0f3460").grid(
                           row=6, column=0, columnspan=2, sticky="w", pady=5)
        tk.Label(t2, text="Aliniere Text:", bg="#1a1a2e", fg="#eaeaea").grid(row=5, column=0, sticky="w")
        cb_align = tk.OptionMenu(t2, v_textalign, "left", "center", "right")
        cb_align.config(bg="#1a1a2e", fg="#eaeaea", activebackground="#0f3460",
                        activeforeground="#eaeaea", highlightthickness=0, bd=0)
        cb_align["menu"].config(bg="#1a1a2e", fg="#eaeaea")
        cb_align.grid(row=5, column=1, sticky="w", pady=2)

        t3 = tk.Frame(notebook, bg="#1a1a2e", padx=15, pady=15)
        notebook.add(t3, text="Etichete (Prefixe)")
        tk.Label(t3, text="Lasă gol pentru a ascunde prefixul:", font=("Segoe UI", 9, "bold"), bg="#1a1a2e", fg="#e94560").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0,10))
        tk.Label(t3, text="Prefix Nume (CN):", bg="#1a1a2e", fg="#eaeaea").grid(row=1, column=0, sticky="w")
        tk.Entry(t3, textvariable=v_lbl_cn, width=35).grid(row=1, column=1, pady=2)
        tk.Label(t3, text="Prefix Dată:", bg="#1a1a2e", fg="#eaeaea").grid(row=2, column=0, sticky="w")
        tk.Entry(t3, textvariable=v_lbl_date, width=35).grid(row=2, column=1, pady=2)
        tk.Label(t3, text="Prefix Motiv:", bg="#1a1a2e", fg="#eaeaea").grid(row=3, column=0, sticky="w")
        tk.Entry(t3, textvariable=v_lbl_reason, width=35).grid(row=3, column=1, pady=2)
        tk.Label(t3, text="Prefix Locație:", bg="#1a1a2e", fg="#eaeaea").grid(row=4, column=0, sticky="w")
        tk.Entry(t3, textvariable=v_lbl_loc, width=35).grid(row=4, column=1, pady=2)

        t4 = tk.Frame(notebook, bg="#1a1a2e", padx=15, pady=15)
        notebook.add(t4, text="Imagine / Logo")
        tk.Checkbutton(t4, text="Afișează o imagine în stânga (ex: Logo / Ștampilă)", variable=v_use_img, bg="#1a1a2e", fg="#4ade80", selectcolor="#0f3460").pack(anchor="w", pady=(0, 10))
        tk.Label(t4, text="Calea către imagine (PNG / JPG):", bg="#1a1a2e", fg="#eaeaea").pack(anchor="w")
        f_img = tk.Frame(t4, bg="#1a1a2e")
        f_img.pack(fill="x", pady=5)
        tk.Entry(f_img, textvariable=v_img_path).pack(side="left", fill="x", expand=True, padx=(0, 5))
        def browse_img():
            logging.info("Buton apăsat: browse_img (Alege imagine)")
            p = filedialog.askopenfilename(filetypes=[("Imagini", "*.png *.jpg *.jpeg")])
            if p:
                logging.info(f"Imagine selectată: {p}")
                v_img_path.set(p)
            update_preview()
        button(f_img, '📂 Alege...', browse_img,
               "Alege o imagine pentru siglă sau ștampilă.").pack(side="right")

        # PREVIEW
        right_f = tk.Frame(diag, bg="#16213e", padx=20, pady=20, width=350)
        right_f.pack(side="right", fill="y")
        tk.Label(right_f, text="PREVIZUALIZARE LIVE", font=("Segoe UI", 12, "bold"), bg="#16213e", fg="#eaeaea").pack(pady=(0,10))
        cvs_preview = tk.Canvas(right_f, width=350, height=200, bg="#dcdcdc", bd=0, highlightthickness=0)
        cvs_preview.pack(pady=10)
        button(right_f, '💾 SALVEAZĂ SETĂRI', save,
               "Salvează aspectul și actualizează semnătura.").pack(side="bottom", fill="x")

        def update_preview(*args):
            cvs_preview.delete("all")
            try:
                settings = form_settings()
                task = self._current_task()
                rect = fitz.Rect(task.box) if task else fitz.Rect(0, 0, 240, 110)
                w, h = rect.width, rect.height
                if task and task.turn % 180:
                    w, h = h, w
                cert = self.cert_mapping.get(self.cert_combo_var.get())
                pdf = stamp_pdf(w, h, settings, cert["cn"] if cert else "NUME PRENUME", datetime.datetime.now())
                with fitz.open(stream=pdf, filetype="pdf") as doc:
                    p = doc[0]
                    p.set_rotation((task.turn + self.viewport.rotation) % 360 if task and self.viewport else 0)
                    img = render(p, p.rect, 330, 180)
                diag._preview_logo = ImageTk.PhotoImage(img)
                cvs_preview.create_image(175, 100, image=diag._preview_logo)
            except Exception as exc:
                cvs_preview.create_text(175, 100, width=310, fill="#932330", text=str(exc))

        for var in (v_reason, v_location, v_contact, v_border, v_bg, v_out, v_d_cn, v_d_date, v_d_reason, v_d_loc, v_d_cont, v_auto, v_fontsize, v_textalign, v_lbl_cn, v_lbl_date, v_lbl_reason, v_lbl_loc, v_lbl_contact, v_use_img, v_img_path):
            var.trace_add("write", update_preview)
            
        for tab in (t1, t2, t4):
            for control in tab.winfo_children():
                if isinstance(control, tk.Checkbutton):
                    tooltip(control, "Ajustează automat fontul la spațiul disponibil." if tab is t2
                            else "Include sigla în semnătură." if tab is t4
                            else f"Afișează în semnătură câmpul „{control.cget('text')}”.")
        tooltip(cb_align, "Alege alinierea textului în chenar.")
        update_preview()

    # Lucrul cu PDF-uri rulează într-un singur fir pe durata lotului.
    # Actualizările Tk rămân exclusiv în firul interfeței.
    def _worker(self, items, process, done, token_args=None):
        events = queue.Queue()
        self.progress_val.set(0)
        self._working = True

        def run():
            token = None
            try:
                if token_args is not None:
                    token = HardwareTokenHSM(*token_args)
                for item in items:
                    try:
                        result = process(item, token)
                    except Exception as exc:
                        result = exc
                    events.put(("item", item, result))
            except Exception as exc:
                events.put(("error", None, exc))
            finally:
                if token:
                    try:
                        token.logout()
                    except Exception as exc:
                        events.put(("error", None, exc))
                events.put(("done", None, None))

        results, errors = [], []

        def poll():
            while True:
                try:
                    kind, item, result = events.get_nowait()
                except queue.Empty:
                    self.after(50, poll)
                    return
                if kind == "done":
                    self._working = False
                    done(results, errors)
                    return
                if kind == "error":
                    errors.append(str(result))
                    continue
                results.append((item, result))
                self.progress_val.set(len(results) * 100 / len(items))
                self._batch_label.set(f"Procesate {len(results)} din {len(items)}")

        threading.Thread(target=run, daemon=True).start()
        poll()

    def _end_review(self):
        if self._working:
            return
        self.pin_var.set("")
        self._review.destroy()
        self._busy = False
        self.btn_sign.config(state="normal")
        self._schedule_resize()

    def _export_report(self):
        if not self._report:
            messagebox.showinfo("Raport", "Semnați mai întâi un lot sau verificați un lot blocat.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="Raport-semnare.csv",
                                          filetypes=[("CSV", "*.csv")])
        if path:
            try:
                with open(path, "w", encoding="utf-8-sig", newline="") as stream:
                    writer = csv.writer(stream, delimiter=";")
                    writer.writerow(["Document", "Pagina", "Stare", "Rezultat", "Eroare", "Copie reparată"])
                    for name, row in self._report.items():
                        writer.writerow(["'" + str(v) if str(v).lstrip().startswith(("=", "+", "-", "@"))
                                         else v for v in (name, *row)])
            except OSError as exc:
                messagebox.showerror("Raport CSV", str(exc))

    def _start_batch(self, retry=False):
        if self._busy or self._reading:
            return
        tasks = tuple(t for t in self.tasks if not retry or t.pdf_path in self._failed)
        if retry and not tasks:
            messagebox.showinfo("Reluare", "Nu există documente eșuate cu chenar.")
            return
        if not tasks:
            messagebox.showwarning("Lot incomplet", "Desenați cel puțin un chenar.")
            return
        cert = self.cert_mapping.get(self.cert_combo_var.get())
        if not cert:
            messagebox.showwarning("Certificat", "Citiți certificatele și selectați certificatul dorit.")
            return
        self._busy = True
        self._drag_start = None
        self.btn_sign.config(state="disabled")
        dialog = self._review = tk.Toplevel(self)
        dialog.title("Verificarea lotului · v1.04")
        dialog.geometry("800x640")
        dialog.minsize(580, 540)
        dialog.configure(bg="#16213e")
        dialog.transient(self)
        dialog.grab_set()
        dialog.protocol("WM_DELETE_WINDOW", self._end_review)
        # Rândurile egale păstrează PIN-ul la centru indiferent de conținut.
        dialog.columnconfigure(0, weight=1)
        for row in (0, 2):
            dialog.rowconfigure(row, weight=1, uniform="review", minsize=1)
        self._review_top = tk.Frame(dialog, bg="#16213e")
        self._review_top.grid(row=0, column=0, sticky="nsew")
        self._review_top.pack_propagate(False)
        self._batch_label = tk.StringVar(value="Verific semnăturile existente și pregătesc previzualizările…")
        tk.Label(self._review_top, textvariable=self._batch_label, bg="#16213e", fg="white",
                 font=("Segoe UI", 11, "bold"), pady=10).pack(fill="x")
        ttk.Progressbar(self._review_top, variable=self.progress_val, maximum=100).pack(fill="x", padx=16)
        self._retry = retry
        settings = self.settings.copy()
        args = (self._get_active_dll_path(), cert["slot"], cert["cka_id"])
        tasks = [self._with_repair(t) for t in tasks]
        self._worker(tasks, lambda t, _: prepare_for_review(t, settings, cert["cert_der"]),
                     lambda rows, errs: self._show_review(rows, errs, args))

    def _with_repair(self, task):
        copy = self._repairs.get((task.pdf_path, task.source_hash))
        if copy and Path(copy.repaired_path).is_file():
            return replace(task, repaired_path=copy.repaired_path, repaired_hash=copy.repaired_hash)
        return task

    def _repair_blocked(self, candidates, rows, errors, args):
        dialog = self._review
        self.pin_var.set("")
        for child in dialog.winfo_children():
            if child != self._review_top:
                child.destroy()
        if hasattr(self, "_review_content") and self._review_content.winfo_exists():
            self._review_content.destroy()
        self._batch_label.set("Repar copii în folderul Reparate. Originalele rămân intacte.")
        settings = self.settings.copy()
        cert = self.cert_mapping[self.cert_combo_var.get()]["cert_der"]

        def finish(results, errs):
            updated = {}
            saved = []
            for task, result in results:
                if isinstance(result, Exception):
                    updated[task.pdf_path] = (task, result)
                    continue
                copy, plan = result
                self._repairs[(task.pdf_path, task.source_hash)] = copy
                updated[task.pdf_path] = (copy, plan)
                saved.append(copy.repaired_path)
            merged = [updated.get(t.pdf_path, (t, result)) for t, result in rows]
            messagebox.showinfo("Rezultat reparare",
                                f"Copii salvate în Reparate: {len(saved)} din {len(candidates)}. "
                                "Originalele au rămas intacte. Verificați rezultatele înainte de semnare.\n"
                                + "\n".join(saved[:8]), parent=dialog)
            self._show_review(merged, errors + errs, args, attempted=True)

        def process(task, _):
            copy = repair_copy(task)
            try:
                return copy, prepare_for_review(copy, settings, cert)
            except Exception as exc:
                return copy, exc

        self._worker(candidates, process, finish)

    def _show_review(self, rows, errors, args, attempted=False):
        dialog = self._review
        candidates = [t for t, result in rows if isinstance(result, RepairablePageMode)]
        if candidates and not attempted and self.auto_repair.get():
            names = "\n".join(Path(t.pdf_path).name for t in candidates[:8])
            messagebox.showinfo("Reparare automată",
                                f"Se vor crea {len(candidates)} copii în Reparate pentru dublura /PageMode. "
                                f"Originalele și PDF-urile semnate rămân intacte.\n{names}", parent=dialog)
            self._repair_blocked(candidates, rows, errors, args)
            return
        by_path = {t.pdf_path: result for t, result in rows}
        plans = [p for _, p in rows if not isinstance(p, Exception)]
        blocked = len(rows) - len(plans)
        paths = list(by_path) if self._retry else self.pdf_paths.copy()
        skipped = len(paths) - len(rows)
        for path, result in by_path.items():
            if isinstance(result, Exception):
                self._issues[path] = str(result).strip() or f"Verificare nereușită ({type(result).__name__})."
                self._update_ui_list(path, "✗")
            elif self._issues.pop(path, None):
                self._update_ui_list(path, "▣")
        report = {} if self._retry else {path: ("", "Fără chenar", "", "", "") for path in paths}
        for task, result in rows:
            error = isinstance(result, Exception)
            report[task.pdf_path] = (task.page_index+1, "Blocat" if error else "Pregătit", "",
                                     self._issues[task.pdf_path] if error else "", task.repaired_path)

        def record():
            if not self._retry:
                self._report.clear()
                self._failed.clear()
            self._report.update(report)
            self._failed.update(by_path)
            for path, row in report.items():
                if row[1] == "Blocat":
                    self._update_ui_list(path, "✗")
        if not plans and rows:
            record()
        elif attempted:
            # La revenirea din reparare, o copie pregătită încă nu este semnată.
            if not self._retry:
                self._report.clear()
                self._failed.clear()
            self._report.update(report)
            self._failed.update(path for path, result in by_path.items() if isinstance(result, Exception))
        self._batch_label.set(f"{len(plans)} pregătite    •    {blocked} blocate    •    {skipped} fără chenar")
        top = self._review_content = tk.Frame(self._review_top, bg="#16213e")
        top.pack(fill="both", expand=True)
        bottom = tk.Frame(dialog, bg="#16213e")
        bottom.grid(row=2, column=0, sticky="nsew")
        bottom.pack_propagate(False)
        controls = tk.Frame(bottom, bg="#16213e")
        controls.pack(side="bottom", fill="x", padx=16, pady=14)
        button(controls, 'Înapoi', self._end_review,
               "Revino la documente pentru corecții, fără a semna.").pack(side="left")
        if candidates and not attempted:
            button(controls, "Repară documentele blocate",
                   lambda: self._repair_blocked(candidates, rows, errors, args),
                   "Creează copii în Reparate pentru dublurile /PageMode din PDF-uri nesemnate și le verifică din nou.").pack(side="left", padx=6)
        tk.Label(top, text=self.cert_combo_var.get(), bg="#16213e",
                 fg="#a6c4e5", wraplength=540).pack(pady=5)
        label = tk.Label(top, bg="#16213e", fg="white", wraplength=740, justify="left")
        label.pack(side="bottom", pady=6)
        top.bind("<Configure>", lambda e: label.config(wraplength=max(1, e.width - 40)))
        table = tk.Frame(top, bg="#16213e")
        table.pack(fill="both", expand=True, padx=16, pady=4)
        files = tk.Listbox(table, height=8, exportselection=False, bg="#101a30",
                           fg="white", selectbackground="#23659a", bd=0, activestyle="none")
        scroll = ttk.Scrollbar(table, command=files.yview)
        files.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        files.pack(side="left", fill="both", expand=True)
        image = tk.Label(bottom, bg="#16213e", bd=0)
        detail = tk.Frame(bottom, bg="#101a30")
        reason = tk.Text(detail, wrap="word", height=3, width=1, font=("Segoe UI", 11),
                         bg="#101a30", fg="#ffd2bf", padx=12, pady=10, bd=0)
        reason_scroll = ttk.Scrollbar(detail, command=reason.yview)
        reason.config(yscrollcommand=reason_scroll.set)
        reason_scroll.pack(side="right", fill="y")
        reason.pack(fill="both", expand=True)
        for path in paths:
            item = by_path.get(path)
            state = "Fără chenar" if item is None else "Blocat" if isinstance(item, Exception) else "Pregătit"
            if isinstance(item, RepairablePageMode):
                state = "Blocat · reparabil"
            elif item is not None and not isinstance(item, Exception) and item.task.repaired_path:
                state = "Pregătit · copie reparată"
            files.insert("end", f"  {state}    ·    {Path(path).name}")
            if isinstance(item, Exception):
                files.itemconfig("end", fg="#ffa897")

        def select(event=None):
            if not files.curselection():
                return
            path = paths[files.curselection()[0]]
            item = by_path.get(path)
            if item is None or isinstance(item, Exception):
                image.pack_forget()
                detail.pack(fill="both", expand=True, padx=16, pady=6)
                blocked_file = isinstance(item, Exception)
                label.config(text="Motivul blocării" if blocked_file else "Document omis",
                             fg="#ffa897" if blocked_file else "white")
                explanation = self._issues[path] if blocked_file else "Desenați un chenar pentru a include fișierul."
                reason.config(state="normal")
                reason.delete("1.0", "end")
                reason.insert("1.0", f"{explanation}\n\n{path}")
                reason.yview_moveto(0)
                reason.config(state="disabled")
                return
            detail.pack_forget()
            image.pack(fill="both", expand=True, padx=16, pady=6)
            label.config(fg="white")
            source = item.task.repaired_path or path
            label.config(text=f"{source}\nPagina {item.task.page_index+1}  ·  "
                              f"{len(item.previous)} semnături anterioare verificate  ·  "
                              f"Vizualizare {self._view_angles.get((path, item.task.page_index), 0)}°")
            angle = self._view_angles.get((path, item.task.page_index), 0)
            preview = item.preview.rotate(-angle, expand=True)
            preview.thumbnail((max(1, image.winfo_width()), max(1, image.winfo_height())),
                              Image.Resampling.LANCZOS)
            image.photo = ImageTk.PhotoImage(preview)
            image.config(image=image.photo)

        def navigate(event):
            if self._working or not files.winfo_exists():
                return "break"
            direction = document_step(event)
            selected = files.curselection()
            current = selected[0] if selected else files.index("active")
            target = max(0, min(len(paths)-1, current + direction))
            if target != current:
                files.selection_clear(0, "end")
                files.selection_set(target)
                files.selection_anchor(target)
                files.activate(target)
                files.see(target)
                select()
            return "break"

        # Consumăm evenimentul înainte de navigarea implicită Tk pentru a evita saltul dublu.
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>", "<Up>", "<Down>"):
            for widget in (files, reason, scroll, reason_scroll, dialog):
                widget.bind(sequence, navigate)
        files.bind("<<ListboxSelect>>", select)
        image.bind("<Configure>", select)
        first = next((i for i, path in enumerate(paths) if isinstance(by_path.get(path), Exception)), 0)
        files.selection_set(first)
        files.selection_anchor(first)
        files.activate(first)
        files.see(first)
        select()
        if errors:
            messagebox.showerror("Verificare", "\n".join(errors), parent=dialog)
            return
        if not plans:
            files.focus_set()
            return
        panel = tk.Frame(dialog, bg="#22365b", padx=32, pady=9)
        panel.grid(row=1, column=0, pady=4)
        tk.Label(panel, text="PIN token", font=("Segoe UI", 15, "bold"),
                 fg="white", bg="#22365b").pack()
        border = tk.Frame(panel, bg="#ffc857", padx=3, pady=3)
        border.pack(pady=4)
        entry = tk.Entry(border, textvariable=self.pin_var, show="●", width=18, justify="center",
                         font=("Segoe UI", 18, "bold"), bg="white", fg="#16213e",
                         insertbackground="#16213e", bd=0, highlightthickness=0, exportselection=False)
        entry.pack(ipady=4)
        hint = tk.Label(panel, bg="#22365b", font=("Segoe UI", 10, "bold"))
        hint.pack()

        def confirm():
            pin = self.pin_var.get()
            if not pin.strip() or self._working:
                entry.focus_set()
                return
            if (blocked or skipped) and not messagebox.askokcancel(
                "Lot parțial", f"Se semnează {len(plans)} din {len(paths)} documente. Continuați?",
                parent=dialog
            ):
                return
            self.pin_var.set("")
            record()
            self._attempt = plans
            panel.destroy()
            controls.destroy()
            self._batch_label.set("Se conectează tokenul…")
            dll, slot, key = args
            self._worker(plans, sign_prepared, self._finish_batch, (dll, pin, slot, key))

        sign = button(controls, 'Semnează documentul' if len(plans) == 1 else f'Semnează {len(plans)} documente', confirm,
               "Semnează numai documentele pregătite, folosind PIN-ul introdus.")
        sign.pack(side="right")

        def update_pin(*_):
            filled = bool(self.pin_var.get().strip())
            accent = "#70e5b0" if filled else "#ffc857"
            border.config(bg=accent)
            hint.config(text="PIN introdus" if filled else "Introdu PIN-ul pentru a semna", fg=accent)
            sign.config(state="normal" if filled else "disabled", bg=BUTTON_COLOR if filled else "#374967")

        trace = self.pin_var.trace_add("write", update_pin)
        entry.bind("<Destroy>", lambda _: self.pin_var.trace_remove("write", trace))
        update_pin()
        for key in ("<Up>", "<Down>"):
            entry.bind(key, navigate)
        entry.focus_set()

    def _finish_batch(self, rows, errors):
        saved = []
        completed = {plan.task.pdf_path for plan, _ in rows}
        for plan in self._attempt:
            if plan.task.pdf_path not in completed:
                rows.append((plan, RuntimeError("; ".join(errors) or "Token indisponibil")))
        for plan, result in rows:
            path = plan.task.pdf_path
            if isinstance(result, Exception):
                self._issues[path] = str(result).strip() or type(result).__name__
                self._report[path] = (plan.task.page_index+1, "Eșuat", "", self._issues[path], plan.task.repaired_path)
                self._update_ui_list(path, "✗")
                errors.append(f"{Path(path).name} — {result}")
            else:
                self._failed.discard(path)
                self._report[path] = (plan.task.page_index+1, "Semnat", str(result), "", plan.task.repaired_path)
                saved.append(result)
                self._update_ui_list(path, "✓")
        self._attempt = []
        self._end_review()
        summary = f"Semnate și verificate {len(saved)} din {len(rows)} încercate. De reluat: {len(self._failed)}. Rezultatele sunt în Semnate."
        if len(saved) == 1:
            summary += f"\n{saved[0]}"
        self.status.set(summary)
        if errors:
            messagebox.showwarning("Rezultat lot", summary + "\n\n" + "\n".join(errors))
        else:
            messagebox.showinfo("Rezultat lot", summary)

    def _scroll_pages(self, action, value, units=None):
        if self._busy or self._drag_start or self.total_pages < 2:
            return
        if action == "moveto":
            page = round(float(value) * self.total_pages)
        else:
            page = self.current_page + int(value)
        page = max(0, min(page, self.total_pages - 1))
        if page != self.current_page:
            self._load_pdf_preview(self.current_idx, page)

    def _update_page_controls(self):
        if self.total_pages > 1:
            if not self.page_scroll.winfo_manager():
                self.page_scroll.pack(side="right", fill="y", before=self.canvas)
            self.page_scroll.set(self.current_page/self.total_pages, (self.current_page+1)/self.total_pages)
        else:
            self.page_scroll.pack_forget()
        self.page_entry_var.set(str(self.current_page + 1))
        self.page_label.config(text=f"/ {self.total_pages}")

    def _page_first(self):
        logging.info("Buton apăsat: _page_first (Prima pagină)")
        if self.current_idx != -1: self._load_pdf_preview(self.current_idx, 0)

    def _page_prev(self):
        logging.info("Buton apăsat: _page_prev (Pagina anterioară)")
        if self.current_idx != -1 and self.current_page > 0: self._load_pdf_preview(self.current_idx, self.current_page - 1)

    def _page_next(self):
        logging.info("Buton apăsat: _page_next (Pagina următoare)")
        if self.current_idx != -1 and self.current_page < self.total_pages - 1: self._load_pdf_preview(self.current_idx, self.current_page + 1)

    def _page_last(self):
        logging.info("Buton apăsat: _page_last (Ultima pagină)")
        if self.current_idx != -1: self._load_pdf_preview(self.current_idx, self.total_pages - 1)

    def _page_goto(self, event=None):
        logging.info("Buton apăsat/Eveniment: _page_goto (Mergi la pagina specificată)")
        if self.current_idx != -1:
            try:
                p = int(self.page_entry_var.get()) - 1
                self._load_pdf_preview(self.current_idx, p)
            except ValueError:
                self._update_page_controls()

    def _schedule_resize(self, event=None):
        self._drag_start = None
        if self._resize_job:
            self.after_cancel(self._resize_job)
        self._resize_job = self.after(180, self._resize_preview)

    def _resize_preview(self):
        self._resize_job = None
        if not self._busy and self.current_idx != -1 and self.viewport:
            self._load_pdf_preview(self.current_idx, self.current_page)

    def _load_pdf_preview(self, idx, page_num=0):
        if self._busy:
            return
        if (idx, page_num) != (self.current_idx, self.current_page):
            self._zoom = 1
            self.canvas.xview_moveto(0)
            self.canvas.yview_moveto(0)
        self._occupied = []
        self.current_idx = idx
        self._drag_start = self.viewport = self._source_hash = None
        self._empty_fields = []
        self.canvas.delete("all")
        self.current_page = self.total_pages = 0
        path = self.pdf_paths[idx]
        self.listb.select_idx(idx)
        if getattr(self, "_group_key", None) != tuple(self.pdf_paths):
            self._groups()
        try:
            data = Path(path).read_bytes()
            current_hash = fingerprint(data)
            with fitz.open(stream=data, filetype="pdf") as doc:
                if doc.needs_pass or doc.is_repaired or not doc.page_count:
                    raise ValueError("PDF protejat, reparat sau fără pagini.")
                self.total_pages = doc.page_count
                self.current_page = min(max(0, page_num), self.total_pages - 1)
                page = doc[self.current_page]
                angle = self._view_angles.get((path, self.current_page), 0)
                pw, ph = page.rect.width, page.rect.height
                if angle % 180:
                    pw, ph = ph, pw
                cw, ch = max(1, self.canvas.winfo_width()), max(1, self.canvas.winfo_height())
                scale = min(min(cw/pw, ch/ph, 2)*self._zoom, (16000000/(pw*ph))**.5)
                pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale).prerotate(angle))
                img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)
                for widget in page.widgets():
                    if widget.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE and widget.is_signed:
                        self._occupied.append(widget_box(page, widget))
                    elif widget.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE:
                        rect = widget_box(page, widget)
                        if not rect.is_empty and page.rect.contains(rect):
                            self._empty_fields.append(tuple(rect))
            offset = (max(0, (cw-img.width)//2), max(0, (ch-img.height)//2))
            self.canvas.config(scrollregion=(0, 0, max(cw,img.width), max(ch,img.height)))
            self._current_photoimg = ImageTk.PhotoImage(img)
            self.canvas.create_image(*offset, anchor="nw", image=self._current_photoimg)
            self.viewport = Viewport(offset, img.size, (pw, ph), angle)
            self._source_hash = current_hash
            self._update_page_controls()
            for box in self._occupied:
                self.canvas.create_rectangle(*self.viewport.to_screen(box), outline="#ff9500", width=2)
            for box in self._empty_fields:
                self.canvas.create_rectangle(*self.viewport.to_screen(box), outline="#008d77", dash=(4, 3))
            self._refresh_stamp()
            if path in self._issues:
                self.status.set(f"Ultima verificare · {self._issues[path]}")
        except Exception as exc:
            self.viewport = self._source_hash = None
            self._update_page_controls()
            self.canvas.delete("all")
            self.status.set(f"Nu se poate încărca {Path(path).name} — {exc}")
            self.tasks = [t for t in self.tasks if t.pdf_path != path]

    def _current_task(self):
        if self.current_idx == -1:
            return None
        path = self.pdf_paths[self.current_idx]
        return next((t for t in self.tasks if t.pdf_path == path and t.page_index == self.current_page), None)

    def _refresh_stamp(self, *args):
        if self._busy or not self.viewport or self._drag_start:
            return
        self.canvas.delete("handles")
        self.canvas.delete("sig_rect")
        task = self._current_task()
        if not task:
            self.status.set("Trasați chenarul pe pagină sau apăsați într-un câmp liber marcat cu verde.")
            return
        if task.source_hash != self._source_hash:
            self.status.set("Fișier modificat. Redesenați chenarul înainte de semnare.")
            return
        coords = self.viewport.to_screen(task.box)
        rect = fitz.Rect(task.box)
        width, height = (rect.height, rect.width) if task.turn % 180 else (rect.width, rect.height)
        cert = self.cert_mapping.get(self.cert_combo_var.get())
        name = cert["cn"] if cert else "NUME PRENUME"
        try:
            pdf = stamp_pdf(width, height, self.settings, name, datetime.datetime.now())
            with fitz.open(stream=pdf, filetype="pdf") as doc:
                p = doc[0]
                p.set_rotation((task.turn + self.viewport.rotation) % 360)
                w, h = max(1, round(coords[2]-coords[0])), max(1, round(coords[3]-coords[1]))
                image = render(p, p.rect, w*2, h*2).resize((w, h), Image.Resampling.LANCZOS)
            self._stamp_image = ImageTk.PhotoImage(image)
            self.canvas.create_image(*coords[:2], image=self._stamp_image, anchor="nw", tags="sig_rect")
            self.status.set(f"{rect.width*25.4/72:.1f} × {rect.height*25.4/72:.1f} mm   ·   "
                            + ("Verificați detaliul final înainte de PIN." if cert else "Nume demonstrativ. Selectați certificatul."))
        except Exception as exc:
            self.status.set(str(exc))
        self.canvas.create_rectangle(*coords, outline="#e94560", width=2, tags="sig_rect")

        for x in coords[::2]:
            for y in coords[1::2]:
                self.canvas.create_rectangle(x-4,y-4,x+4,y+4, fill="white", outline="#e94560", tags="handles")
        if any(rect.intersects(other) for other in self._occupied):
            self.status.set("⚠ Suprapunere cu o semnătură existentă (portocaliu). Mutați chenarul.")
            self._update_ui_list(task.pdf_path, "⚠")

    def _rotate_page(self):
        if self._busy or not self.viewport:
            return
        key = self.pdf_paths[self.current_idx], self.current_page
        self._view_angles[key] = (self.viewport.rotation + 90) % 360
        self._fit()

    def _delete_pdf(self, idx):
        if self._busy:
            return
        logging.info(f"Buton apăsat: _delete_pdf (Șterge PDF de la indexul {idx})")
        if idx < 0 or idx >= len(self.pdf_paths): return
        path = self.pdf_paths[idx]
        logging.info(f"Se elimină fișierul: {path}")
        self._issues.pop(path, None)
        self._repairs = {key: copy for key, copy in self._repairs.items() if key[0] != path}
        self._view_angles = {key: angle for key, angle in self._view_angles.items() if key[0] != path}
        self._failed.discard(path)
        self.pdf_paths.pop(idx)
        self.tasks = [t for t in self.tasks if t.pdf_path != path]
        
        self.listb.delete(idx)
        
        if not self.pdf_paths:
            self._clear_all()
        else:
            if self.current_idx == idx:
                new_idx = min(idx, len(self.pdf_paths) - 1)
                self.listb.select_idx(new_idx)
                self._load_pdf_preview(new_idx)
            elif self.current_idx > idx:
                self.current_idx -= 1
                self._load_pdf_preview(self.current_idx, self.current_page)
            else:
                self._groups()

    def _add_pdfs(self):
        if self._busy:
            return
        logging.info("Buton apăsat: _add_pdfs (Adaugă documente PDF)")
        files = filedialog.askopenfilenames(filetypes=[("PDF", "*.pdf")])
        for f in files:
            logging.info(f"Fișier adăugat la listă: {f}")
            if f not in self.pdf_paths:
                self.pdf_paths.append(f); self.listb.insert("end", os.path.basename(f))
        if self.pdf_paths: self._load_pdf_preview(0)

    def _on_drop(self, event):
        if self._busy:
            return
        files = self.tk.splitlist(event.data)
        added = False
        for f in files:
            if isinstance(f, bytes):
                try:
                    f = f.decode('utf-8')
                except UnicodeDecodeError:
                    if IS_WINDOWS:
                        f = f.decode('mbcs')
                    else:
                        f = f.decode('latin-1')
            if f.lower().endswith('.pdf'):
                if f not in self.pdf_paths:
                    self.pdf_paths.append(f)
                    self.listb.insert("end", os.path.basename(f))
                    added = True
        if added and self.current_idx == -1:
            self._load_pdf_preview(0)
        elif added:
            self._groups()

    def _on_list_select(self, e):
        logging.info("Eveniment: _on_list_select (S-a selectat un fișier din listă)")
        sel = self.listb.curselection()
        if sel: 
            idx = sel[0]
            path = self.pdf_paths[idx]
            page_num = 0
            for t in self.tasks:
                if t.pdf_path == path:
                    page_num = t.page_index
                    break
            self._load_pdf_preview(idx, page_num)

    def _point(self, event):
        return self.canvas.canvasx(event.x), self.canvas.canvasy(event.y)

    def _on_mouse_press(self, event):
        if self._busy or not self.viewport:
            return
        x, y = self._drag_start = self._point(event)
        self._press = (x, y)
        self._move = None
        self._draw_turn = -self.viewport.rotation % 360
        task = self._current_task()
        if task and task.source_hash == self._source_hash:
            box = self.viewport.to_screen(task.box)
            for i in (0, 2):
                for j in (1, 3):
                    if abs(x-box[i]) <= 6 and abs(y-box[j]) <= 6:
                        self._draw_turn = task.turn
                        self._drag_start = box[2-i], box[4-j]
                        return
            if fitz.Rect(box).contains(fitz.Point(x,y)):
                self._draw_turn = task.turn
                self._move = box

    def _drag_points(self, event):
        x, y = self._point(event)
        if not self._move:
            return self._drag_start, (x,y)
        a,b,c,d = self._move
        left, top = self.viewport.offset
        w,h = self.viewport.pixels
        dx = max(left-a, min(x-self._drag_start[0], left+w-c))
        dy = max(top-b, min(y-self._drag_start[1], top+h-d))
        return (a+dx,b+dy), (c+dx,d+dy)

    def _on_mouse_drag(self, event):
        if self._drag_start and not self._busy:
            start, end = self._drag_points(event)
            self.canvas.delete("handles")
            self.canvas.delete("sig_rect")
            self.canvas.create_rectangle(*start, *end, outline="#e94560", width=2, tags="sig_rect")

    def _on_mouse_release(self, event):
        if self._busy or not self.viewport or not self._drag_start:
            return
        start, end = self._drag_points(event)
        self._drag_start = None
        if self._press == self._point(event) and (self._move or self._press != start):
            self._refresh_stamp()
            return
        try:
            field = next((b for b in self._empty_fields
                          if fitz.Rect(self.viewport.to_screen(b)).contains(fitz.Point(*start))), None)
            box = field if field and start == end else self.viewport.selection(start, end)
            path = self.pdf_paths[self.current_idx]
            self.tasks = [task for task in self.tasks if task.pdf_path != path]
            self.tasks.append(SigningTask(path, self.current_page, box, self._source_hash, self._draw_turn))
            self._update_ui_list(path, "")
            self._refresh_stamp()
        except ValueError as exc:
            self._refresh_stamp()
            self.status.set(str(exc))

    def _update_ui_list(self, path, char):
        if char in ("", "▣", "✓"):
            self._issues.pop(path, None)
        if path in self.pdf_paths:
            item = self.listb.items[self.pdf_paths.index(path)]
            item["label"].config(text=f"{char} {Path(path).name}".strip())

    def _clear_all(self):
        if self._busy:
            return
        logging.info("Buton apăsat: _clear_all (Golește toate documentele)")
        self.viewport = self._drag_start = self._source_hash = None
        self.status.set("Adăugați un PDF și trasați chenarul pe pagină.")
        self.pdf_paths, self.tasks = [], []
        self._failed.clear()
        self._issues.clear()
        self._repairs.clear()
        self._view_angles.clear()
        self.page_scroll.pack_forget()
        self._group_key = None
        self.group.set("")
        self.group_label.config(text="Bifează după formatul primei pagini")
        self.group["values"] = ()
        self.listb.delete(0, "end")
        self.canvas.delete("all")
        self.cert_combo_var.set("")
        self.cert_combo["menu"].delete(0, "end")
        self.current_idx = -1
        self.current_page = 0
        self.total_pages = 0
        if hasattr(self, 'page_entry_var'):
            self.page_entry_var.set("1")
            self.page_label.config(text="/ 1")

    def _style_widgets(self):
        s = ttk.Style()
        s.theme_use("default")
        s.configure("TProgressbar", troughcolor="#1a1a2e", background="#e94560", thickness=12)

if __name__ == "__main__":
    app = PDFSignerApp()
    app.mainloop()
