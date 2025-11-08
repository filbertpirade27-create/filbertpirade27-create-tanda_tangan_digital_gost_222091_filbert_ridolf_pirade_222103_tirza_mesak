import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from gost_sign.keys.generate import (
    generate_private_key,
    derive_public_key,
    list_supported_curves_256,
    DEFAULT_CURVE_ID,
)
from gost_sign.signature.signing import sign_message, verify_message
from gost_sign.utils.files import ensure_dir, write_hex, read_hex, KEYS_DIR
from gost_sign.utils.sigfile import write_signature_file, read_signature_file, SIG_DIR
from gost_sign.hash.streebog import digest256, digest512
import os


class GOSTSignStudioTk:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("GOST Sign Studio")
        self.root.geometry("1280x720")
        self.root.minsize(960, 600)

        # In-memory key storage
        self.private_key: bytes | None = None
        self.public_key: bytes | None = None
        self.curve_id: str = DEFAULT_CURVE_ID
        self.hash_algo: str = 'streebog256'
        self.last_signature: bytes | None = None
        self.last_digest_hex: str | None = None
        self.last_signed_source: str | None = None  # 'text' atau path file

        # Modern, elegant dark style palette
        self.colors = {
            "bg": "#0b1220",
            "panel": "#111827",
            "fg": "#e2e8f0",
            "muted": "#9aa4b2",
            "accent": "#22d3ee",   # cyan
            "accent2": "#22c55e",  # green
            "border": "#1f2937",
        }

        self.root.configure(bg=self.colors["bg"]) 
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        # Base styles
        style.configure("TFrame", background=self.colors["panel"])
        style.configure("TLabel", background=self.colors["panel"], foreground=self.colors["fg"], font=("Segoe UI", 10))

        # Card frame and header label
        style.configure("Card.TFrame", background=self.colors["panel"], borderwidth=1, relief="solid")
        style.configure("Title.TLabel", background=self.colors["panel"], foreground=self.colors["fg"], font=("Segoe UI", 13, "bold"))
        style.configure("Muted.TLabel", background=self.colors["panel"], foreground=self.colors["muted"], font=("Segoe UI", 10))
        style.configure("Badge.TLabel", background=self.colors["border"], foreground=self.colors["fg"], padding=4, font=("Segoe UI", 9))
        style.configure("Header.TFrame", background=self.colors["panel"], borderwidth=0)
        style.configure("HeaderTitle.TLabel", background=self.colors["panel"], foreground=self.colors["fg"], font=("Segoe UI", 16, "bold"))

        # Combobox (select) style yang lebih modern & kontras
        style.configure(
            "Select.TCombobox",
            fieldbackground=self.colors["panel"],
            background=self.colors["border"],
            foreground=self.colors["fg"],
            padding=4,
        )
        style.map(
            "Select.TCombobox",
            fieldbackground=[("focus", "#0e1626"), ("readonly", self.colors["panel"])],
            foreground=[("disabled", self.colors["muted"]), ("readonly", self.colors["fg"])],
            arrowcolor=[("!disabled", self.colors["accent"]), ("pressed", self.colors["accent2"])],
        )

        # Entry (input) style: kontras pada tema gelap
        style.configure(
            "Input.TEntry",
            foreground=self.colors["fg"],
            fieldbackground=self.colors["panel"],
            background=self.colors["border"],
            padding=6,
        )
        style.map(
            "Input.TEntry",
            fieldbackground=[("focus", "#0e1626"), ("!focus", self.colors["panel"]), ("disabled", self.colors["panel"])],
            foreground=[("disabled", self.colors["muted"])],
        )

        # Accent button (kontras teks vs latar)
        style.configure("Accent.TButton", padding=8, foreground="#0b1220")
        style.map(
            "Accent.TButton",
            background=[("!disabled", self.colors["accent"]), ("active", self.colors["accent2"])],
            foreground=[("!disabled", "#0b1220"), ("active", "#0b1220"), ("pressed", "#0b1220"), ("disabled", self.colors["muted"])],
            relief=[("pressed", "sunken"), ("!pressed", "raised")],
        )

        # Secondary button (kontras di latar gelap)
        style.configure("Secondary.TButton", padding=8, foreground=self.colors["fg"])
        style.map(
            "Secondary.TButton",
            background=[("!disabled", self.colors["border"]), ("active", "#2a3648")],
            foreground=[("disabled", self.colors["muted"])],
        )

        self._build_layout()

    def _card(self, parent, title: str) -> ttk.Frame:
        card = ttk.Frame(parent, style="Card.TFrame", padding=14)
        card.grid_propagate(False)
        header = ttk.Label(card, text=title, style="Title.TLabel")
        header.grid(row=0, column=0, sticky="w")
        return card

    def _build_layout(self):
        # Grid: header row, 3 columns cards, summary bottom spanning all
        for i in range(3):
            self.root.grid_columnconfigure(i, weight=1, uniform="col")
        self.root.grid_rowconfigure(0, weight=0)
        self.root.grid_rowconfigure(1, weight=1)
        self.root.grid_rowconfigure(2, weight=0)

        # Header modern
        header = ttk.Frame(self.root, style="Header.TFrame", padding=10)
        header.grid(row=0, column=0, columnspan=3, sticky="nsew")
        try:
            header.grid_columnconfigure(0, weight=1)
            header.grid_columnconfigure(1, weight=0)
            header.grid_columnconfigure(2, weight=0)
            header.grid_columnconfigure(3, weight=0)
        except Exception:
            pass
        self.lbl_title = ttk.Label(header, text="GOST Sign Studio", style="HeaderTitle.TLabel")
        self.lbl_title.grid(row=0, column=0, sticky="w")
        self.lbl_badge_curve = ttk.Label(header, text=f"Curve: {self.curve_id}", style="Badge.TLabel")
        self.lbl_badge_curve.grid(row=0, column=1, sticky="e", padx=(10,0))
        self.lbl_badge_hash = ttk.Label(header, text=f"Hash: {self.hash_algo}", style="Badge.TLabel")
        self.lbl_badge_hash.grid(row=0, column=2, sticky="e")

        # Top cards
        self.keys_card = self._card(self.root, "🔑 Manajemen Kunci")
        self.keys_card.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        # Scrollable container for keys management
        self.keys_card.grid_rowconfigure(1, weight=1)
        self.keys_card.grid_columnconfigure(0, weight=1)
        self.keys_canvas = tk.Canvas(self.keys_card, background=self.colors["panel"], highlightthickness=0)
        self.keys_scrollbar = ttk.Scrollbar(self.keys_card, orient="vertical", command=self.keys_canvas.yview)
        self.keys_canvas.configure(yscrollcommand=self.keys_scrollbar.set)
        self.keys_canvas.grid(row=1, column=0, sticky="nsew", pady=(6,0))
        self.keys_scrollbar.grid(row=1, column=1, sticky="ns", pady=(6,0))
        self.keys_container = ttk.Frame(self.keys_canvas, style="TFrame")
        self.keys_container.bind(
            "<Configure>", lambda e: self.keys_canvas.configure(scrollregion=self.keys_canvas.bbox("all"))
        )
        self.keys_canvas.create_window((0, 0), window=self.keys_container, anchor="nw")
        # Enable mouse wheel scrolling (Windows)
        def _on_mousewheel(event):
            try:
                self.keys_canvas.yview_scroll(-1 * int(event.delta / 120), "units")
            except Exception:
                pass
        self.keys_canvas.bind_all("<MouseWheel>", _on_mousewheel)

        self.sign_card = self._card(self.root, "🖊️ Tanda Tangan")
        self.sign_card.grid(row=1, column=1, sticky="nsew", padx=10, pady=10)

        self.verify_card = self._card(self.root, "✅ Verifikasi")
        self.verify_card.grid(row=1, column=2, sticky="nsew", padx=10, pady=10)

        # Keys card content
        ttk.Label(self.keys_container, text="Pilihan Kurva (TC26)", style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(8, 2))
        self.combo_curve = ttk.Combobox(self.keys_container, values=list_supported_curves_256(), state="readonly", style="Select.TCombobox")
        self.combo_curve.set(DEFAULT_CURVE_ID)
        self.combo_curve.grid(row=2, column=0, sticky="we", pady=(0,8))
        self.combo_curve.bind('<<ComboboxSelected>>', self.on_curve_change)
        ttk.Label(self.keys_container, text="Generate Kunci", style="Muted.TLabel").grid(row=3, column=0, sticky="w", pady=(8, 2))
        ttk.Button(self.keys_container, text="Generate", style="Accent.TButton", command=self.on_generate_keys).grid(row=4, column=0, sticky="w")

        ttk.Label(self.keys_container, text="Simpan/Muat Kunci", style="Muted.TLabel").grid(row=5, column=0, sticky="w", pady=(12, 2))
        btns = ttk.Frame(self.keys_container, style="TFrame")
        btns.grid(row=6, column=0, sticky="w")
        ttk.Button(btns, text="Simpan Kunci", style="Accent.TButton", command=self.on_save_keys).grid(row=0, column=0, padx=(0,8))
        ttk.Button(btns, text="Muat Kunci", style="Secondary.TButton", command=self.on_load_keys).grid(row=0, column=1)

        # Key profile manager
        ttk.Label(self.keys_container, text="Profil Kunci", style="Muted.TLabel").grid(row=7, column=0, sticky="w", pady=(12, 2))
        prof = ttk.Frame(self.keys_container, style="TFrame")
        prof.grid(row=8, column=0, sticky="w")
        self.entry_profile = ttk.Entry(prof, width=24, style="Input.TEntry")
        self.entry_profile.grid(row=0, column=0, padx=(0,8))
        ttk.Button(prof, text="Simpan Profil", style="Secondary.TButton", command=self.on_save_profile).grid(row=0, column=1, padx=(0,8))
        ttk.Button(prof, text="Muat Profil", style="Secondary.TButton", command=self.on_load_profile).grid(row=0, column=2)

        # Sign card content
        ttk.Label(self.sign_card, text="Hash (Streebog)", style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(8, 2))
        self.combo_hash = ttk.Combobox(self.sign_card, values=["streebog256", "streebog512"], state="readonly", style="Select.TCombobox")
        self.combo_hash.set("streebog256")
        self.combo_hash.grid(row=2, column=0, sticky="we", pady=(0,8))
        self.combo_hash.bind('<<ComboboxSelected>>', self.on_hash_change)
        ttk.Label(self.sign_card, text="Data yang akan ditandatangani", style="Muted.TLabel").grid(row=3, column=0, sticky="w", pady=(8, 2))
        self.txt_sign = tk.Text(self.sign_card, height=8, width=40, bg=self.colors["bg"], fg=self.colors["fg"], insertbackground=self.colors["fg"], highlightthickness=1, highlightbackground=self.colors["border"], relief="flat")
        self.txt_sign.grid(row=4, column=0, sticky="nsew")
        self.sign_card.grid_rowconfigure(4, weight=1)
        self.sign_card.grid_columnconfigure(0, weight=1)
        btns_sign = ttk.Frame(self.sign_card, style="TFrame")
        btns_sign.grid(row=5, column=0, sticky="ew", pady=8)
        btns_sign.grid_columnconfigure(0, weight=1, uniform="btns_sign")
        btns_sign.grid_columnconfigure(1, weight=1, uniform="btns_sign")
        ttk.Button(btns_sign, text="Upload Dokumen", style="Secondary.TButton", command=self.on_upload_text_for_sign).grid(row=0, column=0, padx=(0,8), sticky="ew")
        ttk.Button(btns_sign, text="Tanda Tangani", style="Accent.TButton", command=self.on_sign).grid(row=0, column=1, sticky="ew")
        ttk.Button(btns_sign, text="Tanda Tangani File", style="Secondary.TButton", command=self.on_sign_file).grid(row=1, column=0, padx=(0,8), sticky="ew")
        ttk.Button(btns_sign, text="Simpan Signature", style="Secondary.TButton", command=self.on_save_last_signature).grid(row=1, column=1, sticky="ew")

        # Verify card content
        ttk.Label(self.verify_card, text="Data", style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(8, 2))
        self.txt_verify_data = tk.Text(self.verify_card, height=6, width=40, bg=self.colors["bg"], fg=self.colors["fg"], insertbackground=self.colors["fg"], highlightthickness=1, highlightbackground=self.colors["border"], relief="flat")
        self.txt_verify_data.grid(row=2, column=0, sticky="nsew")
        ttk.Label(self.verify_card, text="Tanda Tangan", style="Muted.TLabel").grid(row=3, column=0, sticky="w", pady=(8, 2))
        self.txt_verify_sig = tk.Text(self.verify_card, height=4, width=40, bg=self.colors["bg"], fg=self.colors["fg"], insertbackground=self.colors["fg"], highlightthickness=1, highlightbackground=self.colors["border"], relief="flat")
        self.txt_verify_sig.grid(row=4, column=0, sticky="nsew")
        self.verify_card.grid_rowconfigure(2, weight=1)
        self.verify_card.grid_columnconfigure(0, weight=1)
        btns_verify = ttk.Frame(self.verify_card, style="TFrame")
        btns_verify.grid(row=5, column=0, sticky="ew", pady=8)
        btns_verify.grid_columnconfigure(0, weight=1, uniform="btns_verify")
        btns_verify.grid_columnconfigure(1, weight=1, uniform="btns_verify")
        ttk.Button(btns_verify, text="Upload Dokumen", style="Secondary.TButton", command=self.on_upload_text_for_verify).grid(row=0, column=0, padx=(0,8), sticky="ew")
        ttk.Button(btns_verify, text="Muat Signature", style="Secondary.TButton", command=self.on_load_signature_to_verify).grid(row=0, column=1, sticky="ew")
        ttk.Button(btns_verify, text="Verifikasi", style="Accent.TButton", command=self.on_verify).grid(row=1, column=0, padx=(0,8), sticky="ew")
        ttk.Button(btns_verify, text="Verifikasi File", style="Secondary.TButton", command=self.on_verify_file).grid(row=1, column=1, sticky="ew")

        # Bottom summary card spanning 3 columns
        self.summary_card = self._card(self.root, "📄 Ringkasan & Petunjuk")
        self.summary_card.grid(row=2, column=0, columnspan=3, sticky="nsew", padx=10, pady=(0, 10))
        self.summary_card.grid_columnconfigure(0, weight=1)
        self.summary_text = tk.Text(self.summary_card, height=8, bg=self.colors["bg"], fg=self.colors["fg"], insertbackground=self.colors["fg"], highlightthickness=1, highlightbackground=self.colors["border"], relief="flat")
        self.summary_text.grid(row=1, column=0, sticky="nsew", pady=8)
        # Buat Ringkasan read-only (tidak bisa diedit)
        try:
            self.summary_text.configure(state="disabled")
        except Exception:
            pass
        try:
            self.summary_card.grid_rowconfigure(1, weight=1)
            # Pastikan baris ringkasan mengembang agar konten terlihat
            self.root.grid_rowconfigure(2, weight=1)
        except Exception:
            pass

        self.show_tutorial()

    def _append_summary(self, text: str):
        try:
            self.summary_text.configure(state="normal")
        except Exception:
            pass
        self.summary_text.insert(tk.END, text)
        self.summary_text.see(tk.END)
        try:
            self.summary_text.configure(state="disabled")
        except Exception:
            pass

    def show_tutorial(self):
        try:
            self.summary_text.configure(state="normal")
            self.summary_text.delete("1.0", tk.END)
        except Exception:
            pass
        guide = (
            "Selamat datang di GOST Sign Studio.\n\n"
            "Mulai Cepat\n"
            "- Pilih Kurva dan Hash.\n"
            "- Klik Generate untuk membuat kunci.\n"
            "- Isi teks atau upload file, lalu Tanda Tangani.\n"
            "- Simpan signature dan verifikasi di panel kanan.\n\n"
            "Manajemen Kunci\n"
            "- Simpan/Muat Kunci dari data/keys.\n"
            "- Profil Kunci: isi nama, Simpan/Muat untuk proyek berbeda.\n\n"
            "Tanda Tangan\n"
            "- Hash: streebog256 (cepat), streebog512 (lebih kuat).\n"
            "- Signature file menyertakan metadata (curve/hash/digest/public key).\n\n"
            "Verifikasi\n"
            "- Tempel data & signature atau gunakan Verifikasi File.\n"
            "- Pastikan kurva & hash sama saat sign/verify.\n\n"
            "Tips & Trik\n"
            "- Jangan bagikan private key; bagikan public key.\n"
            "- Simpan signature di data/sig agar rapi.\n"
            "- Gunakan Profil untuk memisahkan kunci tiap proyek.\n"
        )
        self._append_summary(guide)

    def on_curve_change(self, *_):
        self.curve_id = self.combo_curve.get()
        # Update badge di header
        try:
            self.lbl_badge_curve.config(text=f"Curve: {self.curve_id}")
        except Exception:
            pass

    def on_hash_change(self, *_):
        self.hash_algo = self.combo_hash.get()
        try:
            self.lbl_badge_hash.config(text=f"Hash: {self.hash_algo}")
        except Exception:
            pass

    def on_save_profile(self):
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Simpan Profil", "Buat atau muat kunci terlebih dahulu.")
            return
        name = self.entry_profile.get().strip()
        if not name:
            messagebox.showwarning("Simpan Profil", "Isi nama profil.")
            return
        try:
            from gost_sign.utils.key_manager import save_profile_keys
            pdir = save_profile_keys(name, self.private_key, self.public_key)
            self._append_summary(f"[Profile] Disimpan: {pdir}\n")
            messagebox.showinfo("Simpan Profil", f"Profil tersimpan di:\n{pdir}")
        except Exception as e:
            messagebox.showerror("Simpan Profil", f"Gagal: {e}")

    def on_load_profile(self):
        name = self.entry_profile.get().strip()
        try:
            from gost_sign.utils.key_manager import load_profile_keys, list_profiles, KEY_PROFILES_DIR
            if not name:
                profiles = list_profiles()
                if not profiles:
                    messagebox.showwarning("Muat Profil", "Tidak ada profil tersimpan.")
                    return
                name = profiles[0]
            loaded = load_profile_keys(name)
            if not loaded:
                messagebox.showwarning("Muat Profil", f"Profil '{name}' tidak ditemukan.")
                return
            self.private_key, self.public_key = loaded
            self._append_summary(f"[Profile] Dimuat: {name} dari {KEY_PROFILES_DIR}\n")
            messagebox.showinfo("Muat Profil", f"Profil '{name}' berhasil dimuat.")
        except Exception as e:
            messagebox.showerror("Muat Profil", f"Gagal: {e}")

    def on_generate_keys(self):
        try:
            self.curve_id = self.combo_curve.get()
            self.private_key = generate_private_key()
            self.public_key = derive_public_key(self.private_key, curve_id=self.curve_id)
            self._append_summary("[Keys] Kunci dibuat (GOST 34.10-2012, 256-bit).\n")
            self._append_summary(f"  Private: {self.private_key.hex()[:16]}... ({len(self.private_key)} bytes)\n")
            self._append_summary(f"  Public:  {self.public_key.hex()[:16]}... ({len(self.public_key)} bytes)\n")
            messagebox.showinfo("Generate Kunci", "Kunci berhasil dibuat (private & public).")
        except Exception as e:
            messagebox.showerror("Generate Kunci", f"Gagal membuat kunci: {e}")
            
    def on_save_keys(self):
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Simpan Kunci", "Buat atau muat kunci terlebih dahulu.")
            return
        try:
            ensure_dir(KEYS_DIR)
            priv_path = os.path.join(KEYS_DIR, 'private_key.hex')
            pub_path = os.path.join(KEYS_DIR, 'public_key.hex')
            write_hex(priv_path, self.private_key)
            write_hex(pub_path, self.public_key)
            self._append_summary(f"[Keys] Disimpan: {priv_path}, {pub_path}\n")
            messagebox.showinfo("Simpan Kunci", f"Kunci disimpan ke:\n{priv_path}\n{pub_path}")
        except Exception as e:
            messagebox.showerror("Simpan Kunci", f"Gagal menyimpan: {e}")

    def on_load_keys(self):
        try:
            priv_path = os.path.join(KEYS_DIR, 'private_key.hex')
            pub_path = os.path.join(KEYS_DIR, 'public_key.hex')
            loaded_private = None
            loaded_public = None
            if os.path.exists(priv_path):
                loaded_private = read_hex(priv_path)
            if os.path.exists(pub_path):
                loaded_public = read_hex(pub_path)
            if not loaded_private and not loaded_public:
                messagebox.showwarning("Muat Kunci", "Tidak menemukan file kunci di data/keys/.")
                return
            if loaded_private and not loaded_public:
                loaded_public = derive_public_key(loaded_private, curve_id=self.curve_id)
            self.private_key = loaded_private or self.private_key
            self.public_key = loaded_public or (derive_public_key(self.private_key, curve_id=self.curve_id) if self.private_key else None)
            self._append_summary("[Keys] Kunci dimuat dari disk.\n")
            messagebox.showinfo("Muat Kunci", "Kunci berhasil dimuat.")
        except Exception as e:
            messagebox.showerror("Muat Kunci", f"Gagal memuat: {e}")
    def on_sign(self):
        data = self.txt_sign.get("1.0", tk.END).strip()
        if not data:
            messagebox.showwarning("Tanda Tangan", "Masukkan data terlebih dahulu.")
            return
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Tanda Tangan", "Buat kunci terlebih dahulu.")
            return
        try:
            self.hash_algo = self.combo_hash.get()
            data_bytes = data.encode("utf-8")
            sig = sign_message(self.private_key, data_bytes, curve_id=self.curve_id, hash_algo=self.hash_algo)
            sig_hex = sig.hex()
            dg = digest512(data_bytes) if self.hash_algo == 'streebog512' else digest256(data_bytes)
            self.last_signature = sig
            self.last_digest_hex = dg.hex()
            self.last_signed_source = 'text'
            self._append_summary(f"[Sign] Tanda tangan (hex): {sig_hex[:32]}...\n")
        except Exception as e:
            messagebox.showerror("Tanda Tangan", f"Gagal menandatangani: {e}")
            return

        # Isi panel verifikasi agar mudah diuji
        self.txt_verify_data.delete("1.0", tk.END)
        self.txt_verify_data.insert("1.0", data)
        self.txt_verify_sig.delete("1.0", tk.END)
        self.txt_verify_sig.insert("1.0", sig_hex)

    def on_upload_text_for_sign(self):
        file_path = filedialog.askopenfilename(title="Pilih dokumen teks untuk ditandatangani")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            self.txt_sign.delete("1.0", tk.END)
            self.txt_sign.insert("1.0", content)
            self._append_summary(f"[Upload] Konten dimuat dari: {file_path}\n")
        except Exception as e:
            messagebox.showerror("Upload", f"Gagal memuat dokumen: {e}")

    def on_save_last_signature(self):
        if not self.last_signature or not self.last_digest_hex:
            messagebox.showwarning("Simpan Signature", "Belum ada signature yang dibuat.")
            return
        save_path = filedialog.asksaveasfilename(title="Simpan signature", defaultextension=".sig", filetypes=[("Signature", ".sig"), ("JSON", ".json")])
        if not save_path:
            return
        try:
            write_signature_file(save_path, self.last_signature, curve_id=self.curve_id, hash_algo=self.hash_algo, digest_hex=self.last_digest_hex, public_key=self.public_key)
            self._append_summary(f"[SaveSig] Signature disimpan: {save_path}\n")
            messagebox.showinfo("Simpan Signature", f"Signature disimpan di:\n{save_path}")
        except Exception as e:
            messagebox.showerror("Simpan Signature", f"Gagal menyimpan: {e}")

    def on_verify(self):
        data = self.txt_verify_data.get("1.0", tk.END).strip()
        signature = self.txt_verify_sig.get("1.0", tk.END).strip()
        if not data or not signature:
            messagebox.showwarning("Verifikasi", "Masukkan data dan tanda tangan.")
            return
        if not self.public_key:
            messagebox.showwarning("Verifikasi", "Buat kunci terlebih dahulu.")
            return
        try:
            ok = verify_message(self.public_key, data.encode("utf-8"), bytes.fromhex(signature), curve_id=self.curve_id, hash_algo=self.hash_algo)
        except Exception as e:
            messagebox.showerror("Verifikasi", f"Gagal memverifikasi: {e}")
            return
        status = "BERHASIL" if ok else "GAGAL"
        self._append_summary(f"[Verify] Status verifikasi: {status}\n")
        messagebox.showinfo("Verifikasi", f"Status: {status}")

    def on_sign_file(self):
        if not self.private_key or not self.public_key:
            messagebox.showwarning("Tanda Tangani File", "Buat atau muat kunci terlebih dahulu.")
            return
        file_path = filedialog.askopenfilename(title="Pilih file untuk ditandatangani")
        if not file_path:
            return
        try:
            self.hash_algo = self.combo_hash.get()
            with open(file_path, 'rb') as f:
                data_bytes = f.read()
            dg = digest512(data_bytes) if self.hash_algo == 'streebog512' else digest256(data_bytes)
            sig = sign_message(self.private_key, data_bytes, curve_id=self.curve_id, hash_algo=self.hash_algo)
            ensure_dir(SIG_DIR)
            base = os.path.basename(file_path)
            sig_path = os.path.join(SIG_DIR, base + '.sig')
            write_signature_file(sig_path, sig, curve_id=self.curve_id, hash_algo=self.hash_algo, digest_hex=dg.hex(), public_key=self.public_key)
            self._append_summary(f"[SignFile] Ditandatangani: {file_path}\n  Signature: {sig_path}\n")
            messagebox.showinfo("Tanda Tangani File", f"Signature tersimpan di:\n{sig_path}")
        except Exception as e:
            messagebox.showerror("Tanda Tangani File", f"Gagal: {e}")

    def on_verify_file(self):
        if not self.public_key:
            messagebox.showwarning("Verifikasi File", "Buat atau muat kunci terlebih dahulu.")
            return
        file_path = filedialog.askopenfilename(title="Pilih file yang akan diverifikasi")
        if not file_path:
            return
        sig_path = filedialog.askopenfilename(title="Pilih file signature (.sig)", filetypes=[("Signature", ".sig"), ("JSON", ".json"), ("Semua", "*.*")])
        if not sig_path:
            return
        try:
            with open(file_path, 'rb') as f:
                data_bytes = f.read()
            signature, meta = read_signature_file(sig_path)
            curve_id = meta.get('curve_id', DEFAULT_CURVE_ID)
            hash_algo = meta.get('hash_algo', 'streebog256')
            dg_calc = (digest512(data_bytes) if hash_algo == 'streebog512' else digest256(data_bytes)).hex()
            dg_file = meta.get('digest_hex')
            digest_match = (dg_calc == dg_file)
            ok = verify_message(self.public_key, data_bytes, signature, curve_id=curve_id, hash_algo=hash_algo)
            status = "BERHASIL" if (ok and digest_match) else "GAGAL"
            self._append_summary(f"[VerifyFile] File: {file_path}\n  Signature: {sig_path}\n  Status: {status}\n")
            messagebox.showinfo("Verifikasi File", f"Status: {status}\nDigest cocok: {digest_match}")
        except Exception as e:
            messagebox.showerror("Verifikasi File", f"Gagal: {e}")

    def on_upload_text_for_verify(self):
        file_path = filedialog.askopenfilename(title="Pilih dokumen teks untuk diverifikasi")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            self.txt_verify_data.delete("1.0", tk.END)
            self.txt_verify_data.insert("1.0", content)
            self._append_summary(f"[Upload] Konten verifikasi dimuat dari: {file_path}\n")
        except Exception as e:
            messagebox.showerror("Upload", f"Gagal memuat dokumen: {e}")

    def on_load_signature_to_verify(self):
        sig_path = filedialog.askopenfilename(title="Pilih file signature (.sig)", filetypes=[("Signature", ".sig"), ("JSON", ".json"), ("Semua", "*.*")])
        if not sig_path:
            return
        try:
            signature, meta = read_signature_file(sig_path)
            self.txt_verify_sig.delete("1.0", tk.END)
            self.txt_verify_sig.insert("1.0", signature.hex())
            # Sinkronisasi pilihan hash/curve dengan metadata signature
            self.curve_id = meta.get('curve_id', self.curve_id)
            self.hash_algo = meta.get('hash_algo', self.hash_algo)
            try:
                self.combo_curve.set(self.curve_id)
                self.combo_hash.set(self.hash_algo)
            except Exception:
                pass
            self.on_curve_change()
            self.on_hash_change()
            self._append_summary(f"[LoadSig] Signature dimuat: {sig_path}\n")
        except Exception as e:
            messagebox.showerror("Muat Signature", f"Gagal memuat signature: {e}")


def main():
    root = tk.Tk()
    app = GOSTSignStudioTk(root)
    root.mainloop()


if __name__ == "__main__":
    main()