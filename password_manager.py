# -*- coding: utf-8 -*-
"""
Password Manager - Single Window Version
Lock/Unlock without closing window
"""

import tkinter as tk
from tkinter import ttk, messagebox
import json
import os
import base64
import hashlib
import secrets
import time
import sys
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ==================== CONFIG ====================
if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

VAULT_FILE = os.path.join(APP_DIR, "vault.dat")
SALT_FILE = os.path.join(APP_DIR, ".vault_salt")
CLIPBOARD_CLEAR_DELAY = 30

CATEGORIES = ["social", "email", "bank", "work", "other"]

# ==================== THEME ====================
BG = "#f0f0f0"
FG = "#333333"
ACCENT = "#4a90d9"
OK_COLOR = "#2e8b57"
WARN_COLOR = "#f14c4c"
ENTRY_BG = "#ffffff"
BTN_BG = "#e0e0e0"

def apply_theme(root):
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except:
        pass
    style.configure(".", background=BG, foreground=FG)
    style.configure("TFrame", background=BG)
    style.configure("TLabelframe", background=BG, foreground=FG)
    style.configure("TLabelframe.Label", background=BG, foreground=FG)
    style.configure("TLabel", background=BG, foreground=FG)
    style.configure("TButton", background=BTN_BG, foreground=FG)
    style.map("TButton", background=[("active", ACCENT)], foreground=[("active", "white")])
    style.configure("TEntry", fieldbackground=ENTRY_BG, foreground=FG)
    style.configure("TCombobox", fieldbackground=ENTRY_BG, foreground=FG)
    root.configure(bg=BG)

# ==================== CRYPTO ====================

def load_salt():
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    else:
        salt = secrets.token_bytes(32)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        return salt

def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def hash_password(password: str, salt: bytes) -> str:
    return hashlib.sha256(salt + password.encode()).hexdigest()

def encrypt_data(data: str, key: bytes) -> str:
    return Fernet(key).encrypt(data.encode()).decode()

def decrypt_data(data: str, key: bytes) -> str:
    return Fernet(key).decrypt(data.encode()).decode()

# ==================== VAULT ====================

class Vault:
    def __init__(self, password=None):
        self.salt = load_salt()
        self.key = None
        self.data = {"master_hash": "", "entries": []}
        if password:
            self.unlock(password)

    def unlock(self, password: str) -> bool:
        self.key = derive_key(password, self.salt)
        test_hash = hash_password(password, self.salt)
        try:
            with open(VAULT_FILE, "r", encoding="utf-8") as f:
                encrypted = f.read()
            self.data = json.loads(decrypt_data(encrypted, self.key))
            if self.data.get("master_hash") == test_hash:
                return True
            self.key = None
            return False
        except Exception:
            self.key = None
            return False

    def set_master(self, password: str):
        self.key = derive_key(password, self.salt)
        self.data = {"master_hash": hash_password(password, self.salt), "entries": []}
        self._save()

    def _save(self):
        if not self.key:
            return
        with open(VAULT_FILE, "w", encoding="utf-8") as f:
            f.write(encrypt_data(json.dumps(self.data, ensure_ascii=False), self.key))

    def lock(self):
        self.key = None

    def is_unlocked(self) -> bool:
        return self.key is not None

    def add_entry(self, entry: dict):
        entry["id"] = int(time.time() * 1000)
        entry["created_at"] = datetime.now().isoformat()
        entry["updated_at"] = entry["created_at"]
        self.data["entries"].append(entry)
        self._save()

    def update_entry(self, entry_id: int, entry: dict) -> bool:
        for i, e in enumerate(self.data["entries"]):
            if e["id"] == entry_id:
                entry["id"] = entry_id
                entry["created_at"] = e["created_at"]
                entry["updated_at"] = datetime.now().isoformat()
                self.data["entries"][i] = entry
                self._save()
                return True
        return False

    def delete_entry(self, entry_id: int) -> bool:
        for i, e in enumerate(self.data["entries"]):
            if e["id"] == entry_id:
                self.data["entries"].pop(i)
                self._save()
                return True
        return False

    def search(self, query: str = "", category: str = "all") -> list:
        results = []
        q = query.lower()
        for e in self.data["entries"]:
            if category != "all" and e.get("category") != category:
                continue
            if q:
                if q in e.get("website", "").lower() or q in e.get("username", "").lower():
                    results.append(e)
            else:
                results.append(e)
        return results

# ==================== PASSWORD GENERATOR ====================

def generate_password(length: int = 16, upper=True, lower=True, digits=True, special=True) -> str:
    chars = ""
    if upper: chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if lower: chars += "abcdefghijklmnopqrstuvwxyz"
    if digits: chars += "0123456789"
    if special: chars += "!@#$%^&*()-=_+[]{}|;:,.<>?"
    if not chars: chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(chars) for _ in range(length))

# ==================== SINGLE WINDOW APP ====================

class App:
    def __init__(self):
        self.vault = Vault()
        self.selected_id = None
        self.copy_timer = None
        self.is_first_time = not os.path.exists(VAULT_FILE)
        
        self.root = tk.Tk()
        self.root.title("Password Manager")
        self.root.geometry("700x520")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        apply_theme(self.root)
        
        # Login frame (shown when locked)
        self.login_frame = None
        # Main content frame (shown when unlocked)
        self.main_frame = None
        
        self._show_login()
        
        self.root.mainloop()

    def _on_close(self):
        self.root.destroy()

    # ==================== LOGIN ====================
    
    def _show_login(self):
        """Show login / setup screen"""
        if self.login_frame:
            self.login_frame.destroy()
        if self.main_frame:
            self.main_frame.destroy()
        
        self.login_frame = ttk.Frame(self.root)
        self.login_frame.pack(fill="both", expand=True, padx=50, pady=50)
        
        ttk.Label(self.login_frame, text="Password Manager", font=("Arial", 16, "bold")).pack(pady=(0, 30))
        
        ttk.Label(self.login_frame, text="Master Password:").pack()
        self.login_pwd = ttk.Entry(self.login_frame, show="*", width=30)
        self.login_pwd.pack(pady=10)
        self.login_pwd.bind("<Return>", lambda e: self._try_login())
        
        btn_frame = ttk.Frame(self.login_frame)
        btn_frame.pack(pady=15)
        
        if self.is_first_time:
            ttk.Button(btn_frame, text="First Time Setup", command=self._first_setup, width=15).pack()
            ttk.Label(self.login_frame, text="Enter password then click button", foreground="#888", font=("Arial", 8)).pack(pady=(5, 0))
        else:
            ttk.Button(btn_frame, text="Unlock", command=self._try_login, width=15).pack()

    def _first_setup(self):
        pwd = self.login_pwd.get()
        if len(pwd) < 4:
            messagebox.showwarning("Warning", "Password must be at least 4 characters")
            return
        self.vault.set_master(pwd)
        self.is_first_time = False
        messagebox.showinfo("Success", "Master password set!")
        self._try_login()

    def _try_login(self):
        pwd = self.login_pwd.get()
        if not pwd:
            return
        if self.vault.unlock(pwd):
            self._show_main()
        else:
            messagebox.showerror("Error", "Invalid password")

    # ==================== MAIN CONTENT ====================
    
    def _show_main(self):
        """Show main password list screen"""
        if self.login_frame:
            self.login_frame.destroy()
            self.login_frame = None
        if self.main_frame:
            self.main_frame.destroy()
        
        self.main_frame = ttk.Frame(self.root)
        self.main_frame.pack(fill="both", expand=True)
        
        # Toolbar
        toolbar = ttk.Frame(self.main_frame)
        toolbar.pack(fill="x", padx=10, pady=10)
        
        ttk.Label(toolbar, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace("w", lambda *a: self._update_list())
        ttk.Entry(toolbar, textvariable=self.search_var, width=20).pack(side="left", padx=5)
        
        ttk.Label(toolbar, text="Category:").pack(side="left", padx=(20, 5))
        self.category_var = tk.StringVar(value="all")
        ttk.Combobox(toolbar, textvariable=self.category_var, values=["all"] + CATEGORIES,
                    state="readonly", width=10).pack(side="left")
        self.category_var.trace("w", lambda *a: self._update_list())
        
        ttk.Button(toolbar, text="Gen Password", command=self._show_generator).pack(side="right", padx=5)
        ttk.Button(toolbar, text="+ Add", command=self._add_entry).pack(side="right")
        ttk.Button(toolbar, text="Lock", command=self._lock).pack(side="right", padx=(0, 10))
        
        # Paned window: list + detail
        main = ttk.PanedWindow(self.main_frame, orient="horizontal")
        main.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        # Left - entries list
        left_frame = ttk.LabelFrame(main, text="Entries", padding=5)
        main.add(left_frame, weight=2)
        
        scrollbar = ttk.Scrollbar(left_frame)
        scrollbar.pack(side="right", fill="y")
        self.list_box = tk.Listbox(left_frame, font=("Arial", 10), bg="white", fg="#333", selectbackground=ACCENT, selectforeground="white", yscrollcommand=scrollbar.set)
        self.list_box.pack(fill="both", expand=True)
        self.list_box.bind("<<ListboxSelect>>", self._on_select)
        scrollbar.config(command=self.list_box.yview)
        
        # Right - detail
        right_frame = ttk.LabelFrame(main, text="Detail", padding=10)
        main.add(right_frame, weight=1)
        
        self.detail_labels = {}
        details = [("Website:", 0), ("Username:", 1), ("Password:", 2), ("Category:", 3), ("Note:", 4)]
        for label_text, row in details:
            ttk.Label(right_frame, text=label_text).grid(row=row, column=0, sticky="w", pady=5)
            lbl = ttk.Label(right_frame, text="-", foreground="#555")
            lbl.grid(row=row, column=1, sticky="w", pady=5, padx=(5, 0))
            self.detail_labels[label_text] = lbl
        
        ttk.Button(right_frame, text="Copy Password", command=self._copy_password).grid(row=2, column=2, padx=5)
        
        btn_frame = ttk.Frame(right_frame)
        btn_frame.grid(row=5, column=0, columnspan=3, pady=15)
        ttk.Button(btn_frame, text="Edit", command=self._edit_entry).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Delete", command=self._delete_entry).pack(side="left", padx=5)
        
        # Status bar
        status = ttk.Frame(self.main_frame, relief="sunken")
        status.pack(fill="x")
        self.status_label = ttk.Label(status, text="Ready", foreground=OK_COLOR)
        self.status_label.pack(side="left", padx=10, pady=3)
        
        self._update_list()

    def _lock(self):
        """Lock - go back to login screen without closing window"""
        self.vault.lock()
        self.selected_id = None
        self._show_login()

    def _update_list(self):
        if not hasattr(self, 'list_box'):
            return
        self.list_box.delete(0, tk.END)
        entries = self.vault.search(self.search_var.get(), self.category_var.get())
        for e in entries:
            self.list_box.insert(tk.END, f"{e.get('website', '-')} / {e.get('username', '-')}")
        self.status_label.configure(text=f"Ready - {len(self.vault.data['entries'])} entries")

    def _on_select(self, event):
        idx = self.list_box.curselection()
        if not idx:
            return
        entries = self.vault.search(self.search_var.get(), self.category_var.get())
        if idx[0] < len(entries):
            e = entries[idx[0]]
            self.selected_id = e["id"]
            self.detail_labels["Website:"].configure(text=e.get("website", "-"))
            self.detail_labels["Username:"].configure(text=e.get("username", "-"))
            self.detail_labels["Password:"].configure(text="*** Copy to get ***")
            self.detail_labels["Category:"].configure(text=e.get("category", "-"))
            self.detail_labels["Note:"].configure(text=e.get("note", "-") or "-")

    def _copy_password(self):
        if not self.selected_id:
            return
        for e in self.vault.data["entries"]:
            if e["id"] == self.selected_id:
                self.root.clipboard_clear()
                self.root.clipboard_append(e.get("password", ""))
                self.status_label.configure(text="Copied! Clearing in 30s", foreground=OK_COLOR)
                if self.copy_timer:
                    self.root.after_cancel(self.copy_timer)
                self.copy_timer = self.root.after(CLIPBOARD_CLEAR_DELAY * 1000, self._clear_clipboard)
                break

    def _clear_clipboard(self):
        self.root.clipboard_clear()
        self.status_label.configure(text=f"Ready - {len(self.vault.data['entries'])} entries")

    def _add_entry(self):
        AddEditDialog(self.root, None, self.vault, self._on_entry_saved)

    def _edit_entry(self):
        if not self.selected_id:
            return
        for e in self.vault.data["entries"]:
            if e["id"] == self.selected_id:
                AddEditDialog(self.root, e, self.vault, self._on_entry_saved)
                break

    def _delete_entry(self):
        if not self.selected_id:
            return
        if messagebox.askyesno("Confirm", "Delete this entry?"):
            self.vault.delete_entry(self.selected_id)
            self.selected_id = None
            self._update_list()
            for lbl in self.detail_labels.values():
                lbl.configure(text="-")

    def _on_entry_saved(self):
        self._update_list()

    def _show_generator(self):
        GeneratorDialog(self.root)

# ==================== ADD/EDIT DIALOG ====================

class AddEditDialog:
    def __init__(self, parent, entry, vault, callback):
        self.vault = vault
        self.callback = callback
        self.entry = entry
        self.is_edit = entry is not None
        
        self.top = tk.Toplevel(parent)
        self.top.title("Edit Entry" if self.is_edit else "Add Entry")
        self.top.geometry("420x400")
        self.top.transient(parent)
        self.top.grab_set()
        
        frame = ttk.Frame(self.top, padding=20)
        frame.pack(fill="both", expand=True)
        
        fields = [
            ("Website:", 0),
            ("Username:", 1),
            ("Password:", 2),
        ]
        
        self.website = ttk.Entry(frame, width=35)
        self.username = ttk.Entry(frame, width=35)
        pwd_frame = ttk.Frame(frame)
        self.password = ttk.Entry(pwd_frame, width=28, show="*")
        
        for label_text, row in fields:
            ttk.Label(frame, text=label_text).grid(row=row, column=0, sticky="w", pady=8)
        
        self.website.grid(row=0, column=1, sticky="ew", pady=8)
        self.username.grid(row=1, column=1, sticky="ew", pady=8)
        self.password.pack(side="left")
        pwd_frame.grid(row=2, column=1, sticky="w", pady=8)
        ttk.Button(pwd_frame, text="Gen", command=self._gen_password).pack(side="left", padx=5)
        
        ttk.Label(frame, text="Category:").grid(row=3, column=0, sticky="w", pady=8)
        self.category = ttk.Combobox(frame, values=CATEGORIES, state="readonly", width=33)
        self.category.grid(row=3, column=1, sticky="ew", pady=8)
        self.category.set("other")
        
        ttk.Label(frame, text="Note:").grid(row=4, column=0, sticky="nw", pady=8)
        self.note = tk.Text(frame, width=35, height=6)
        self.note.grid(row=4, column=1, sticky="ew", pady=8)
        
        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=5, column=0, columnspan=2, pady=20)
        ttk.Button(btn_frame, text="Cancel", command=self.top.destroy).pack(side="left", padx=10)
        ttk.Button(btn_frame, text="Save", command=self._save).pack(side="left", padx=10)
        
        if self.is_edit:
            self.website.insert(0, entry.get("website", ""))
            self.username.insert(0, entry.get("username", ""))
            self.password.insert(0, entry.get("password", ""))
            self.category.set(entry.get("category", "other"))
            self.note.insert("1.0", entry.get("note", ""))

    def _gen_password(self):
        pwd = generate_password()
        self.password.delete(0, "end")
        self.password.insert(0, pwd)

    def _save(self):
        website = self.website.get().strip()
        username = self.username.get().strip()
        password = self.password.get()
        category = self.category.get()
        note = self.note.get("1.0", "end").strip()
        
        if not website or not username or not password:
            messagebox.showwarning("Warning", "Please fill website, username and password")
            return
        
        entry = {"website": website, "username": username, "password": password,
                 "category": category, "note": note}
        
        if self.is_edit:
            self.vault.update_entry(self.entry["id"], entry)
        else:
            self.vault.add_entry(entry)
        
        self.top.destroy()
        if self.callback:
            self.callback()

# ==================== GENERATOR DIALOG ====================

class GeneratorDialog:
    def __init__(self, parent):
        self.top = tk.Toplevel(parent)
        self.top.title("Password Generator")
        self.top.geometry("300x280")
        self.top.transient(parent)
        self.top.grab_set()
        
        frame = ttk.Frame(self.top, padding=20)
        frame.pack(fill="both", expand=True)
        
        ttk.Label(frame, text="Length:").grid(row=0, column=0, sticky="w", pady=5)
        self.length = tk.IntVar(value=16)
        ttk.Spinbox(frame, from_=8, to=64, textvariable=self.length, width=10).grid(row=0, column=1, sticky="w", pady=5)
        
        self.use_upper = tk.BooleanVar(value=True)
        self.use_lower = tk.BooleanVar(value=True)
        self.use_digits = tk.BooleanVar(value=True)
        self.use_special = tk.BooleanVar(value=True)
        
        for i, (text, var) in enumerate([
            ("A-Z (upper)", self.use_upper),
            ("a-z (lower)", self.use_lower),
            ("0-9 (digits)", self.use_digits),
            ("!@#$ (special)", self.use_special)
        ], start=1):
            ttk.Checkbutton(frame, text=text, variable=var).grid(row=i, column=0, columnspan=2, sticky="w")
        
        ttk.Button(frame, text="Generate", command=self._generate).grid(row=5, column=0, pady=15)
        ttk.Button(frame, text="Close", command=self.top.destroy).grid(row=5, column=1, pady=15)
        
        self.result = ttk.Label(frame, text="", font=("Consolas", 11, "bold"), foreground="#4a90d9", wraplength=260)
        self.result.grid(row=6, column=0, columnspan=2, pady=10)

    def _generate(self):
        pwd = generate_password(
            self.length.get(), self.use_upper.get(), self.use_lower.get(),
            self.use_digits.get(), self.use_special.get()
        )
        self.result.configure(text=pwd)

# ==================== MAIN ====================

if __name__ == "__main__":
    App()