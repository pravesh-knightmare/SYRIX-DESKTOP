"""
SYRIX - Unified Digital Command System
Single-file desktop application for Python 3.8+ and Tkinter.

Modules:
- Dashboard
- APPDOCK: save and launch applications, files, folders, and websites
- NETGUARD: check internet connectivity and (optionally) show traffic using psutil
- NOVA: password-protected file browser with safe, confirmation-based file actions
- Settings: change NOVA password

No third-party packages are required. psutil is optional for live network traffic.
"""

import os
import sys
import json
import time
import shutil
import socket
import hashlib
import secrets
import webbrowser
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog


# ------------------------------------------------------------
# PATHS AND APPLICATION SETTINGS
# ------------------------------------------------------------

APP_NAME = "SYRIX"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
ASSETS_DIR = os.path.join(BASE_DIR, "assets")
SECURITY_FILE = os.path.join(DATA_DIR, "security.json")
APPDOCK_FILE = os.path.join(DATA_DIR, "appdock.json")
THEME_FILE = os.path.join(DATA_DIR, "theme.json")

THEME_PALETTES = {
    "dark": {
        "BG": "#0B1020", "SIDEBAR": "#111A2E", "PANEL": "#141F35",
        "PANEL_ALT": "#192842", "BLUE": "#58A6FF", "CYAN": "#55D6D2",
        "WHITE": "#FFFFFF", "MUTED": "#9AAAC4", "RED": "#FF7373",
        "GREEN": "#65D69A"
    },
    "light": {
        "BG": "#F2F5FB", "SIDEBAR": "#E5ECF6", "PANEL": "#FFFFFF",
        "PANEL_ALT": "#DCE7F5", "BLUE": "#2563EB", "CYAN": "#0F8F91",
        "WHITE": "#17243A", "MUTED": "#64748B", "RED": "#D83F50",
        "GREEN": "#168653"
    }
}

# Set initial colours; the saved preference is applied when the app starts.
def apply_palette(name):
    palette = THEME_PALETTES.get(name, THEME_PALETTES["dark"])
    globals().update(palette)

apply_palette("dark")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(ASSETS_DIR, exist_ok=True)


# ------------------------------------------------------------
# SMALL HELPER FUNCTIONS
# ------------------------------------------------------------

def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError, TypeError):
        return default


def save_json(path, data):
    temporary_path = path + ".tmp"
    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)
    os.replace(temporary_path, path)


def format_bytes(number):
    number = float(number)
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if number < 1024 or unit == units[-1]:
            return "{:.1f} {}".format(number, unit)
        number /= 1024.0


def open_path(path):
    """Open a file or folder using the operating system's default application."""
    if not os.path.exists(path):
        raise FileNotFoundError("The selected path no longer exists.")
    if sys.platform.startswith("win"):
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def make_button(parent, text, command, primary=False, width=None):
    return tk.Button(
        parent,
        text=text,
        command=command,
        font=("Segoe UI", 10, "bold" if primary else "normal"),
        fg=WHITE if primary else "#DCE8FA",
        bg=BLUE if primary else PANEL_ALT,
        activebackground="#367FC8" if primary else "#263957",
        activeforeground=WHITE,
        relief="flat",
        bd=0,
        padx=14,
        pady=9,
        cursor="hand2",
        width=width
    )


def make_label(parent, text, size=10, color=WHITE, bold=False, bg=None):
    return tk.Label(
        parent,
        text=text,
        font=("Segoe UI", size, "bold" if bold else "normal"),
        fg=color,
        bg=bg or PANEL
    )


# ------------------------------------------------------------
# NOVA PASSWORD SECURITY
# ------------------------------------------------------------

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )
    return salt.hex(), digest.hex()


def password_is_configured():
    data = load_json(SECURITY_FILE, {})
    return bool(data.get("salt") and data.get("hash"))


def verify_password(password):
    data = load_json(SECURITY_FILE, {})
    try:
        salt = bytes.fromhex(data["salt"])
        expected = data["hash"]
    except (KeyError, ValueError, TypeError):
        return False

    _, actual = hash_password(password, salt)
    return secrets.compare_digest(actual, expected)


def set_password(password):
    salt, digest = hash_password(password)
    save_json(SECURITY_FILE, {"salt": salt, "hash": digest})


# ------------------------------------------------------------
# MAIN APPLICATION
# ------------------------------------------------------------

class SYRIXApp:
    def __init__(self, root):
        self.root = root
        self.theme = load_json(THEME_FILE, {}).get("theme", "dark")
        if self.theme not in THEME_PALETTES:
            self.theme = "dark"
        apply_palette(self.theme)
        self.root.title("SYRIX | Unified Digital Command System")
        self.root.configure(bg=BG)

        try:
            self.root.state("zoomed")
        except tk.TclError:
            self.root.geometry("1100x700")

        self.root.minsize(900, 600)

        self.active_page = "Dashboard"
        self.nav_buttons = {}
        self.nova_unlocked = False
        self.net_previous = None
        self.net_previous_time = None
        self.psutil = None

        try:
            import psutil
            self.psutil = psutil
        except ImportError:
            self.psutil = None

        self.build_shell()
        self.show_page("Dashboard")
        self.root.after(700, self.ensure_initial_password)
        self.root.after(1000, self.refresh_network_status)

    # ---------------------- SHELL ----------------------------

    def build_shell(self):
        self.sidebar = tk.Frame(self.root, bg=SIDEBAR, width=230)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.brand = tk.Label(
            self.sidebar,
            text="SYRIX",
            font=("Segoe UI", 23, "bold"),
            fg=BLUE,
            bg=SIDEBAR
        )
        self.brand.pack(anchor="w", padx=23, pady=(28, 2))

        tk.Label(
            self.sidebar,
            text="UNIFIED COMMAND SYSTEM",
            font=("Segoe UI", 8, "bold"),
            fg=MUTED,
            bg=SIDEBAR
        ).pack(anchor="w", padx=25, pady=(0, 28))

        tk.Label(
            self.sidebar,
            text="MAIN MENU",
            font=("Segoe UI", 10, "bold"),
            fg=WHITE,
            bg=SIDEBAR
        ).pack(anchor="w", padx=25, pady=(0, 12))

        for name in ("Dashboard", "APPDOCK", "NETGUARD", "NOVA", "Settings"):
            button = tk.Button(
                self.sidebar,
                text="   " + name,
                command=lambda page=name: self.show_page(page),
                font=("Segoe UI", 11),
                fg=WHITE,
                bg=SIDEBAR,
                activebackground=PANEL_ALT,
                activeforeground=BLUE,
                relief="flat",
                bd=0,
                anchor="w",
                padx=12,
                pady=13,
                cursor="hand2"
            )
            button.pack(fill="x", padx=9, pady=3)
            self.nav_buttons[name] = button

        tk.Frame(self.sidebar, bg="#263957", height=1).pack(
            fill="x", padx=18, pady=(25, 12)
        )

        tk.Label(
            self.sidebar,
            text="LOCAL DESKTOP EDITION",
            font=("Segoe UI", 8),
            fg=MUTED,
            bg=SIDEBAR
        ).pack(side="bottom", pady=18)

        self.content = tk.Frame(self.root, bg=BG)
        self.content.pack(side="left", fill="both", expand=True)

        self.topbar = tk.Frame(self.content, bg=BG, height=62)
        self.topbar.pack(fill="x", padx=30, pady=(20, 5))
        self.topbar.pack_propagate(False)

        self.page_title = tk.Label(
            self.topbar,
            text="SYSTEM OVERVIEW",
            font=("Segoe UI", 16, "bold"),
            fg=WHITE,
            bg=BG
        )
        self.page_title.pack(side="left", anchor="center")

        self.clock_label = tk.Label(
            self.topbar,
            text="",
            font=("Segoe UI", 9),
            fg=MUTED,
            bg=BG
        )
        self.clock_label.pack(side="right", anchor="center")
        self.update_clock()

        self.page_area = tk.Frame(self.content, bg=BG)
        self.page_area.pack(fill="both", expand=True, padx=30, pady=(8, 25))

    def update_clock(self):
        self.clock_label.config(
            text=time.strftime("%d %b %Y   |   %I:%M:%S %p")
        )
        self.root.after(1000, self.update_clock)

    def clear_page(self):
        for widget in self.page_area.winfo_children():
            widget.destroy()

    def show_page(self, page):
        if page == "NOVA" and not self.nova_unlocked:
            if not self.unlock_nova():
                page = self.active_page if self.active_page != "NOVA" else "Dashboard"
            else:
                self.nova_unlocked = True

        self.active_page = page
        self.clear_page()

        for name, button in self.nav_buttons.items():
            button.config(
                bg=PANEL_ALT if name == page else SIDEBAR,
                fg=BLUE if name == page else WHITE
            )

        titles = {
            "Dashboard": "SYSTEM OVERVIEW",
            "APPDOCK": "APPLICATION DOCK",
            "NETGUARD": "NETWORK MONITOR",
            "NOVA": "NOVA FILE MANAGER",
            "Settings": "SYSTEM SETTINGS"
        }
        self.page_title.config(text=titles.get(page, page.upper()))

        if page == "Dashboard":
            self.build_dashboard()
        elif page == "APPDOCK":
            self.build_appdock()
        elif page == "NETGUARD":
            self.build_netguard()
        elif page == "NOVA":
            self.build_nova()
        elif page == "Settings":
            self.build_settings()

    # ---------------------- DASHBOARD -----------------------

    def build_dashboard(self):
        tk.Label(
            self.page_area,
            text="Welcome to SYRIX",
            font=("Segoe UI", 27, "bold"),
            fg=WHITE,
            bg=BG
        ).pack(anchor="w", pady=(8, 4))

        tk.Label(
            self.page_area,
            text="Your unified digital command system is ready.",
            font=("Segoe UI", 11),
            fg=MUTED,
            bg=BG
        ).pack(anchor="w", pady=(0, 24))

        cards = tk.Frame(self.page_area, bg=BG)
        cards.pack(fill="x")

        card_info = [
            ("APPDOCK", "Launch your saved apps, files, folders and websites.",
             lambda: self.show_page("APPDOCK"), BLUE),
            ("NETGUARD", "Check internet connectivity and network activity.",
             lambda: self.show_page("NETGUARD"), CYAN),
            ("NOVA", "Open your password-protected file manager.",
             lambda: self.show_page("NOVA"), "#A88BFF")
        ]

        for title, description, command, accent in card_info:
            card = tk.Frame(cards, bg=PANEL, padx=20, pady=20)
            card.pack(side="left", fill="both", expand=True, padx=(0, 14))
            tk.Label(
                card, text=title, font=("Segoe UI", 15, "bold"),
                fg=accent, bg=PANEL
            ).pack(anchor="w")
            tk.Label(
                card, text=description, font=("Segoe UI", 9),
                fg=MUTED, bg=PANEL, wraplength=220, justify="left"
            ).pack(anchor="w", pady=(12, 18))
            make_button(card, "OPEN MODULE", command, primary=True).pack(anchor="w")

        status = tk.Frame(self.page_area, bg=PANEL, padx=20, pady=18)
        status.pack(fill="x", pady=(24, 0))
        tk.Label(
            status, text="SYSTEM STATUS", font=("Segoe UI", 12, "bold"),
            fg=WHITE, bg=PANEL
        ).pack(anchor="w")
        tk.Label(
            status,
            text="SYRIX is running locally. Your settings and APPDOCK entries are stored in this project's data folder.",
            font=("Segoe UI", 9), fg=MUTED, bg=PANEL, wraplength=850,
            justify="left"
        ).pack(anchor="w", pady=(8, 0))

    # ---------------------- APPDOCK -------------------------

    def get_appdock_items(self):
        items = load_json(APPDOCK_FILE, [])
        return items if isinstance(items, list) else []

    def build_appdock(self):
        tk.Label(
            self.page_area,
            text="Your quick-launch library",
            font=("Segoe UI", 20, "bold"), fg=WHITE, bg=BG
        ).pack(anchor="w", pady=(5, 4))
        tk.Label(
            self.page_area,
            text="Add a program, file, folder, or website. Entries are saved locally.",
            font=("Segoe UI", 10), fg=MUTED, bg=BG
        ).pack(anchor="w", pady=(0, 16))

        toolbar = tk.Frame(self.page_area, bg=BG)
        toolbar.pack(fill="x", pady=(0, 12))
        make_button(toolbar, "ADD APPLICATION", self.add_appdock_item, True).pack(side="left", padx=(0, 8))
        make_button(toolbar, "ADD FILE", lambda: self.add_path_item("file")).pack(side="left", padx=4)
        make_button(toolbar, "ADD FOLDER", lambda: self.add_path_item("folder")).pack(side="left", padx=4)
        make_button(toolbar, "ADD WEBSITE", self.add_website_item).pack(side="left", padx=4)
        make_button(toolbar, "REMOVE SELECTED", self.remove_appdock_item).pack(side="right")

        list_frame = tk.Frame(self.page_area, bg=PANEL)
        list_frame.pack(fill="both", expand=True)

        columns = ("name", "kind", "target")
        self.appdock_tree = ttk.Treeview(
            list_frame, columns=columns, show="headings", selectmode="browse"
        )
        self.appdock_tree.heading("name", text="NAME")
        self.appdock_tree.heading("kind", text="TYPE")
        self.appdock_tree.heading("target", text="LOCATION")
        self.appdock_tree.column("name", width=180)
        self.appdock_tree.column("kind", width=110)
        self.appdock_tree.column("target", width=500)
        self.appdock_tree.pack(fill="both", expand=True, padx=8, pady=8)
        self.appdock_tree.bind("<Double-1>", lambda event: self.launch_appdock_item())

        self.refresh_appdock_tree()

        make_button(
            self.page_area, "LAUNCH SELECTED", self.launch_appdock_item, True
        ).pack(anchor="e", pady=12)

    def refresh_appdock_tree(self):
        if not hasattr(self, "appdock_tree") or not self.appdock_tree.winfo_exists():
            return
        for item in self.appdock_tree.get_children():
            self.appdock_tree.delete(item)
        for index, entry in enumerate(self.get_appdock_items()):
            self.appdock_tree.insert(
                "", "end", iid=str(index),
                values=(entry.get("name", "Untitled"),
                        entry.get("kind", "Item"),
                        entry.get("target", ""))
            )

    def add_appdock_item(self):
        path = filedialog.askopenfilename(
            title="Choose an application",
            filetypes=[("Applications", "*.exe;*.bat;*.cmd;*.lnk"), ("All files", "*.*")]
        )
        if path:
            self.store_appdock_item(os.path.basename(path), "Application", path)

    def add_path_item(self, kind):
        if kind == "file":
            path = filedialog.askopenfilename(title="Choose a file")
        else:
            path = filedialog.askdirectory(title="Choose a folder")
        if path:
            self.store_appdock_item(os.path.basename(path.rstrip(os.sep)) or path,
                                    kind.title(), path)

    def add_website_item(self):
        url = simpledialog.askstring("Add website", "Enter website address:")
        if not url:
            return
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        self.store_appdock_item(url, "Website", url)

    def store_appdock_item(self, name, kind, target):
        items = self.get_appdock_items()
        items.append({"name": name, "kind": kind, "target": target})
        save_json(APPDOCK_FILE, items)
        self.refresh_appdock_tree()

    def selected_appdock_index(self):
        selection = self.appdock_tree.selection()
        return int(selection[0]) if selection else None

    def launch_appdock_item(self):
        index = self.selected_appdock_index()
        if index is None:
            messagebox.showinfo("APPDOCK", "Select an item first.")
            return
        items = self.get_appdock_items()
        if index >= len(items):
            return
        entry = items[index]
        target = entry.get("target", "")
        try:
            if entry.get("kind") == "Website" or target.startswith(("http://", "https://")):
                webbrowser.open(target)
            else:
                open_path(target)
        except Exception as error:
            messagebox.showerror("APPDOCK", "Could not open this item:\n{}".format(error))

    def remove_appdock_item(self):
        index = self.selected_appdock_index()
        if index is None:
            messagebox.showinfo("APPDOCK", "Select an item to remove.")
            return
        items = self.get_appdock_items()
        if index < len(items) and messagebox.askyesno(
            "Remove shortcut", "Remove this shortcut from APPDOCK?\nThe original file will not be deleted."
        ):
            items.pop(index)
            save_json(APPDOCK_FILE, items)
            self.refresh_appdock_tree()

    # ---------------------- NETGUARD ------------------------

    def internet_check(self):
        started = time.time()
        try:
            connection = socket.create_connection(("1.1.1.1", 53), timeout=2.5)
            connection.close()
            latency = (time.time() - started) * 1000
            return True, latency
        except OSError:
            return False, None

    def build_netguard(self):
        tk.Label(
            self.page_area, text="Network diagnostics",
            font=("Segoe UI", 20, "bold"), fg=WHITE, bg=BG
        ).pack(anchor="w", pady=(5, 4))
        tk.Label(
            self.page_area,
            text="A lightweight connection check. No network settings are changed.",
            font=("Segoe UI", 10), fg=MUTED, bg=BG
        ).pack(anchor="w", pady=(0, 20))

        panel = tk.Frame(self.page_area, bg=PANEL, padx=22, pady=22)
        panel.pack(fill="x")

        self.net_status_label = tk.Label(
            panel, text="Checking connection...",
            font=("Segoe UI", 17, "bold"), fg=CYAN, bg=PANEL
        )
        self.net_status_label.pack(anchor="w")

        self.net_latency_label = tk.Label(
            panel, text="Latency: --",
            font=("Segoe UI", 11), fg=MUTED, bg=PANEL
        )
        self.net_latency_label.pack(anchor="w", pady=(10, 0))

        self.net_traffic_label = tk.Label(
            panel, text="Traffic: checking...",
            font=("Segoe UI", 11), fg=MUTED, bg=PANEL
        )
        self.net_traffic_label.pack(anchor="w", pady=(8, 0))

        make_button(
            self.page_area, "CHECK CONNECTION NOW",
            self.manual_network_check, True
        ).pack(anchor="w", pady=16)

        note = (
            "Traffic readings use the optional psutil package. "
            "Without it, NETGUARD still checks internet connectivity and latency."
        )
        tk.Label(
            self.page_area, text=note, font=("Segoe UI", 9),
            fg=MUTED, bg=BG, wraplength=800, justify="left"
        ).pack(anchor="w")

        self.manual_network_check()

    def manual_network_check(self):
        online, latency = self.internet_check()
        if hasattr(self, "net_status_label") and self.net_status_label.winfo_exists():
            if online:
                self.net_status_label.config(text="INTERNET CONNECTION: ONLINE", fg=GREEN)
                self.net_latency_label.config(text="Response time: {:.0f} ms".format(latency))
            else:
                self.net_status_label.config(
                    text="INTERNET CONNECTION: OFFLINE / UNREACHABLE", fg=RED
                )
                self.net_latency_label.config(
                    text="Response time: Could not connect to the test server"
                )

    def refresh_network_status(self):
        if self.psutil is not None:
            try:
                counters = self.psutil.net_io_counters()
                now = time.time()
                if self.net_previous is not None and self.net_previous_time is not None:
                    elapsed = max(now - self.net_previous_time, 0.1)
                    sent_rate = (counters.bytes_sent - self.net_previous.bytes_sent) / elapsed
                    recv_rate = (counters.bytes_recv - self.net_previous.bytes_recv) / elapsed
                    if hasattr(self, "net_traffic_label") and self.net_traffic_label.winfo_exists():
                        self.net_traffic_label.config(
                            text="Traffic: Download {:.1f} KB/s   |   Upload {:.1f} KB/s".format(
                                recv_rate / 1024, sent_rate / 1024
                            )
                        )
                self.net_previous = counters
                self.net_previous_time = now
            except Exception:
                pass
        else:
            if hasattr(self, "net_traffic_label") and self.net_traffic_label.winfo_exists():
                self.net_traffic_label.config(
                    text="Traffic: Install optional psutil to view live traffic rates."
                )
        self.root.after(3000, self.refresh_network_status)

    # ---------------------- NOVA ----------------------------

    def ensure_initial_password(self):
        if password_is_configured():
            return
        messagebox.showinfo(
            "NOVA security setup",
            "Create a password for NOVA. You will need it whenever you open NOVA."
        )
        while True:
            first = simpledialog.askstring(
                "Create NOVA password", "Create a password (at least 6 characters):",
                show="*"
            )
            if first is None:
                messagebox.showwarning(
                    "NOVA locked",
                    "A NOVA password has not been created. You can create one in Settings."
                )
                return
            if len(first) < 6:
                messagebox.showwarning("Password too short", "Use at least 6 characters.")
                continue
            second = simpledialog.askstring(
                "Confirm NOVA password", "Enter the password again:", show="*"
            )
            if second is None:
                return
            if first != second:
                messagebox.showerror("Passwords do not match", "Please try again.")
                continue
            set_password(first)
            messagebox.showinfo("NOVA security", "NOVA password created successfully.")
            return

    def unlock_nova(self):
        if not password_is_configured():
            messagebox.showinfo(
                "NOVA locked",
                "Create a NOVA password first in Settings."
            )
            return False
        password = simpledialog.askstring(
            "NOVA authentication", "Enter your NOVA password:", show="*"
        )
        if password is None:
            return False
        if verify_password(password):
            return True
        messagebox.showerror("Access denied", "Incorrect password. NOVA remains locked.")
        return False

    def build_nova(self):
        tk.Label(
            self.page_area, text="NOVA | Secure File Manager",
            font=("Segoe UI", 20, "bold"), fg=WHITE, bg=BG
        ).pack(anchor="w", pady=(5, 4))
        tk.Label(
            self.page_area,
            text="Browse and manage your files. File deletion requires confirmation.",
            font=("Segoe UI", 10), fg=MUTED, bg=BG
        ).pack(anchor="w", pady=(0, 14))

        toolbar = tk.Frame(self.page_area, bg=BG)
        toolbar.pack(fill="x", pady=(0, 10))

        make_button(toolbar, "OPEN FOLDER", self.nova_choose_folder, True).pack(side="left", padx=(0, 7))
        make_button(toolbar, "OPEN SELECTED", self.nova_open_selected).pack(side="left", padx=4)
        make_button(toolbar, "NEW FOLDER", self.nova_new_folder).pack(side="left", padx=4)
        make_button(toolbar, "RENAME", self.nova_rename).pack(side="left", padx=4)
        make_button(toolbar, "DELETE", self.nova_delete).pack(side="left", padx=4)

        search_row = tk.Frame(self.page_area, bg=BG)
        search_row.pack(fill="x", pady=(0, 10))
        tk.Label(search_row, text="Current folder:", fg=MUTED, bg=BG).pack(side="left")
        self.nova_path_label = tk.Label(
            search_row, text="No folder selected", fg=CYAN, bg=BG,
            font=("Segoe UI", 9)
        )
        self.nova_path_label.pack(side="left", padx=8)

        self.nova_search_var = tk.StringVar()
        search_entry = tk.Entry(
            search_row, textvariable=self.nova_search_var,
            bg=PANEL, fg=WHITE, insertbackground=WHITE,
            relief="flat", font=("Segoe UI", 10), width=24
        )
        search_entry.pack(side="right", ipady=6, padx=(5, 0))
        search_entry.bind("<KeyRelease>", lambda event: self.nova_refresh_list())
        tk.Label(search_row, text="Search:", fg=MUTED, bg=BG).pack(side="right")

        table_frame = tk.Frame(self.page_area, bg=PANEL)
        table_frame.pack(fill="both", expand=True)

        self.nova_tree = ttk.Treeview(
            table_frame, columns=("type", "size", "modified"),
            show="tree headings", selectmode="browse"
        )
        self.nova_tree.heading("#0", text="NAME")
        self.nova_tree.heading("type", text="TYPE")
        self.nova_tree.heading("size", text="SIZE")
        self.nova_tree.heading("modified", text="LAST MODIFIED")
        self.nova_tree.column("#0", width=350)
        self.nova_tree.column("type", width=110)
        self.nova_tree.column("size", width=110)
        self.nova_tree.column("modified", width=180)
        self.nova_tree.pack(fill="both", expand=True, padx=8, pady=8)
        self.nova_tree.bind("<Double-1>", lambda event: self.nova_open_selected())

        self.nova_current_folder = os.path.expanduser("~")
        self.nova_refresh_list()

    def nova_choose_folder(self):
        folder = filedialog.askdirectory(title="Choose a folder for NOVA")
        if folder:
            self.nova_current_folder = folder
            self.nova_refresh_list()

    def nova_refresh_list(self):
        if not hasattr(self, "nova_tree") or not self.nova_tree.winfo_exists():
            return
        folder = getattr(self, "nova_current_folder", os.path.expanduser("~"))
        self.nova_path_label.config(text=folder)
        for item in self.nova_tree.get_children():
            self.nova_tree.delete(item)

        search = self.nova_search_var.get().lower().strip()
        try:
            entries = sorted(
                os.scandir(folder),
                key=lambda entry: (not entry.is_dir(follow_symlinks=False), entry.name.lower())
            )
            for entry in entries:
                if search and search not in entry.name.lower():
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    size = "--" if is_dir else format_bytes(entry.stat(follow_symlinks=False).st_size)
                    modified = time.strftime(
                        "%Y-%m-%d %H:%M",
                        time.localtime(entry.stat(follow_symlinks=False).st_mtime)
                    )
                    kind = "Folder" if is_dir else "File"
                    self.nova_tree.insert(
                        "", "end", iid=entry.path,
                        text=entry.name, values=(kind, size, modified)
                    )
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError) as error:
            messagebox.showerror("NOVA", "Cannot read this folder:\n{}".format(error))

    def nova_selected_path(self):
        selection = self.nova_tree.selection()
        return selection[0] if selection else None

    def nova_open_selected(self):
        path = self.nova_selected_path()
        if not path:
            messagebox.showinfo("NOVA", "Select a file or folder first.")
            return
        try:
            if os.path.isdir(path):
                self.nova_current_folder = path
                self.nova_search_var.set("")
                self.nova_refresh_list()
            else:
                open_path(path)
        except Exception as error:
            messagebox.showerror("NOVA", "Could not open this item:\n{}".format(error))

    def nova_new_folder(self):
        name = simpledialog.askstring("New folder", "Enter a folder name:")
        if not name:
            return
        if name in (".", "..") or os.path.basename(name) != name:
            messagebox.showerror("NOVA", "Enter a simple folder name, not a path.")
            return
        path = os.path.join(self.nova_current_folder, name)
        try:
            os.mkdir(path)
            self.nova_refresh_list()
        except OSError as error:
            messagebox.showerror("NOVA", "Could not create folder:\n{}".format(error))

    def nova_rename(self):
        old_path = self.nova_selected_path()
        if not old_path:
            messagebox.showinfo("NOVA", "Select an item to rename.")
            return
        old_name = os.path.basename(old_path)
        new_name = simpledialog.askstring(
            "Rename item", "Enter the new name:", initialvalue=old_name
        )
        if not new_name or new_name == old_name:
            return
        if new_name in (".", "..") or os.path.basename(new_name) != new_name:
            messagebox.showerror("NOVA", "Enter a simple name, not a path.")
            return
        new_path = os.path.join(os.path.dirname(old_path), new_name)
        if os.path.exists(new_path):
            messagebox.showerror("NOVA", "An item with that name already exists.")
            return
        try:
            os.rename(old_path, new_path)
            self.nova_refresh_list()
        except OSError as error:
            messagebox.showerror("NOVA", "Could not rename this item:\n{}".format(error))

    def nova_delete(self):
        path = self.nova_selected_path()
        if not path:
            messagebox.showinfo("NOVA", "Select an item to delete.")
            return
        name = os.path.basename(path)
        if not messagebox.askyesno(
            "Confirm deletion",
            "Permanently delete this item?\n\n{}\n\nThis cannot be undone.".format(name),
            icon="warning"
        ):
            return
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
            self.nova_refresh_list()
        except OSError as error:
            messagebox.showerror("NOVA", "Could not delete this item:\n{}".format(error))

    # ---------------------- SETTINGS -------------------------

    def build_settings(self):
        tk.Label(
            self.page_area, text="System configuration",
            font=("Segoe UI", 20, "bold"), fg=WHITE, bg=BG
        ).pack(anchor="w", pady=(5, 4))
        tk.Label(
            self.page_area,
            text="Manage local application security and information.",
            font=("Segoe UI", 10), fg=MUTED, bg=BG
        ).pack(anchor="w", pady=(0, 18))

        appearance = tk.Frame(self.page_area, bg=PANEL, padx=22, pady=18)
        appearance.pack(fill="x", pady=(0, 16))
        tk.Label(
            appearance, text="APPEARANCE",
            font=("Segoe UI", 13, "bold"), fg=BLUE, bg=PANEL
        ).pack(anchor="w")
        tk.Label(
            appearance, text="Choose how SYRIX looks. Your choice is saved automatically.",
            font=("Segoe UI", 9), fg=MUTED, bg=PANEL
        ).pack(anchor="w", pady=(6, 12))
        theme_row = tk.Frame(appearance, bg=PANEL)
        theme_row.pack(anchor="w")
        make_button(
            theme_row, "DARK MODE" + ("  ✓" if self.theme == "dark" else ""),
            lambda: self.set_theme("dark"), self.theme == "dark"
        ).pack(side="left", padx=(0, 8))
        make_button(
            theme_row, "LIGHT MODE" + ("  ✓" if self.theme == "light" else ""),
            lambda: self.set_theme("light"), self.theme == "light"
        ).pack(side="left")

        security = tk.Frame(self.page_area, bg=PANEL, padx=22, pady=20)
        security.pack(fill="x")

        tk.Label(
            security, text="NOVA SECURITY",
            font=("Segoe UI", 13, "bold"), fg=CYAN, bg=PANEL
        ).pack(anchor="w")
        status = "Password is configured." if password_is_configured() else "No password has been created."
        tk.Label(
            security, text=status, font=("Segoe UI", 10),
            fg=MUTED, bg=PANEL
        ).pack(anchor="w", pady=(8, 14))

        if password_is_configured():
            make_button(
                security, "CHANGE NOVA PASSWORD",
                self.change_nova_password, True
            ).pack(anchor="w")
        else:
            make_button(
                security, "CREATE NOVA PASSWORD",
                self.create_nova_password, True
            ).pack(anchor="w")

        info = tk.Frame(self.page_area, bg=PANEL, padx=22, pady=20)
        info.pack(fill="x", pady=(16, 0))
        tk.Label(
            info, text="APPLICATION INFORMATION",
            font=("Segoe UI", 13, "bold"), fg=BLUE, bg=PANEL
        ).pack(anchor="w")
        details = (
            "Application: SYRIX\n"
            "Python: {}\n"
            "Project folder: {}\n"
            "Data folder: {}".format(
                sys.version.split()[0], BASE_DIR, DATA_DIR
            )
        )
        tk.Label(
            info, text=details, font=("Segoe UI", 9),
            fg=MUTED, bg=PANEL, justify="left", anchor="w"
        ).pack(anchor="w", pady=(10, 0))

    def set_theme(self, theme_name):
        """Save and apply a theme immediately without restarting SYRIX."""
        if theme_name not in THEME_PALETTES or theme_name == self.theme:
            return

        old_palette = dict((key, globals()[key]) for key in THEME_PALETTES["dark"])
        new_palette = THEME_PALETTES[theme_name]
        colour_map = dict(zip(old_palette.values(), new_palette.values()))
        extra_colours = (
            {"#DCE8FA": "#25344D", "#367FC8": "#1D4ED8",
             "#263957": "#D3E0F2", "#A88BFF": "#7654D6"}
            if theme_name == "light" else
            {"#25344D": "#DCE8FA", "#1D4ED8": "#367FC8",
             "#D3E0F2": "#263957", "#7654D6": "#A88BFF"}
        )
        colour_map.update(extra_colours)
        self.theme = theme_name
        apply_palette(theme_name)
        save_json(THEME_FILE, {"theme": theme_name})

        def recolour(widget):
            options = (
                "background", "foreground", "activebackground", "activeforeground",
                "insertbackground", "selectbackground", "selectforeground",
                "highlightbackground"
            )
            changes = {}
            for option in options:
                try:
                    current = widget.cget(option)
                    if current in colour_map:
                        changes[option] = colour_map[current]
                except (tk.TclError, TypeError):
                    pass
            if changes:
                try:
                    widget.configure(**changes)
                except tk.TclError:
                    pass
            for child in widget.winfo_children():
                recolour(child)

        recolour(self.root)
        self.root.configure(bg=BG)
        try:
            style = ttk.Style(self.root)
            style.configure(
                "Treeview", background=PANEL, foreground=WHITE,
                fieldbackground=PANEL, rowheight=26
            )
            style.configure(
                "Treeview.Heading", background=PANEL_ALT,
                foreground=WHITE, font=("Segoe UI", 9, "bold")
            )
            style.map(
                "Treeview", background=[("selected", BLUE)],
                foreground=[("selected", WHITE)]
            )
        except tk.TclError:
            pass

        # Rebuild the current page so every newly created widget uses the new palette.
        self.show_page(self.active_page)

    def create_nova_password(self):
        first = simpledialog.askstring(
            "Create NOVA password", "New password (at least 6 characters):", show="*"
        )
        if first is None:
            return
        if len(first) < 6:
            messagebox.showwarning("Password", "Use at least 6 characters.")
            return
        second = simpledialog.askstring(
            "Confirm password", "Enter the new password again:", show="*"
        )
        if second != first:
            messagebox.showerror("Password", "The passwords do not match.")
            return
        set_password(first)
        messagebox.showinfo("Password", "NOVA password created.")
        self.show_page("Settings")

    def change_nova_password(self):
        current = simpledialog.askstring(
            "Verify current password", "Enter your current NOVA password:", show="*"
        )
        if current is None:
            return
        if not verify_password(current):
            messagebox.showerror("Password", "Current password is incorrect.")
            return

        first = simpledialog.askstring(
            "New NOVA password", "Enter a new password (at least 6 characters):",
            show="*"
        )
        if first is None:
            return
        if len(first) < 6:
            messagebox.showwarning("Password", "Use at least 6 characters.")
            return
        second = simpledialog.askstring(
            "Confirm new password", "Enter the new password again:", show="*"
        )
        if second != first:
            messagebox.showerror("Password", "The new passwords do not match.")
            return
        set_password(first)
        self.nova_unlocked = False
        messagebox.showinfo("Password", "NOVA password changed successfully.")
        self.show_page("Settings")


# ------------------------------------------------------------
# STARTUP
# ------------------------------------------------------------

if __name__ == "__main__":
    main_window = tk.Tk()
    application = SYRIXApp(main_window)
    main_window.mainloop()
