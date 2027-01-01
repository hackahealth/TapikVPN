"""Android-inspired desktop presentation; connection behavior stays in the client."""
import webbrowser
import sys
import customtkinter as ctk
from .charts import LIGHT, SpeedGraph
from .tray import asset

GITHUB_URL = "https://github.com/hackahealth/TapikVPN"
BG = "#F8F5FC"
INK = "#232A38"
MUTED = "#757184"
BRAND = "#1557BA"
LAVENDER = "#ECE7F2"


def label(parent, text, size=13, color=INK, bold=False, **kw):
    return ctk.CTkLabel(parent, text=text, text_color=color,
                        font=ctk.CTkFont(size=size, weight="bold" if bold else "normal"), **kw)


def build_shell(app, version, admin):
    ctk.set_appearance_mode("Light")
    ctk.ThemeManager.theme["CTkFont"]["family"] = "Arial"
    if sys.platform != "win32":
        ctk.DrawEngine.preferred_drawing_method = "polygon_shapes"
    app.configure(fg_color=BG)
    app.sidebar = ctk.CTkFrame(app, width=258, corner_radius=0, fg_color="#FFFFFF")
    app.sidebar.pack(side="left", fill="y")
    app.sidebar.pack_propagate(False)
    brand = ctk.CTkFrame(app.sidebar, fg_color="transparent")
    brand.pack(fill="x", padx=22, pady=(28, 22))
    try:
        from PIL import Image
        app._brand_image = ctk.CTkImage(Image.open(asset("tapik.png")), size=(42, 42))
        ctk.CTkLabel(brand, image=app._brand_image, text="").pack(side="left", padx=(0, 10))
    except OSError:
        pass
    title = ctk.CTkFrame(brand, fg_color="transparent")
    title.pack(side="left")
    label(title, "Tapik VPN", 22, bold=True).pack(anchor="w")
    label(title, "YOUR PRIVATE CONNECTION", 9, MUTED).pack(anchor="w")
    label(app.sidebar, "CONNECTION PROFILES", 10, MUTED, True).pack(anchor="w", padx=24, pady=(4, 8))
    app.profile_scroll = ctk.CTkScrollableFrame(app.sidebar, width=218, fg_color="transparent")
    app.profile_scroll.pack(fill="both", expand=True, padx=10)
    ctk.CTkButton(app.sidebar, text="+  Add profile", height=42, corner_radius=14,
                  fg_color=BRAND, command=app.open_profile_window).pack(fill="x", padx=20, pady=(12, 8))
    actions = ctk.CTkFrame(app.sidebar, fg_color="transparent")
    actions.pack(fill="x", padx=20, pady=(0, 16))
    for text, command in (("Edit", app.edit_selected_profile), ("Delete", app.delete_selected_profile)):
        ctk.CTkButton(actions, text=text, width=100, height=32, corner_radius=10,
                      fg_color=LAVENDER, text_color=INK, hover_color="#DDD5E9",
                      command=command).pack(side="left", expand=True, fill="x", padx=2)
    footer = ctk.CTkFrame(app.sidebar, fg_color=BG, corner_radius=18)
    footer.pack(fill="x", padx=16, pady=(0, 18))
    label(footer, f"Windows · {version}", 11, MUTED).pack(pady=(12, 2))
    ctk.CTkButton(footer, text="GitHub / source code", fg_color="transparent", text_color=BRAND,
                  hover_color=LAVENDER, height=28, command=lambda:webbrowser.open(GITHUB_URL)).pack(padx=8)
    label(footer, "github.com/hackahealth/TapikVPN", 9, MUTED).pack(pady=(0, 4))
    from .gui_issue_report import open_manual_report
    ctk.CTkButton(footer, text="Report an issue (local)", fg_color="transparent", text_color=BRAND,
                  hover_color=LAVENDER, height=28, command=lambda:open_manual_report(app)).pack(padx=8, pady=(0, 12))

    app.main_area = ctk.CTkFrame(app, fg_color="transparent")
    app.main_area.pack(side="right", fill="both", expand=True, padx=26, pady=20)
    heading = ctk.CTkFrame(app.main_area, fg_color="transparent")
    heading.pack(fill="x", pady=(0, 12))
    label(heading, "Your connection", 25, bold=True).pack(side="left")
    app.btn_updates = ctk.CTkButton(heading, text="Check updates", width=108, height=30,
                                   corner_radius=12, fg_color=LAVENDER, text_color=INK,
                                   hover_color="#DDD5E9", command=lambda:app.check_github_update(silent=False))
    app.btn_updates.pack(side="right")
    app.status_frame = ctk.CTkFrame(app.main_area, fg_color="transparent")
    app.status_frame.pack(fill="x", pady=(0, 12))
    app.lbl_ip = label(app.status_frame, "Public IP: checking…", 11, MUTED)
    app.lbl_ip.pack(side="left")
    ctk.CTkButton(app.status_frame, text="Refresh", width=58, height=24, fg_color="transparent", text_color=BRAND,
                  hover_color=LAVENDER, command=app.update_public_ip).pack(side="left", padx=6)
    label(app.status_frame, "● Administrator" if admin else "● Standard access", 10,
          "#18846E" if admin else MUTED).pack(side="right")

    app.tabs = ctk.CTkTabview(app.main_area, corner_radius=20, fg_color=BG,
                             segmented_button_fg_color=LAVENDER,
                             segmented_button_selected_color="#D5E4FD",
                             segmented_button_unselected_color=LAVENDER,
                             segmented_button_unselected_hover_color="#DDD5E9",
                             text_color=INK, height=420)
    app.tabs.pack(fill="both", expand=True)
    app.tab_conn = app.tabs.add("Overview")
    app.tab_sec = app.tabs.add("Protection")
    app.tab_services = app.tabs.add("Services")
    app.tab_split = app.tabs.add("Apps")
    app.tab_log = app.tabs.add("Activity")
    app._build_connection_tab()
    app._build_security_tab()
    app._build_services_tab()
    app._build_split_tab()


def build_connection(app):
    app.conn_card = ctk.CTkFrame(app.tab_conn, fg_color="#293342", corner_radius=26)
    app.conn_card.pack(fill="x", pady=(8, 14))
    details = ctk.CTkFrame(app.conn_card, fg_color="transparent")
    details.pack(side="left", fill="both", expand=True, padx=28, pady=24)
    app.lbl_status = label(details, "DISCONNECTED", 11, "#BEC8D7", True)
    app.lbl_status.pack(anchor="w")
    app.lbl_selected = label(details, "Ready when you are", 25, "#FFFFFF", True)
    app.lbl_selected.pack(anchor="w", pady=(10, 4))
    app.lbl_details = label(details, "Choose a profile to get started.", 12, "#CED4DF", anchor="w", justify="left",
                            wraplength=430)
    app.lbl_details.pack(anchor="w")
    app.route_mode_names = {"full": "Whole system", "services": "Selected services"}
    app.route_mode_var = ctk.StringVar(value=app.route_mode_names.get(app.settings.get("route_mode", "full"), "Whole system"))
    ctk.CTkSegmentedButton(details, values=list(app.route_mode_names.values()), variable=app.route_mode_var,
                           selected_color=BRAND, unselected_color="#435064", fg_color="#435064",
                           text_color="#FFFFFF", height=32, corner_radius=10,
                           command=app._on_route_mode).pack(anchor="w", pady=(20, 0))
    power = ctk.CTkFrame(app.conn_card, fg_color="transparent", width=156)
    power.pack(side="right", padx=(0, 24), pady=22)
    from PIL import Image, ImageDraw
    image = Image.new("RGBA", (288, 288))
    draw = ImageDraw.Draw(image)
    draw.arc((48, 48, 240, 240), start=-55, end=235, fill="#FFFFFF", width=22)
    draw.line((144, 16, 144, 128), fill="#FFFFFF", width=22)
    image = image.resize((62, 62), Image.Resampling.LANCZOS)
    app.power_image = ctk.CTkImage(light_image=image, dark_image=image, size=(40, 40))
    app.btn_connect = ctk.CTkButton(power, text="", image=app.power_image, width=104, height=104, corner_radius=32,
                                   border_width=3, border_color="#A7B3C5", fg_color="#435064",
                                   hover_color=BRAND, font=ctk.CTkFont(size=14), border_spacing=2, command=app.toggle_connection)
    app.btn_connect.pack()
    app.lbl_connection_hint = label(power, "Tap to connect", 11, "#E3E8F0")
    app.lbl_connection_hint.pack(pady=(8, 0))
    account_bar = ctk.CTkFrame(app.tab_conn, fg_color="transparent")
    account_bar.pack(fill="x", pady=(0, 5))
    app.bridge_balance_label = label(account_bar, "", 12, INK, wraplength=405, justify="left")
    app.bridge_balance_label.pack(side="left")
    ctk.CTkButton(account_bar, text="مسیرها و اعتبار بریج", height=30, command=app.open_bridge_account).pack(side="right")
    # Legacy labels are retained as data sinks for the existing traffic monitor.
    app.lbl_traffic = label(app.tab_conn, "")
    app.lbl_ping = label(app.tab_conn, "")
    stats = ctk.CTkFrame(app.tab_conn, fg_color=LAVENDER, corner_radius=20)
    stats.pack(fill="x", pady=(0, 14))
    app.stat_labels = {}
    for col, (key, name, color) in enumerate((("down", "Download", BRAND), ("up", "Upload", "#BA7B17"),
                                             ("total", "Used", INK), ("time", "Connected for", INK), ("ping", "Ping", INK))):
        cell = ctk.CTkFrame(stats, fg_color="transparent")
        cell.grid(row=0, column=col, sticky="ew", padx=8, pady=14)
        stats.grid_columnconfigure(col, weight=1)
        label(cell, name, 11, MUTED).pack()
        app.stat_labels[key] = label(cell, "-", 17, color, True)
        app.stat_labels[key].pack(pady=(2, 0))
    graph = ctk.CTkFrame(app.tab_conn, fg_color=LAVENDER, corner_radius=22)
    graph.pack(fill="both", expand=True, pady=(0, 4))
    top = ctk.CTkFrame(graph, fg_color="transparent")
    top.pack(fill="x", padx=20, pady=(14, 8))
    label(top, "Speed", 16, bold=True).pack(side="left")
    label(top, "Last 5 minutes  ·  Download / Upload", 10, MUTED).pack(side="right")
    theme = dict(LIGHT, bg=LAVENDER, grid="#D9D2E2", text=MUTED)
    app.speed_graph = SpeedGraph(graph, seconds=300, interval=2.0, theme=theme, height=160)
    app.speed_graph.pack(fill="both", expand=True, padx=20, pady=(0, 16))
    app._build_log_tab()
