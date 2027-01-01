"""Bridge GUI: explicit offline Patterniha export review and private handoff.

No network retrieval, endpoint probe, process launch, route registration or grant.
The existing strict parser and POSIX private writer remain the authority.
"""
import os
import time
import tkinter as tk
from tkinter import filedialog,messagebox,ttk

from . import patterniha_intake as community
from . import subscription_intake as intake


def private_supported():
    return os.name=="posix" and hasattr(os,"O_NOFOLLOW") and hasattr(os,"O_DIRECTORY")


def report_text(report):
    counts=report["counts"]
    total="; ".join(f"{key}: {counts[key]}" for key in ("validated","unsupported","malformed","duplicate"))
    rows=[total,"All endpoint health unknown. Provider permission is operator-attested, not verified.",
          "Only validated unique items can be selected. No endpoints, credentials or raw labels are shown.",
          "Authorization expires (UTC Unix timestamp): "+str(report["source"]["operator_attestation"]["expires_at"]),
          "Review SHA-256: "+report["review_sha256"],""]
    for row in report["items"]:
        duplicate=" (duplicate of "+row["duplicate_of"]+")" if "duplicate_of" in row else ""
        rows.append(f"{row['id']} | {row['protocol']} | {row['status']}{duplicate}")
    return "\n".join(rows)


def selection_text(detail):
    return (f"Selected {detail['id']} ({detail['protocol']}). Endpoint health unknown.\n"
            "Only this exact candidate will be written as a private credential-bearing JSON file. "
            "No provider connection, runtime activation, route registration or client grant.\n"
            "Selection SHA-256: "+detail["selection_sha256"])


def open_dialog(parent):
    win=tk.Toplevel(parent)
    win.title("Community subscription · offline review")
    win.transient(parent)
    win.grab_set()
    def close():
        win.destroy()
        try:parent.grab_set()
        except (tk.TclError,AttributeError):pass
    win.protocol("WM_DELETE_WINDOW",close)
    frame=ttk.Frame(win,padding=12);frame.pack(fill="both",expand=True)
    ttk.Label(frame,wraplength=620,text="Optional Patterniha Free-Configs source (MIT repository, provider permission separate). "
        "Use only a local export you are authorized to use. Nothing is downloaded, probed or activated. "
        "Guide: docs/patterniha-community-intake.md").pack(anchor="w",pady=4)
    status=tk.StringVar(win,"No export selected.")
    ttk.Label(frame,textvariable=status,wraplength=620).pack(anchor="w")
    terms,days,revision,fmt,item=[tk.StringVar(win,v) for v in ("","7","","auto","")]
    approved=tk.BooleanVar(win,False)
    for title,widget in (
        ("Non-secret provider permission / terms record",ttk.Entry(frame,textvariable=terms)),
        ("Validity days (1–31)",ttk.Entry(frame,textvariable=days)),
        ("Source commit (optional; operator-attested)",ttk.Entry(frame,textvariable=revision)),
        ("Local format",ttk.Combobox(frame,textvariable=fmt,values=("auto","links","base64"),state="readonly"))):
        ttk.Label(frame,text=title).pack(anchor="w");widget.pack(fill="x",pady=(0,4))
    ttk.Checkbutton(frame,text="I confirm permission to use the selected provider candidate; source MIT license alone is not permission.",
                    variable=approved).pack(anchor="w")
    report_box=tk.Text(frame,width=78,height=15,wrap="word",state="disabled")
    report_box.pack(fill="both",expand=True)
    path=None
    review=None
    selection=None
    report_body=""
    allowed=private_supported()
    def show(body):
        report_box.configure(state="normal")
        report_box.delete("1.0","end");report_box.insert("1.0",body)
        report_box.configure(state="disabled")
    def fields():
        return terms.get(),days.get(),revision.get(),fmt.get(),approved.get()
    def reset_selection(*_):
        nonlocal selection
        selection=None
        save_button.configure(state="disabled")
        if review is not None:
            show(report_body)
    def invalidated(*_):
        nonlocal review,report_body
        review=None
        report_body=""
        item_box.configure(values=())
        item.set("")
        preview_item.configure(state="disabled")
        reset_selection()
        show("Source fields changed. Preview the local export again.")
    def browse():
        nonlocal path
        if not allowed:return
        selected=filedialog.askopenfilename(parent=win,title="Choose authorized local community export")
        if selected:
            path=selected
            invalidated()
            status.set("Local export selected (path and contents not displayed).")
    def preview():
        nonlocal review,report_body
        invalidated()
        if not allowed or not path:
            show("Select authorized local export first.");return
        try:
            snapshot=fields()
            now=int(time.time())
            number=int(snapshot[1])
            if not 1<=number<=31:raise community.CommunityError("Validity days must be 1–31.")
            source=community.Source(snapshot[0],now+number*86400,snapshot[4],snapshot[2] or None)
            source.valid(now)  # Require permission before reading credentials.
            report=community.preview(intake._read_local(path),source,now=now,fmt=snapshot[3])
            review=(path,snapshot,source,report["review_sha256"])
            report_body=report_text(report)
            candidates=tuple(row["id"] for row in report["items"] if row["selectable"])
            item_box.configure(values=candidates)
            preview_item.configure(state="normal" if candidates else "disabled")
            show(report_body)
        except (ValueError,OSError):
            show("Preview blocked. Check secure local file, authorization/terms, validity and format. No content disclosed.")
    def current_review():
        if not allowed or review is None or review[0]!=path or review[1]!=fields():
            raise community.CommunityError("Source changed; preview again.")
        return review
    def detail_for(frozen,identifier):
        return community.selection_preview(intake._read_local(frozen[0]),frozen[2],now=int(time.time()),
              fmt=frozen[1][3],feed_confirmation=frozen[3],candidate_id=identifier)
    def review_item():
        nonlocal selection
        reset_selection()
        try:
            frozen=current_review()
            identifier=item.get()
            detail=detail_for(frozen,identifier)
            selection=(frozen,identifier,detail["selection_sha256"])
            show(report_body+"\n\n"+selection_text(detail))
            save_button.configure(state="normal")
        except (ValueError,OSError):
            show(report_body+"\n\nCandidate review refused. Choose a validated unique item from an unchanged, current review.")
    def stage():
        if selection is None:return
        chosen=selection
        try:
            frozen=current_review()
            if frozen!=chosen[0] or item.get()!=chosen[1] or detail_for(frozen,chosen[1])["selection_sha256"]!=chosen[2]:
                raise community.CommunityError("Selection changed.")
            directory=filedialog.askdirectory(parent=win,title="Existing operator-owned private directory (0700)")
            if not directory:return
            if not messagebox.askyesno("Write exact private candidate?",
                    f"Write only {chosen[1]} to a new owner-only file (0600)? "
                    "This contains private credentials. It does not launch, register, connect or grant access.",parent=win):
                return
            # Source, candidate and current file must still match after the modal.
            if selection is not chosen or current_review()!=frozen or item.get()!=chosen[1]:
                raise community.CommunityError("Selection changed.")
            result=community.select(intake._read_local(frozen[0]),frozen[2],now=int(time.time()),
                fmt=frozen[1][3],feed_confirmation=frozen[3],candidate_id=chosen[1],
                confirmation=chosen[2],out_dir=directory)
            reset_selection()
            show(report_body+"\n\nPrivate candidate staged: "+result["private_export_name"]+
                 ". Import this file separately with the existing authorized subscription workflow using source "
                 "patterniha-free-configs, the same terms record and no longer validity than reviewed. "
                 "Not registered or running; health unknown.")
        except (ValueError,OSError):
            reset_selection()
            show(report_body+"\n\nStaging refused. Review again; file, selection, authorization or secure private directory may have changed. No overwrite.")
    bar=ttk.Frame(frame);bar.pack(fill="x",pady=5)
    ttk.Button(bar,text="Browse local export…",command=browse,state="normal" if allowed else "disabled").pack(side="left")
    ttk.Button(bar,text="Preview mixed export",command=preview,state="normal" if allowed else "disabled").pack(side="left",padx=5)
    ttk.Label(frame,text="Validated unique candidate (select explicitly)").pack(anchor="w")
    item_box=ttk.Combobox(frame,textvariable=item,values=(),state="readonly" if allowed else "disabled")
    item_box.pack(fill="x")
    bar=ttk.Frame(frame);bar.pack(fill="x",pady=5)
    preview_item=ttk.Button(bar,text="Review selected candidate",command=review_item,state="disabled")
    preview_item.pack(side="left")
    save_button=ttk.Button(bar,text="Stage exact candidate…",command=stage,state="disabled")
    save_button.pack(side="left",padx=5)
    ttk.Button(bar,text="Close",command=close).pack(side="right")
    for var in (terms,days,revision,fmt,approved):var.trace_add("write",invalidated)
    item.trace_add("write",reset_selection)
    if not allowed:
        status.set("Secure credential-bearing import/staging unavailable on this platform (including Windows). No file will be read.")
    show("Select an authorized local export, preview its redacted statuses, then choose one validated item. No automatic selection.")
    return win
