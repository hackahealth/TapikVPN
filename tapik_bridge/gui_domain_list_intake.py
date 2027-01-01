"""Optional offline community category review, integrated into the group draft only.

Uses Tapik's domain_list_intake unchanged. No config write, account grant, remote
fetch, clipboard credential transfer, browser launch or automatic group save.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import tkinter as tk
from tkinter import filedialog,messagebox,ttk

from . import domain_list_intake as intake
from .smartdns_setup import MAX_LIST_BYTES


def read_category(path):
    # Domain-only file, selected locally. Bounded same-file check supports
    # Windows as well as POSIX; never read a symlink, pipe, device or URL.
    try:
        p=Path(path)
        before=p.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_size>MAX_LIST_BYTES
                or getattr(before,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",1024)):
            raise ValueError
        flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0)
        fd=os.open(p,flags)
        with os.fdopen(fd,"rb") as f:
            actual=os.fstat(f.fileno())
            if (not stat.S_ISREG(actual.st_mode) or actual.st_size>MAX_LIST_BYTES
                    or (actual.st_dev,actual.st_ino)!=(before.st_dev,before.st_ino)):
                raise ValueError
            raw=f.read(MAX_LIST_BYTES+1)
        if not raw or len(raw)>MAX_LIST_BYTES:
            raise ValueError
        return raw
    except (TypeError,ValueError,OSError):
        raise intake.DomainListError("Select a readable regular local category file (maximum 32 KiB).") from None


def _existing(draft):
    if type(draft) is not str:
        raise intake.DomainListError("Invalid current group draft.")
    payload=draft.encode("utf-8")
    if len(payload)>MAX_LIST_BYTES:
        raise intake.DomainListError("Current group draft exceeds 32 KiB.")
    return payload if draft.strip() else None


@dataclass(frozen=True)
class Selection:
    path: str
    source: intake.Source
    group_id: str
    label: str
    allow_partial: bool


@dataclass(frozen=True)
class Review:
    selection: Selection
    existing_draft: str
    confirmation: str
    can_emit: bool


def prepare(selection,draft,*,reader=read_category):
    report=intake.preview(reader(selection.path),selection.source,group_id=selection.group_id,
                          label=selection.label,allow_partial=selection.allow_partial,
                          existing_groups=_existing(draft))
    state=Review(selection,draft,report["review_sha256"],report["can_emit"])
    return state,report


def append_reviewed(review,selection,draft,*,confirmed,reader=read_category):
    """Return a new editor draft, not a saved configuration. Changes invalidate review."""
    if confirmed is not True or not review.can_emit:
        raise intake.DomainListError("Explicit confirmation of an exportable review is required.")
    if review.selection!=selection or review.existing_draft!=draft:
        raise intake.DomainListError("File selection, source authorization or group draft changed; review again.")
    emitted=intake.reviewed_group(reader(selection.path),selection.source,confirmation=review.confirmation,
                                  group_id=selection.group_id,label=selection.label,
                                  allow_partial=selection.allow_partial,existing_groups=_existing(draft))
    new_draft=draft+("" if not draft or draft.endswith("\n") else "\n")+emitted["group_row"]+"\n"
    # Existing editor also limits the complete group row file.
    if len(new_draft.encode("utf-8"))>MAX_LIST_BYTES:
        raise intake.DomainListError("Combined group draft exceeds 32 KiB.")
    return new_draft


def open_dialog(parent,rows):
    """Actual group editor entry: append only into its unsaved text widget."""
    win=tk.Toplevel(parent)
    win.title("Community category · offline review")
    win.transient(parent)
    win.grab_set()
    def close():
        win.destroy()
        try:
            parent.grab_set()
        except (tk.TclError,AttributeError):
            pass
    win.protocol("WM_DELETE_WINDOW",close)
    frame=ttk.Frame(win,padding=12)
    frame.pack(fill="both",expand=True)
    ttk.Label(frame,wraplength=640,
              text="Optional offline community source: patterniha/domain-list-community (MIT). Choose an authorized LOCAL category file; no download. Guide: docs/domain-list-intake.md").pack(anchor="w",pady=(0,6))
    fields=ttk.Frame(frame);fields.pack(fill="x")
    values={}
    for i,(key,label) in enumerate((("path","Local category file"),("category","Source category ID"),
                                    ("terms","Authorization / terms record ID"),("revision","Source commit (optional, attested)"),
                                    ("group_id","New group ID"),("label","Display label"))):
        ttk.Label(fields,text=label).grid(row=i,column=0,sticky="w",pady=2)
        v=values[key]=tk.StringVar(win)
        ent=ttk.Entry(fields,textvariable=v,width=44,state="readonly" if key=="path" else "normal")
        ent.grid(row=i,column=1,sticky="ew",pady=2)
    fields.columnconfigure(1,weight=1)
    authorized=tk.BooleanVar(win,False)
    partial=tk.BooleanVar(win,False)
    ttk.Checkbutton(frame,text="I confirm authorization for this locally obtained category.",variable=authorized).pack(anchor="w",pady=4)
    ttk.Checkbutton(frame,text="Allow the reported omitted/unsupported/duplicate/redundant rows (partial review).",variable=partial).pack(anchor="w")
    ttk.Label(frame,wraplength=640,
              text="Only suffix rules are supported. Exact full-domain, regex, keyword, include and attributes are never widened or fetched. Existing group conflicts block append.").pack(anchor="w",pady=6)
    report_box=tk.Text(frame,width=78,height=16,wrap="word",state="disabled")
    report_box.pack(fill="both",expand=True)
    state=None

    def show(text):
        report_box.configure(state="normal")
        report_box.delete("1.0","end");report_box.insert("1.0",text)
        report_box.configure(state="disabled")
    def draft():
        return rows.get("1.0","end-1c")
    def selected():
        return Selection(values["path"].get(),intake.Source(values["category"].get(),values["terms"].get(),
                         authorized.get(),values["revision"].get() or None),
                         values["group_id"].get(),values["label"].get(),partial.get())
    def invalidated(*_):
        nonlocal state
        state=None
        append_button.configure(state="disabled")
        show("Selection changed. Preview again before appending.")
    def browse():
        path=filedialog.askopenfilename(parent=win,title="Choose local domain-list category",
                                        filetypes=[("Text/category files","*.txt"),("All files","*")])
        if path:values["path"].set(path)

    def review():
        nonlocal state
        invalidated()
        try:
            state,report=prepare(selected(),draft())
        except (ValueError,OSError) as exc:
            show("Review blocked: "+str(exc))
            return
        show(json.dumps(report,ensure_ascii=False,indent=2))
        append_button.configure(state="normal" if state.can_emit else "disabled")

    def append():
        if state is None or not state.can_emit:return
        reviewed=state
        try:
            selection=selected()
            current=draft()
            # Check exact file/editor/state before and again after confirmation
            # to reject a changed file during the operator's review dialog.
            append_reviewed(reviewed,selection,current,confirmed=True)
            if not messagebox.askyesno("Append reviewed group to draft?",
                    "The exact reviewed row (including reported omissions) will be appended only to the current UNSAVED group text. Existing policies and account grants will not change. Review and save the complete group draft separately.",parent=win):
                return
            if state is not reviewed:
                raise intake.DomainListError("Selection changed; review again.")
            updated=append_reviewed(reviewed,selected(),draft(),confirmed=True)
            # Preserve existing draft bytes and append exactly one reviewed row.
            original=reviewed.existing_draft
            if draft()!=original or not updated.startswith(original):
                raise intake.DomainListError("Group draft changed; review again.")
            rows.insert("end",updated[len(original):])
            close()
        except (ValueError,OSError) as exc:
            invalidated()
            show("Append blocked: "+str(exc))

    ttk.Button(fields,text="Browse…",command=browse).grid(row=0,column=2,padx=5)
    bar=ttk.Frame(frame);bar.pack(fill="x",pady=8)
    ttk.Button(bar,text="Preview / review",command=review).pack(side="left")
    append_button=ttk.Button(bar,text="Append reviewed row",command=append,state="disabled")
    append_button.pack(side="right")
    ttk.Button(bar,text="Cancel",command=close).pack(side="right",padx=5)
    for value in (*values.values(),authorized,partial):
        value.trace_add("write",invalidated)
    show("Select a local file and identify its authorization, then Preview. Nothing is imported or applied automatically.")
    return win
