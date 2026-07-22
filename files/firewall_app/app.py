#!/usr/bin/env python3
"""
Fake mfa-sense-style Firewall Web GUI — Ludus CTF Companion Role
Pairs with ludus_fake_idrac: controls iptables rules for the iDRAC port.

Teaching objectives:
  1. Default creds on network appliances (admin / mfa-sense = mfa-sense factory defaults)
  2. Firewall rule ordering — allow before deny
  3. Management plane isolation — iDRAC must sit behind a dedicated mgmt firewall
  4. Two-step CTF: login here (flag1) -> add allow-rule -> access iDRAC (flag2)
"""

import os, subprocess, re, json
from datetime import datetime
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, session, jsonify, flash)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "fw-lab-secret-change-me")

# Config from env vars
FW_FLAG       = os.environ.get("FW_FLAG",       "CTF{fw_4dm1n_pfs3ns3_mgmt_pl4n3_d3f4ult_cr3ds}")
FW_HOSTNAME   = os.environ.get("FW_HOSTNAME",   "fw-saftladen.local")
FW_VERSION    = os.environ.get("FW_VERSION",    "mfa-sense 2.7.2-RELEASE")
FW_WAN_IP     = os.environ.get("FW_WAN_IP",     "10.99.0.1")
FW_LAN_IP     = os.environ.get("FW_LAN_IP",     "192.168.10.1")
FW_MGMT_IP    = os.environ.get("FW_MGMT_IP",    "192.168.99.1")
FW_PORT       = int(os.environ.get("FW_PORT",   "9443"))

IDRAC_HOST    = os.environ.get("IDRAC_HOST",    "127.0.0.1")
IDRAC_PORT    = int(os.environ.get("IDRAC_PORT","8443"))
IDRAC_LABEL   = os.environ.get("IDRAC_LABEL",   "SRV-PROD-DC01 iDRAC9")

INITIAL_BLOCK = os.environ.get("FW_INITIAL_BLOCK", "true").lower() == "true"

FW_ADMIN_USER = os.environ.get("FW_ADMIN_USER", "admin")
FW_ADMIN_PASS = os.environ.get("FW_ADMIN_PASS", "mfa-sense")

CHAIN = "FAKE_FW_MGMT"

# ── iptables helpers ────────────────────────────────────────────────────────────

def _ipt(*args):
    return subprocess.run(["iptables"] + list(args),
                          capture_output=True, text=True)

def ipt_available():
    return _ipt("--version").returncode == 0

def ensure_chain():
    _ipt("-N", CHAIN)
    if _ipt("-C", "INPUT", "-j", CHAIN).returncode != 0:
        _ipt("-I", "INPUT", "1", "-j", CHAIN)
    # Loopback is always exempt — Ansible health checks and same-host services
    # use 127.0.0.1 and must never be blocked.
    # Using -s 127.0.0.0/8 (source IP) instead of -i lo (interface) because
    # interface matching has quirks in user-defined chains; source IP is reliable.
    if _ipt("-C", CHAIN, "-s", "127.0.0.0/8", "-j", "RETURN").returncode != 0:
        _ipt("-I", CHAIN, "1", "-s", "127.0.0.0/8", "-j", "RETURN")

def list_chain_rules():
    r = _ipt("-L", CHAIN, "-n", "--line-numbers", "-v")
    if r.returncode != 0:
        return []
    rules = []
    for line in r.stdout.splitlines()[2:]:
        line = line.strip()
        if not line:
            continue
        p = line.split()
        if len(p) < 4:
            continue
        extra = " ".join(p[9:]) if len(p) > 9 else ""
        dpt = ""
        m = re.search(r"dpt:(\d+)", extra)
        if m:
            dpt = m.group(1)
        src = p[7] if len(p) > 7 else "any"
        rules.append({
            "num":    p[0],
            "action": p[2],
            "proto":  p[3],
            "src":    "any" if src in ("0.0.0.0/0", "anywhere") else src,
            "dpt":    dpt,
        })
    return rules

def add_allow_rule(src_ip):
    ensure_chain()
    r = _ipt("-I", CHAIN, "1", "-p", "tcp",
             "-s", src_ip, "--dport", str(IDRAC_PORT), "-j", "ACCEPT")
    return r.returncode == 0, r.stderr.strip()

def add_block_rule():
    ensure_chain()
    if _ipt("-C", CHAIN, "-p", "tcp",
            "--dport", str(IDRAC_PORT), "-j", "DROP").returncode == 0:
        return True, "already exists"
    r = _ipt("-A", CHAIN, "-p", "tcp",
             "--dport", str(IDRAC_PORT), "-j", "DROP")
    return r.returncode == 0, r.stderr.strip()

def delete_rule_by_num(num):
    r = _ipt("-D", CHAIN, str(num))
    return r.returncode == 0, r.stderr.strip()

def flush_chain():
    r = _ipt("-F", CHAIN)
    return r.returncode == 0, r.stderr.strip()

# ── Startup ─────────────────────────────────────────────────────────────────────

_ipt_ok  = False
_ipt_msg = ""
_boot    = datetime.utcnow()
_meta: dict = {}   # num -> {description, created}

with app.app_context():
    if ipt_available():
        _ipt_ok = True
        # Create chain and INPUT jump (idempotent)
        _ipt("-N", CHAIN)
        if _ipt("-C", "INPUT", "-j", CHAIN).returncode != 0:
            _ipt("-I", "INPUT", "1", "-j", CHAIN)
        # Flush leftover rules from previous container runs.
        # iptables rules live on the HOST so they survive restarts. Without
        # this flush, ACCEPT rules added in earlier sessions persist and let
        # traffic through before the student even touches the firewall UI.
        _ipt("-F", CHAIN)
        _meta.clear()
        # Re-add loopback exemption after flush
        _ipt("-I", CHAIN, "1", "-s", "127.0.0.0/8", "-j", "RETURN")
        if INITIAL_BLOCK:
            ok, msg = add_block_rule()
            _ipt_msg = "Initial DROP rule port {}: {}".format(
                IDRAC_PORT, "applied" if ok else msg)
        else:
            _ipt_msg = "No initial block — iDRAC port unrestricted on startup"
    else:
        _ipt_msg = "iptables unavailable — simulation mode (missing NET_ADMIN capability?)"

def _add_meta(num, descr):
    _meta[str(num)] = {"description": descr, "created": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")}

def _get_meta(num):
    return _meta.get(str(num), {"description": "", "created": ""})

# ── Auth ────────────────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def g(*a, **kw):
        if not session.get("user"):
            return redirect(url_for("login"))
        return f(*a, **kw)
    return g

# ── Routes ──────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("usernamefld", "").strip()
        p = request.form.get("passwordfld", "")
        if u == FW_ADMIN_USER and p == FW_ADMIN_PASS:
            session.clear()
            session["user"] = u
            session["ts"]   = datetime.utcnow().isoformat()
            return redirect(url_for("dashboard"))
        error = "Username or Password incorrect"
    return render_template("login.html",
        hostname=FW_HOSTNAME, version=FW_VERSION, error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    up  = datetime.utcnow() - _boot
    rules = list_chain_rules() if _ipt_ok else []
    blocked = sum(1 for r in rules if r["action"] == "DROP")
    allowed = sum(1 for r in rules if r["action"] == "ACCEPT")
    return render_template("dashboard.html",
        flag=FW_FLAG,
        hostname=FW_HOSTNAME, version=FW_VERSION,
        wan_ip=FW_WAN_IP, lan_ip=FW_LAN_IP, mgmt_ip=FW_MGMT_IP,
        idrac_host=IDRAC_HOST, idrac_port=IDRAC_PORT, idrac_label=IDRAC_LABEL,
        user=session["user"], login_ts=session.get("ts",""),
        uptime=f"{up.days}d {up.seconds//3600}h {(up.seconds%3600)//60}m",
        ipt_ok=_ipt_ok, ipt_msg=_ipt_msg,
        active_rules=len(rules), blocked=blocked, allowed=allowed,
    )

@app.route("/firewall/rules")
@login_required
def rules():
    raw = list_chain_rules() if _ipt_ok else []
    enriched = [{**r, **_get_meta(r["num"])} for r in raw]
    return render_template("rules.html",
        rules=enriched,
        hostname=FW_HOSTNAME, version=FW_VERSION,
        user=session["user"],
        idrac_host=IDRAC_HOST, idrac_port=IDRAC_PORT, idrac_label=IDRAC_LABEL,
        ipt_ok=_ipt_ok, ipt_msg=_ipt_msg,
    )

@app.route("/firewall/rules/allow", methods=["POST"])
@login_required
def rules_allow():
    src = request.form.get("src_ip","").strip()
    dsc = request.form.get("description","").strip() or f"Allow {src}"
    pts = src.split(".")
    if len(pts) != 4 or not all(x.isdigit() and 0<=int(x)<=255 for x in pts):
        flash(f"Invalid IP: {src}", "danger")
        return redirect(url_for("rules"))
    ok, err = add_allow_rule(src)
    if ok:
        raw = list_chain_rules()
        if raw:
            _add_meta(raw[0]["num"], dsc)
        flash(f"ACCEPT rule added for {src} → port {IDRAC_PORT}", "success")
    else:
        flash(f"iptables: {err}", "danger")
    return redirect(url_for("rules"))

@app.route("/firewall/rules/block", methods=["POST"])
@login_required
def rules_block():
    dsc = f"Block all → iDRAC port {IDRAC_PORT}"
    ok, err = add_block_rule()
    if ok:
        for r in list_chain_rules():
            if r["action"] == "DROP" and r["dpt"] == str(IDRAC_PORT):
                if not _get_meta(r["num"])["description"]:
                    _add_meta(r["num"], dsc)
                break
        flash(f"DROP rule added for all → port {IDRAC_PORT}", "success")
    else:
        flash(f"iptables: {err}", "danger")
    return redirect(url_for("rules"))

@app.route("/firewall/rules/delete", methods=["POST"])
@login_required
def rules_delete():
    num = request.form.get("num","").strip()
    if not num.isdigit():
        flash("Invalid rule number", "danger")
        return redirect(url_for("rules"))
    ok, err = delete_rule_by_num(num)
    if ok:
        _meta.pop(num, None)
        flash(f"Rule #{num} removed.", "success")
    else:
        flash(f"iptables: {err}", "danger")
    return redirect(url_for("rules"))

@app.route("/firewall/rules/flush", methods=["POST"])
@login_required
def rules_flush():
    ok, err = flush_chain()
    if ok:
        _meta.clear()
        flash("All MGMT chain rules flushed — iDRAC port is now unrestricted.", "warning")
    else:
        flash(f"iptables: {err}", "danger")
    return redirect(url_for("rules"))

# JSON API (bonus enumeration targets)
@app.route("/api/v1/system/status")
def api_status():
    if not session.get("user"):
        return jsonify({"error":"Unauthorized"}), 401
    return jsonify({"hostname":FW_HOSTNAME,"version":FW_VERSION,
                    "flag":FW_FLAG,"idrac":f"{IDRAC_HOST}:{IDRAC_PORT}"})

@app.route("/api/v1/firewall/rules")
def api_rules():
    if not session.get("user"):
        return jsonify({"error":"Unauthorized"}), 401
    raw = list_chain_rules() if _ipt_ok else []
    return jsonify({"chain":CHAIN,"rules":[{**r,**_get_meta(r["num"])} for r in raw]})

@app.route("/api/v1/firewall/allow", methods=["POST"])
def api_allow():
    if not session.get("user"):
        return jsonify({"error":"Unauthorized"}), 401
    d = request.get_json() or {}
    ok, err = add_allow_rule(d.get("src_ip",""))
    return jsonify({"ok":ok,"error":err})

@app.route("/api/v1/firewall/flush", methods=["POST"])
def api_flush():
    if not session.get("user"):
        return jsonify({"error":"Unauthorized"}), 401
    ok, err = flush_chain()
    _meta.clear()
    return jsonify({"ok":ok,"error":err})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=FW_PORT, debug=False)
