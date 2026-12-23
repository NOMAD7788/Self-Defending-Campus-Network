#!/usr/bin/env python3
import sqlite3, time, functools
from datetime import datetime
from netmiko import ConnectHandler
from flask import Flask, redirect, request, session, render_template_string

DB="/opt/sdcn/sdcn.db"
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123",
    "disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
STAFF_VLAN=20; Q_VLAN=99
ADMIN_USER="admin"; ADMIN_PASS="Sdcn-Admin-2026"
PROTECTED=("Et0/0","Et1/1")
app=Flask(__name__); app.secret_key="sdcn-dashboard-secret-2026"

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c

def login_required(f):
    @functools.wraps(f)
    def wrap(*a,**k):
        if not session.get("user"): return redirect("/login")
        return f(*a,**k)
    return wrap

def switch_cmd(port, action):
    c=ConnectHandler(**SW); c.enable()
    if action=="quarantine":
        cmds=["interface "+port,"authentication port-control force-authorized",
              "switchport access vlan "+str(Q_VLAN)]
    else:
        cmds=["interface "+port,"switchport access vlan "+str(STAFF_VLAN),
              "authentication port-control auto"]
    c.send_config_set(cmds)
    c.send_config_set(["interface "+port,"shutdown"]); time.sleep(1)
    c.send_config_set(["interface "+port,"no shutdown"]); c.save_config(); c.disconnect()

CSS="""<style>
body{font-family:Arial,sans-serif;margin:0;background:#f4f6f8;color:#222}
header{background:#1F3864;color:#fff;padding:16px 24px;display:flex;justify-content:space-be}
header h1{margin:0;font-size:20px}header a{color:#cfe0ff;font-size:13px;text-decoration:none}
.wrap{padding:20px 24px}.cards{display:flex;gap:16px;margin-bottom:20px;flex-wrap:wrap}
.card{background:#fff;border-radius:10px;padding:16px 20px;box-shadow:0 1px 3px rgba(0,0,0,.}
.card .n{font-size:30px;font-weight:bold}.q{color:#C62828}.ok{color:#2E7D32}
.panel{background:#fff;border-radius:10px;padding:14px 18px;margin-bottom:20px;box-shadow:0 }
.panel b{color:#1F3864}.panel input{padding:7px 10px;border:1px solid #ccc;border-radius:6px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #eee;font-size:14px}th{backg}
.b{padding:3px 9px;border-radius:12px;font-size:12px;font-weight:bold}
.bq{background:#fdecea;color:#C62828}.br{background:#e8f5e9;color:#2E7D32}
button{background:#2E7D32;color:#fff;border:0;padding:7px 14px;border-radius:6px;cursor:poin}
button.red{background:#C62828}
</style>"""

LOGIN_PAGE="""<!doctype html><html><head><meta charset="utf-8"><title>SDCN Login</title>"""+>
<header><h1>SDCN Security Dashboard</h1></header>
<div class="wrap"><div class="panel" style="max-width:340px;margin:40px auto">
<h2 style="margin-top:0;color:#1F3864">Admin login</h2>
<form method="post">
<p><input name="u" placeholder="Username" style="width:100%"></p>
<p><input name="p" type="password" placeholder="Password" style="width:100%"></p>
<p style="color:#C62828;font-size:13px">{{err}}</p>
<button type="submit">Log in</button></form></div></div></body></html>"""

PAGE="""<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="8"><title>SDCN Security Dashboard</title>"""+CSS+"""</he>
<header><h1>SDCN Security Dashboard &middot; Self-Defending Campus Network</h1>
<span>Signed in as {{user}} &nbsp; <a href="/logout">Log out</a></span></header>
<div class="wrap"><div class="cards">
<div class="card"><div class="n">{{total}}</div>alerts handled</div>
<div class="card"><div class="n q">{{active}}</div>devices in quarantine</div>
<div class="card"><div class="n ok">{{avg}}</div>avg. contain time (s)</div></div>
<div class="panel"><b>Manual quarantine</b> &nbsp; isolate a device by its switch port:
<form method="post" action="/quarantine" style="display:inline">
<input name="port" placeholder="e.g. Et0/2">
<button type="submit" class="red">Quarantine</button></form></div>
<table><tr><th>Time</th><th>Source</th><th>MAC</th><th>Port</th><th>Attack</th><th>Contain</>
{% for r in rows %}<tr>
<td>{{r["ts"]}}</td><td>{{r["ip"]}}</td><td>{{r["mac"] or "-"}}</td><td>{{r["port"] or "-"}}>
<td>{{r["sig"]}}</td><td>{{ "%.1f s"|format(r["secs"]) if r["secs"] else "-" }}</td>
<td>{% if r["status"]=="quarantined" %}<span class="b bq">quarantined</span>
{% elif r["status"]=="released" %}<span class="b br">released</span>
{% else %}<span class="b">{{r["status"]}}</span>{% endif %}</td>
<td>{% if r["status"]=="quarantined" %}<form method="post" action="/release/{{r["id"]}}"><bu>
</tr>{% endfor %}</table></div></body></html>"""

@app.route("/login", methods=["GET","POST"])
def login():
    err=""
    if request.method=="POST":
        if request.form.get("u")==ADMIN_USER and request.form.get("p")==ADMIN_PASS:
            session["user"]=ADMIN_USER; return redirect("/")
        err="Wrong username or password"
    return render_template_string(LOGIN_PAGE, err=err)

@app.route("/logout")
def logout():
    session.clear(); return redirect("/login")

@app.route("/")
@login_required
def home():
    with db() as c:
        rows=c.execute("SELECT * FROM inc ORDER BY id DESC LIMIT 100").fetchall()
        active=c.execute("SELECT COUNT(*) FROM inc WHERE status=?", ("quarantined",)).fetcho]
        total=c.execute("SELECT COUNT(*) FROM inc").fetchone()[0]
        a=c.execute("SELECT AVG(secs) FROM inc WHERE secs IS NOT NULL").fetchone()[0]
    return render_template_string(PAGE, rows=rows, active=active, total=total,
                                  avg=(f"{a:.1f}" if a else "-"), user=session.get("user"))

@app.route("/release/<int:iid>", methods=["POST"])
@login_required
def release(iid):
    with db() as c:
        row=c.execute("SELECT * FROM inc WHERE id=?", (iid,)).fetchone()
    if row and row["status"]=="quarantined" and row["port"]:
        try:
            switch_cmd(row["port"], "release")
            with db() as c: c.execute("UPDATE inc SET status=?  WHERE id=?", ("released", ii)
            print("RELEASED", row["ip"], row["port"])
        except Exception as e: print("release fail", e)
    return redirect("/")

@app.route("/quarantine", methods=["POST"])
@login_required
def manual_q():
    port=request.form.get("port","").strip()
    if port and port not in PROTECTED:
        try:
            switch_cmd(port, "quarantine")
            ts=datetime.now().strftime("%H:%M:%S")
            with db() as c:
                c.execute("INSERT INTO inc(ts,ip,mac,port,sid,sig,secs,status) VALUES(?,?,?,,
                          (ts,"admin","-",port,0,"Manual quarantine by admin",0,"quarantined)
            print("MANUAL QUARANTINE", port)
        except Exception as e: print("manual fail", e)
    return redirect("/")

print("Dashboard on http://10.10.30.20:5000  (login required)")
app.run(host="0.0.0.0", port=5000)
