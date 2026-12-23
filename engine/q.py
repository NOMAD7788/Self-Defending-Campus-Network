#!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
    o=subprocess.run(["sudo","timeout","10","tcpdump","-i","ens4","-e","-n","-c","1",
                      "src host "+ip], capture_output=True, text=True)
    m=re.search(r"([0-9a-f:]{17}) >", o.stdout)
    return m.group(1) if m else None

def cm(mac):
    h=mac.replace(":",""); return h[0:4]+"."+h[4:8]+"."+h[8:12]

def quarantine(mac):
    c=ConnectHandler(**SW); c.enable()
    out=c.send_command("show mac address-table address "+cm(mac))
    m=re.search(r"(Et\d+/\d+)", out); port=m.group(1) if m else None
    if port and port not in ("Et0/0","Et1/1"):
        c.send_config_set(["interface "+port,"authentication port-control force-authorized",
                           "switchport access vlan "+str(QV),"shutdown"])
        time.sleep(1)
        c.send_config_set(["interface "+port,"no shutdown"]); c.save_config()
    c.disconnect(); return port

def main():
    db=opendb()
    while not os.path.exists(EVE): time.sleep(1)
    f=open(EVE); f.seek(0,2); print("SDCN watching eve.json ...")
    while True:
        line=f.readline()
        if not line: time.sleep(0.5); continue
        try: r=json.loads(line)
        except Exception: continue
        if r.get("event_type")!="alert": continue
        sid=r.get("alert",{}).get("signature_id")
        if sid not in SIDS: continue
        ip=r.get("src_ip"); sig=r.get("alert",{}).get("signature","")
        ts=datetime.now().strftime("%H:%M:%S")
        if ip in WHITE or ip in done: continue
        done.add(ip); t0=time.time(); mac=mac_of(ip)
        if not mac: print("["+ts+"] "+ip+" - no MAC seen"); continue
        port=quarantine(mac); secs=round(time.time()-t0,1)
        db.execute("INSERT INTO inc(ts,ip,mac,port,sid,sig,secs,status) VALUES(?,?,?,?,?,?,?,?)",
                   (ts,ip,mac,port,sid,sig,secs,"quarantined")); db.commit()
        print("["+ts+"] QUARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(QV)+" in "+str(secs)+"s")

main()
ubuntu@ids1:~$ #!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
^Cin()in "+str(secs)+"s")UARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(,"1",
ubuntu@ids1:~$ #!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
^Cin()in "+str(secs)+"s")UARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(,"1",
ubuntu@ids1:~$ ^C
ubuntu@ids1:~$ ^C
ubuntu@ids1:~$ ^C
ubuntu@ids1:~$ cat /opt/sdcn/q.py
#!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
    o=subprocess.run(["sudo","timeout","10","tcpdump","-i","ens4","-e","-n","-c","1",
                      "src host "+ip], capture_output=True, text=True)
    m=re.search(r"([0-9a-f:]{17}) >", o.stdout)
    return m.group(1) if m else None

def cm(mac):
    h=mac.replace(":",""); return h[0:4]+"."+h[4:8]+"."+h[8:12]

def quarantine(mac):
    c=ConnectHandler(**SW); c.enable()
    out=c.send_command("show mac address-table address "+cm(mac))
    m=re.search(r"(Et\d+/\d+)", out); port=m.group(1) if m else None
    if port and port not in ("Et0/0","Et1/1"):
        c.send_config_set(["interface "+port,"authentication port-control force-authorized",
                           "switchport access vlan "+str(QV),"shutdown"])
        time.sleep(1)
        c.send_config_set(["interface "+port,"no shutdown"]); c.save_config()
    c.disconnect(); return port

def main():
    db=opendb()
    while not os.path.exists(EVE): time.sleep(1)
    f=open(EVE); f.seek(0,2); print("SDCN watching eve.json ...")
    while True:
        line=f.readline()
        if not line: time.sleep(0.5); continue
        try: r=json.loads(line)
        except Exception: continue
        if r.get("event_type")!="alert": continue
        sid=r.get("alert",{}).get("signature_id")
        if sid not in SIDS: continue
        ip=r.get("src_ip"); sig=r.get("alert",{}).get("signature","")
        ts=datetime.now().strftime("%H:%M:%S")
        if ip in WHITE or ip in done: continue
        done.add(ip); t0=time.time(); mac=mac_of(ip)
        if not mac: print("["+ts+"] "+ip+" - no MAC seen"); continue
        port=quarantine(mac); secs=round(time.time()-t0,1)
        db.execute("INSERT INTO inc(ts,ip,mac,port,sid,sig,secs,status) VALUES(?,?,?,?,?,?,?,?)",
                   (ts,ip,mac,port,sid,sig,secs,"quarantined")); db.commit()
        print("["+ts+"] QUARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(QV)+" in "+str(secs)+"s")

main()
ubuntu@ids1:~$ #!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
^Cin()in "+str(secs)+"s")UARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(,"1",
ubuntu@ids1:~$ ^C
ubuntu@ids1:~$ clear
ubuntu@ids1:~$ cat /opt/sdcn/q.py
#!/usr/bin/env python3
import os, re, json, time, sqlite3, subprocess
from datetime import datetime
from netmiko import ConnectHandler

EVE="/var/log/suricata/eve.json"; DB="/opt/sdcn/sdcn.db"
SIDS={1000001,1000002}; QV=99
SW={"device_type":"cisco_ios","host":"10.10.30.3","username":"admin",
    "password":"Admin@123","secret":"Enable@123","disabled_algorithms":{"pubkeys":["rsa-sha2-512","rsa-sha2-256"]}}
WHITE={"10.10.30.1","10.10.30.2","10.10.30.3","10.10.30.4",
       "10.10.30.10","10.10.30.20","10.10.30.50"}
done=set()

def opendb():
    os.makedirs("/opt/sdcn", exist_ok=True)
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS inc(id INTEGER PRIMARY KEY AUTOINCREMENT,"
              "ts TEXT,ip TEXT,mac TEXT,port TEXT,sid INT,sig TEXT,secs REAL,status TEXT)")
    return c

def mac_of(ip):
    o=subprocess.run(["sudo","timeout","10","tcpdump","-i","ens4","-e","-n","-c","1",
                      "src host "+ip], capture_output=True, text=True)
    m=re.search(r"([0-9a-f:]{17}) >", o.stdout)
    return m.group(1) if m else None

def cm(mac):
    h=mac.replace(":",""); return h[0:4]+"."+h[4:8]+"."+h[8:12]

def quarantine(mac):
    c=ConnectHandler(**SW); c.enable()
    out=c.send_command("show mac address-table address "+cm(mac))
    m=re.search(r"(Et\d+/\d+)", out); port=m.group(1) if m else None
    if port and port not in ("Et0/0","Et1/1"):
        c.send_config_set(["interface "+port,"authentication port-control force-authorized",
                           "switchport access vlan "+str(QV),"shutdown"])
        time.sleep(1)
        c.send_config_set(["interface "+port,"no shutdown"]); c.save_config()
    c.disconnect(); return port

def main():
    db=opendb()
    while not os.path.exists(EVE): time.sleep(1)
    f=open(EVE); f.seek(0,2); print("SDCN watching eve.json ...")
    while True:
        line=f.readline()
        if not line: time.sleep(0.5); continue
        try: r=json.loads(line)
        except Exception: continue
        if r.get("event_type")!="alert": continue
        sid=r.get("alert",{}).get("signature_id")
        if sid not in SIDS: continue
        ip=r.get("src_ip"); sig=r.get("alert",{}).get("signature","")
        ts=datetime.now().strftime("%H:%M:%S")
        if ip in WHITE or ip in done: continue
        done.add(ip); t0=time.time(); mac=mac_of(ip)
        if not mac: print("["+ts+"] "+ip+" - no MAC seen"); continue
        port=quarantine(mac); secs=round(time.time()-t0,1)
        db.execute("INSERT INTO inc(ts,ip,mac,port,sid,sig,secs,status) VALUES(?,?,?,?,?,?,?,?)",
                   (ts,ip,mac,port,sid,sig,secs,"quarantined")); db.commit()
        print("["+ts+"] QUARANTINED "+ip+" ("+mac+") -> "+str(port)+" VLAN"+str(QV)+" in "+str(secs)+"s")

main()
ubuntu@ids1:~$
