# A pretend Cisco console on a pseudo-terminal, for the serial tests. Prints the path of the "port" on its first line,
# then answers like IOS does: prompts change with the mode, `?` and unknown commands behave, Ctrl+C backs out.
import os, pty, sys, tty, termios

master, slave = pty.openpty()
tty.setraw(master)
print(os.ttyname(slave), flush=True)

host, mode = "Switch", "user"
PROMPT = {"user": ">", "priv": "#", "config": "(config)#", "if": "(config-if)#"}
def prompt(): return host + PROMPT[mode]
def out(s): os.write(master, s.replace("\n", "\r\n").encode())

out("\n\nUser Access Verification\n\n" + prompt())
line = b""
while True:
    try:
        b = os.read(master, 1)
    except OSError:
        break
    if not b:
        break
    if b in (b"\r", b"\n"):
        cmd = line.decode(errors="replace").strip()
        line = b""
        out("\n")
        if cmd == "enable" and mode == "user": mode = "priv"
        elif cmd in ("configure terminal", "conf t") and mode == "priv": mode = "config"
        elif cmd.startswith("interface ") and mode == "config": mode = "if"
        elif cmd == "exit": mode = {"if": "config", "config": "priv", "priv": "user", "user": "user"}[mode]
        elif cmd == "end": mode = "priv" if mode in ("config", "if") else mode
        elif cmd.startswith("hostname ") and mode == "config": host = cmd.split(None, 1)[1]
        elif cmd == "show version": out("Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11\nSwitch uptime is 2 days, 3 hours\n")
        elif cmd == "show vlan brief": out("VLAN Name                             Status    Ports\n---- -------------------------------- --------- ---------\n1    default                          active    Fa0/1, Fa0/2\n")
        elif cmd == "": pass
        else: out("% Invalid input detected at '^' marker.\n")
        out(prompt())
    elif b == b"\x03":
        line = b""; mode = "priv" if mode in ("config", "if") else mode; out("^C\n" + prompt())
    elif b in (b"\x7f", b"\x08"):
        if line: line = line[:-1]; out("\b \b")
    else:
        line += b
        os.write(master, b)  # IOS echoes what is typed
