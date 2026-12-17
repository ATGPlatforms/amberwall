#!/usr/bin/env python3
"""Drive the CHR serial console over the QEMU unix socket. Usage: console.py set-password <pw>"""
import socket, sys, time, os

SOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "images", "console.sock")

def expect(s, needles, timeout=60):
    buf = b""
    end = time.time() + timeout
    s.settimeout(1)
    while time.time() < end:
        try:
            buf += s.recv(4096)
        except socket.timeout:
            pass
        for n in needles:
            if n.encode() in buf:
                return n, buf
    raise SystemExit(f"timeout waiting for {needles}; got {buf[-400:]!r}")

def main():
    if len(sys.argv) != 3 or sys.argv[1] != "set-password":
        raise SystemExit(__doc__)
    pw = sys.argv[2]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    # Enter is a bare CR here, not CRLF: RouterOS's console treats a trailing LF as
    # a second, empty keystroke that the *next* prompt then consumes as an empty
    # submission — sending "<password>\r\n" at "new password>" left "repeat new
    # password>" seeing no input at all and failing with "New passwords do not
    # match!" on every attempt (confirmed against CHR 7.24.1; plain "\r" fixed it).
    s.sendall(b"\r")
    expect(s, ["Login:", "MikroTik Login:"], 180)
    s.sendall(b"admin+ct\r")
    expect(s, ["Password:"])
    s.sendall(b"\r")
    got, _ = expect(s, ["new password>", "] >", "Do you want to see the software license"], 60)
    if got == "Do you want to see the software license":
        s.sendall(b"n\r")
        got, _ = expect(s, ["new password>", "] >"], 60)
    if got == "new password>":
        s.sendall(pw.encode() + b"\r")
        expect(s, ["repeat new password>"])
        s.sendall(pw.encode() + b"\r")
        expect(s, ["] >"], 60)
    else:
        s.sendall(f'/user set admin password="{pw}"\r'.encode())
        expect(s, ["] >"])
    s.sendall(b"/quit\r")
    print("password set")

main()
