#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Deimos AI LLC
# Defensive detection harness for CVE-2026-87864 (Apple build ledger, curl).
# NOT an exploit. A local 127.0.0.1-only IMAP stub that logs protocol lines so we can observe curl's own
# size accounting when told to upload with CRLF conversion. The uploaded content is innocuous (no IMAP
# commands embedded). We only want to know, per curl build:
#   - does curl REFUSE the APPEND+CRLF combination (the fix), or
#   - does it advertise an APPEND literal size {N} that is smaller than the bytes it then sends (unfixed)?
# The fix (curl 8.14.3) refuses outright; so a safe refusal test distinguishes fixed from unfixed with no
# injection at all. We additionally record {N} vs bytes-sent purely as corroborating measurement.
import socket, threading, subprocess, sys, re, os

def serve(sock, log):
    conn, _ = sock.accept()
    conn.settimeout(5)
    conn.sendall(b"* OK stub ready\r\n")
    appended_literal = None
    buf = b""
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data
            text = data.decode("latin1")
            for line in text.split("\r\n"):
                if not line:
                    continue
                m = re.match(r"(\S+)\s+(\w+)(.*)", line)
                if not m:
                    continue
                tag, cmd, rest = m.group(1), m.group(2).upper(), m.group(3)
                log.append(f">> {line}")
                if cmd == "CAPABILITY":
                    # advertise no SASL mechanisms, so curl uses the plain LOGIN command (keeps the handshake simple)
                    conn.sendall(b"* CAPABILITY IMAP4rev1\r\n" + f"{tag} OK done\r\n".encode())
                elif cmd == "LOGIN":
                    conn.sendall(f"{tag} OK welcome\r\n".encode())
                elif cmd == "AUTHENTICATE":
                    conn.sendall(b"+ \r\n")  # continuation; the next line is the base64 response, not a command
                elif cmd == "SELECT":
                    conn.sendall(b"* 0 EXISTS\r\n" + f"{tag} OK selected\r\n".encode())
                elif cmd == "APPEND":
                    lm = re.search(r"\{(\d+)\+?\}", rest)
                    appended_literal = int(lm.group(1)) if lm else -1
                    log.append(f"** APPEND literal advertised = {appended_literal}")
                    conn.sendall(b"+ send literal\r\n")
                else:
                    conn.sendall(f"{tag} OK\r\n".encode())
    except Exception as e:
        log.append(f"!! {type(e).__name__}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass
    log.append(f"** total bytes from client = {len(buf)}")
    log.append(f"** APPEND literal = {appended_literal}")

def main():
    curl = sys.argv[1]
    payload = sys.argv[2]
    raw = open(payload, "rb").read()
    converted = raw.replace(b"\n", b"\r\n")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    log = []
    t = threading.Thread(target=serve, args=(sock, log), daemon=True)
    t.start()
    p = subprocess.run(
        [curl, "-s", "--crlf", "-T", payload,
         f"imap://127.0.0.1:{port}/INBOX", "-u", "u:p", "--max-time", "6"],
        capture_output=True, text=True)
    t.join(timeout=7)
    print(f"curl exit    : {p.returncode}")
    print(f"curl stderr  : {p.stderr.strip()[:300]}")
    print(f"raw bytes    : {len(raw)}")
    print(f"crlf bytes   : {len(converted)}")
    print("server log   :")
    for l in log:
        print("   " + l)
    refused = "CRLF conversion making size unknown" in p.stderr or not any("APPEND literal advertised" in l for l in log)
    print(f"VERDICT      : {'REFUSED (fix present)' if refused else 'PROCEEDED (fix absent)'}")

if __name__ == "__main__":
    main()
