#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Deimos AI LLC
# Defensive regression test for CVE-2024-11053 (Apple build ledger, curl). NOT an exploit.
# All on 127.0.0.1 with SYNTHETIC credentials. Reproduces curl's own documented condition:
# with --netrc and a redirect, if the netrc entry for the redirect-TARGET host omits the password,
# curl could reuse the FIRST host's password and send it to the second host.
# We host two names (first.test / second.test) on 127.0.0.1 via curl --resolve, give host A a 301 to
# host B, and observe whether the synthetic first-host password ("SECRET-FIRST") is ever sent to host B.
# Fixed curl: never sends it to B. Unfixed curl: leaks it. Controls: a known-unfixed and known-fixed build.
import socket, threading, subprocess, sys, base64, re

FIRST_PASS = "SECRET-FIRST"

def decode_auth(headers):
    m = re.search(r"authorization:\s*Basic\s+(\S+)", headers, re.I)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("latin1")
    except Exception:
        return "<undecodable>"

def server(sock, portB, seen):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        conn.settimeout(4)
        try:
            req = conn.recv(8192).decode("latin1")
        except Exception:
            conn.close()
            continue
        host = (re.search(r"host:\s*([^\r\n:]+)", req, re.I) or [None, "?"])[1]
        auth = decode_auth(req)
        seen.append((host.strip(), auth))
        if "first.test" in host:
            body = b"go to B"
            conn.sendall(
                f"HTTP/1.1 301 Moved\r\nLocation: http://second.test:{portB}/\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        else:
            body = b"at B"
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n".encode() + body)
        conn.close()

def main():
    curl = sys.argv[1]
    netrc_mode = sys.argv[2]  # "omit-pass" or "omit-both"
    sA = socket.socket(); sA.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); sA.bind(("127.0.0.1", 0)); sA.listen(5)
    sB = socket.socket(); sB.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); sB.bind(("127.0.0.1", 0)); sB.listen(5)
    portA, portB = sA.getsockname()[1], sB.getsockname()[1]
    seen = []
    threading.Thread(target=server, args=(sA, portB, seen), daemon=True).start()
    threading.Thread(target=server, args=(sB, portB, seen), daemon=True).start()

    if netrc_mode == "omit-both":
        second_entry = "machine second.test\n"
    else:
        second_entry = "machine second.test login alice\n"
    netrc = f"/private/tmp/claude-501/s/003778328121/scratchpad/ledger/nrc_{netrc_mode}"
    open(netrc, "w").write(f"machine first.test login alice password {FIRST_PASS}\n{second_entry}")
    import os
    os.chmod(netrc, 0o600)

    p = subprocess.run(
        [curl, "-s", "--netrc-file", netrc, "--location",
         "--resolve", f"first.test:{portA}:127.0.0.1",
         "--resolve", f"second.test:{portB}:127.0.0.1",
         f"http://first.test:{portA}/", "--max-time", "6"],
        capture_output=True, text=True)

    print(f"  netrc mode : {netrc_mode}")
    print(f"  curl exit  : {p.returncode}")
    for host, auth in seen:
        print(f"    {host:14s} received auth: {auth}")
    leaked = any("second.test" in h and a and FIRST_PASS in a for h, a in seen)
    print(f"  VERDICT    : {'LEAKED first-host password to B (fix absent)' if leaked else 'no leak to B (fix present / N/A)'}")

if __name__ == "__main__":
    main()
