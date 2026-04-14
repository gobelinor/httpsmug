#!/usr/bin/env python3
"""
Simple HTTP backend for smuggling test labs.
Processes requests with configurable body parsing (CL or TE).
Supports keep-alive connections (required for smuggling detection).
"""

import socket
import threading
import argparse
import sys


def extract_cl(headers):
    for line in headers.split(b"\r\n"):
        if line.lower().startswith(b"content-length"):
            try:
                return int(line.split(b":")[1].strip())
            except (ValueError, IndexError):
                pass
    return 0


def has_chunked_te(headers):
    for line in headers.split(b"\r\n"):
        if b"transfer-encoding" in line.lower() and b"chunked" in line.lower():
            return True
    return False


def find_chunked_end(data, strict=False):
    """Find where chunked encoding ends in data. Returns byte offset or -1.
    strict=True: don't strip chunk extensions (';foo=bar'), reject non-pure hex sizes.
    """
    pos = 0
    while pos < len(data):
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            return -1
        raw_size = data[pos:crlf]
        if strict:
            size_str = raw_size.strip()
        else:
            size_str = raw_size.split(b";")[0].strip()
        try:
            chunk_size = int(size_str, 16)
        except ValueError:
            return -1
        if chunk_size == 0:
            # Terminal chunk: need 0\r\n\r\n
            end = crlf + 2 + 2  # "0\r\n" + "\r\n"
            return end if end <= len(data) else -1
        # Skip past chunk data + trailing \r\n
        next_pos = crlf + 2 + chunk_size + 2
        if next_pos > len(data):
            return -1
        pos = next_pos
    return -1


def extract_path(headers):
    request_line = headers.split(b"\r\n")[0]
    parts = request_line.split(b" ")
    return parts[1].decode() if len(parts) >= 2 else "/"


def handle_connection(client, mode):
    """Handle a keep-alive connection, processing requests in a loop."""
    buf = b""
    try:
        while True:
            # Read until we have complete headers
            while b"\r\n\r\n" not in buf:
                data = client.recv(4096)
                if not data:
                    return
                buf += data

            h_end = buf.index(b"\r\n\r\n") + 4
            headers = buf[:h_end]
            buf = buf[h_end:]

            # Read body based on parsing mode
            if mode == "cl":
                # Use Content-Length, ignore Transfer-Encoding
                cl = extract_cl(headers)
                while len(buf) < cl:
                    data = client.recv(4096)
                    if not data:
                        return
                    buf += data
                buf = buf[cl:]  # consume body, keep remainder

            elif mode == "te":
                # Use Transfer-Encoding if present, fall back to CL
                if has_chunked_te(headers):
                    while True:
                        end = find_chunked_end(buf)
                        if end != -1:
                            buf = buf[end:]  # consume chunks, keep remainder
                            break
                        data = client.recv(4096)
                        if not data:
                            return
                        buf += data
                else:
                    cl = extract_cl(headers)
                    while len(buf) < cl:
                        data = client.recv(4096)
                        if not data:
                            return
                        buf += data
                    buf = buf[cl:]

            elif mode == "te_strict":
                # Like "te" but does NOT handle chunk extensions.
                # "0;ext\r\n" is NOT recognized as terminal chunk.
                # When parsing fails → respond without consuming body → desync.
                if has_chunked_te(headers):
                    end = find_chunked_end(buf, strict=True)
                    if end != -1:
                        buf = buf[end:]  # parsed OK, consume
                    # else: chunk parsing failed — DON'T consume body
                    # body stays in buf → next iteration reads smuggled request
                else:
                    cl = extract_cl(headers)
                    while len(buf) < cl:
                        data = client.recv(4096)
                        if not data:
                            return
                        buf += data
                    buf = buf[cl:]

            elif mode == "none":
                # Ignore body entirely — respond immediately (early response)
                # Body stays in buf → next iteration reads it as new request
                pass

            # Respond based on path — return 404 for any non-root path (like a real server)
            path = extract_path(headers)
            if path not in ("/", ""):
                resp = (
                    b"HTTP/1.1 404 Not Found\r\n"
                    b"Content-Length: 9\r\n"
                    b"Connection: keep-alive\r\n"
                    b"\r\n"
                    b"Not Found"
                )
            else:
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: keep-alive\r\n"
                    b"\r\n"
                    b"OK"
                )
            client.sendall(resp)

    except (ConnectionResetError, BrokenPipeError, OSError) as e:
        print(f"[backend] connection closed: {e}", file=sys.stderr)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description="Smuggling test backend")
    parser.add_argument("--mode", required=True, choices=["cl", "te", "te_strict", "none"],
                        help="Body parsing mode: cl, te, te_strict (no chunk extensions), or none (ignore body)")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", args.port))
    server.listen(16)
    print(f"[backend] mode={args.mode} listening on :{args.port}", flush=True)

    while True:
        client, addr = server.accept()
        t = threading.Thread(target=handle_connection, args=(client, args.mode), daemon=True)
        t.start()


if __name__ == "__main__":
    main()
