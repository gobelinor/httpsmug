#!/usr/bin/env python3
"""
Deliberately vulnerable HTTP reverse proxy for smuggling test labs.
Reads request bodies using a configurable method (CL or TE),
forwards raw bytes to backend, and reuses backend connections (pooling).

The parsing disagreement between proxy and backend creates the desync.

CL.TE lab: proxy --mode cl  → backend --mode te
TE.CL lab: proxy --mode te  → backend --mode cl
"""

import socket
import threading
import argparse
import sys


class BackendPool:
    """
    Single-slot connection pool to the backend.
    Maximizes connection reuse → maximizes smuggling detectability.
    """
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self._conn = None
        self._lock = threading.Lock()

    def get(self):
        with self._lock:
            if self._conn:
                conn = self._conn
                self._conn = None
                try:
                    # Check if still alive
                    conn.getpeername()
                    return conn
                except OSError:
                    try:
                        conn.close()
                    except OSError:
                        pass
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.host, self.port))
        sock.settimeout(5)
        return sock

    def put(self, conn):
        with self._lock:
            old = self._conn
            self._conn = conn
        if old:
            try:
                old.close()
            except OSError:
                pass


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


def dechunk(data):
    """Extract raw body from chunked encoding, stripping chunk framing."""
    result = b""
    pos = 0
    while pos < len(data):
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_str = data[pos:crlf].split(b";")[0].strip()
        try:
            chunk_size = int(size_str, 16)
        except ValueError:
            break
        if chunk_size == 0:
            break
        chunk_start = crlf + 2
        chunk_end = chunk_start + chunk_size
        if chunk_end > len(data):
            break
        result += data[chunk_start:chunk_end]
        pos = chunk_end + 2  # skip trailing \r\n
    return result


def find_chunked_end(data):
    """Find where chunked encoding ends. Returns byte offset or -1."""
    pos = 0
    while pos < len(data):
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            return -1
        size_str = data[pos:crlf].split(b";")[0].strip()
        try:
            chunk_size = int(size_str, 16)
        except ValueError:
            return -1
        if chunk_size == 0:
            end = crlf + 2 + 2
            return end if end <= len(data) else -1
        next_pos = crlf + 2 + chunk_size + 2
        if next_pos > len(data):
            return -1
        pos = next_pos
    return -1


def read_response(backend_sock):
    """Read a full HTTP response from the backend."""
    resp = b""
    while True:
        try:
            data = backend_sock.recv(4096)
            if not data:
                break
            resp += data
            if b"\r\n\r\n" in resp:
                h_end = resp.index(b"\r\n\r\n") + 4
                resp_headers = resp[:h_end]
                # Extract Content-Length from response
                cl = 0
                for line in resp_headers.split(b"\r\n"):
                    if line.lower().startswith(b"content-length"):
                        try:
                            cl = int(line.split(b":")[1].strip())
                        except (ValueError, IndexError):
                            pass
                resp_body = resp[h_end:]
                if len(resp_body) >= cl:
                    return resp_headers + resp_body[:cl]
        except socket.timeout:
            break
    return resp


def has_expect_header(headers):
    for line in headers.split(b"\r\n"):
        if b"expect" in line.lower() and b"100-continue" in line.lower():
            return True
    return False


def rewrite_cl_to_zero(headers):
    """Rewrite Content-Length to 0 so backend doesn't block waiting for body."""
    lines = headers.split(b"\r\n")
    new_lines = []
    for line in lines:
        if line.lower().strip().startswith(b"content-length"):
            new_lines.append(b"Content-Length: 0")
        else:
            new_lines.append(line)
    return b"\r\n".join(new_lines)


def handle_client_expect(client_sock, pool):
    """Handle expect mode: keep-alive loop, drop body when Expect header present."""
    try:
        buf = b""
        while True:
            # Read headers
            while b"\r\n\r\n" not in buf:
                data = client_sock.recv(4096)
                if not data:
                    return
                buf += data

            h_end = buf.index(b"\r\n\r\n") + 4
            headers = buf[:h_end]
            buf = buf[h_end:]

            if has_expect_header(headers):
                # BUG (intentional): proxy "forgets" the body.
                # Rewrite CL to 0 so backend responds immediately.
                raw_request = rewrite_cl_to_zero(headers)
                # Body stays in buf → next iteration reads it as new request
            else:
                # Normal: read body by CL
                cl = extract_cl(headers)
                while len(buf) < cl:
                    data = client_sock.recv(4096)
                    if not data:
                        return
                    buf += data
                body = buf[:cl]
                buf = buf[cl:]
                raw_request = headers + body

            # Forward to backend
            backend = pool.get()
            try:
                backend.sendall(raw_request)
                response = read_response(backend)
                pool.put(backend)
            except (BrokenPipeError, ConnectionResetError, OSError):
                try:
                    backend.close()
                except OSError:
                    pass
                response = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"

            client_sock.sendall(response)
            # Loop: next iteration reads the "body" as a new request

    except (ConnectionResetError, BrokenPipeError, OSError) as e:
        print(f"[proxy] expect client error: {e}", file=sys.stderr)
    finally:
        client_sock.close()


def handle_client(client_sock, pool, mode):
    """Handle one client request: read, forward to backend, return response."""
    if mode == "expect":
        handle_client_expect(client_sock, pool)
        return
    try:
        # Read headers from client
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = client_sock.recv(4096)
            if not data:
                return
            buf += data

        h_end = buf.index(b"\r\n\r\n") + 4
        headers = buf[:h_end]
        remaining = buf[h_end:]

        # Read body from client based on proxy's parsing mode
        if mode == "cl":
            # Proxy uses Content-Length → reads exactly CL bytes
            cl = extract_cl(headers)
            body = remaining
            while len(body) < cl:
                data = client_sock.recv(4096)
                if not data:
                    break
                body += data
            body = body[:cl]

        elif mode == "te":
            # Proxy uses Transfer-Encoding → reads until terminal chunk
            # Fall back to CL if no TE: chunked header present (e.g. GET requests)
            if has_chunked_te(headers):
                body = remaining
                while True:
                    end = find_chunked_end(body)
                    if end != -1:
                        body = body[:end]
                        break
                    data = client_sock.recv(4096)
                    if not data:
                        break
                    body += data
            else:
                cl = extract_cl(headers)
                body = remaining
                while len(body) < cl:
                    data = client_sock.recv(4096)
                    if not data:
                        break
                    body += data
                body = body[:cl]

        elif mode == "te_dechunk":
            # Proxy reads TE, dechunks, forwards raw body (no chunk framing)
            # Used for TE.0 lab: backend receives clean body it can ignore
            if has_chunked_te(headers):
                body = remaining
                while True:
                    end = find_chunked_end(body)
                    if end != -1:
                        body = dechunk(body[:end])
                        break
                    data = client_sock.recv(4096)
                    if not data:
                        break
                    body += data
            else:
                cl = extract_cl(headers)
                body = remaining
                while len(body) < cl:
                    data = client_sock.recv(4096)
                    if not data:
                        break
                    body += data
                body = body[:cl]

        # Forward to backend
        raw_request = headers + body
        backend = pool.get()
        try:
            backend.sendall(raw_request)
            response = read_response(backend)
            # Return connection to pool for reuse (this is what enables smuggling)
            pool.put(backend)
        except (BrokenPipeError, ConnectionResetError, OSError):
            try:
                backend.close()
            except OSError:
                pass
            response = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"

        client_sock.sendall(response)

    except (ConnectionResetError, BrokenPipeError, OSError) as e:
        print(f"[proxy] client error: {e}", file=sys.stderr)
    finally:
        client_sock.close()


def main():
    parser = argparse.ArgumentParser(description="Vulnerable test proxy")
    parser.add_argument("--mode", required=True, choices=["cl", "te", "te_dechunk", "expect"],
                        help="How the proxy reads request bodies: cl, te, te_dechunk, or expect")
    parser.add_argument("--backend", required=True,
                        help="Backend address host:port")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    bhost, bport = args.backend.rsplit(":", 1)
    pool = BackendPool(bhost, int(bport))

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", args.port))
    server.listen(16)
    print(f"[proxy] mode={args.mode} listening on :{args.port} -> {args.backend}", flush=True)

    while True:
        client, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(client, pool, args.mode), daemon=True)
        t.start()


if __name__ == "__main__":
    main()
