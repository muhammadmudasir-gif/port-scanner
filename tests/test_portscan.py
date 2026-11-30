import contextlib
import io
import json
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import portscan as ps  # noqa: E402


class LocalServer:
    """Real listening socket on an OS-assigned loopback port."""
    def __init__(self, banner=b"SSH-2.0-Test\r\n"):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
                if self.banner:
                    c.sendall(self.banner)
                c.close()
            except OSError:
                return

    def close(self):
        self.sock.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TestParsePorts(unittest.TestCase):
    def test_single_list_range(self):
        self.assertEqual(ps.parse_ports("22,80,100-103"), [22, 80, 100, 101, 102, 103])

    def test_dedupe_and_sort(self):
        self.assertEqual(ps.parse_ports("80,22,80,22-23"), [22, 23, 80])

    def test_spaces_ok(self):
        self.assertEqual(ps.parse_ports(" 22 , 80 "), [22, 80])

    def test_bad_inputs(self):
        for bad in ["", "   ", "abc", "0", "65536", "99999", "-5", "10-5", "22,,80", "1-", "a-b", "22;80"]:
            with self.assertRaises(ps.ScanError, msg=bad):
                ps.parse_ports(bad)

    def test_boundaries(self):
        self.assertEqual(ps.parse_ports("1"), [1])
        self.assertEqual(ps.parse_ports("65535"), [65535])


class TestSafety(unittest.TestCase):
    def test_private_and_loopback_allowed(self):
        for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.4.4", "169.254.1.1"]:
            self.assertTrue(ps.is_safe_target(ip), ip)

    def test_public_blocked(self):
        for ip in ["8.8.8.8", "1.1.1.1", "93.184.216.34"]:
            self.assertFalse(ps.is_safe_target(ip), ip)

    def test_authorization_gate(self):
        self.assertIsNotNone(ps.check_authorization("8.8.8.8", False))
        self.assertIsNone(ps.check_authorization("8.8.8.8", True))
        self.assertIsNone(ps.check_authorization("127.0.0.1", False))

    def test_cli_refuses_public_target(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = ps.main(["8.8.8.8", "-p", "53"])
        self.assertEqual(code, 3)
        self.assertIn("Refusing", err.getvalue())


class TestScanning(unittest.TestCase):
    def test_finds_open_port(self):
        srv = LocalServer()
        try:
            res = ps.scan("127.0.0.1", [srv.port])
            self.assertEqual([r["port"] for r in res], [srv.port])
        finally:
            srv.close()

    def test_closed_port_not_reported(self):
        self.assertEqual(ps.scan("127.0.0.1", [free_port()]), [])

    def test_mixed_open_closed_sorted(self):
        a, b = LocalServer(), LocalServer()
        try:
            res = ps.scan("127.0.0.1", [b.port, free_port(), a.port])
            self.assertEqual([r["port"] for r in res], sorted([a.port, b.port]))
        finally:
            a.close(); b.close()

    def test_banner_grab(self):
        srv = LocalServer(b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            res = ps.scan("127.0.0.1", [srv.port], grab_banner=True)
            self.assertIn("OpenSSH", res[0]["banner"])
        finally:
            srv.close()

    def test_banner_off_by_default(self):
        srv = LocalServer()
        try:
            self.assertEqual(ps.scan("127.0.0.1", [srv.port])[0]["banner"], "")
        finally:
            srv.close()

    def test_silent_server_does_not_hang(self):
        srv = LocalServer(banner=b"")
        try:
            res = ps.scan("127.0.0.1", [srv.port], grab_banner=True)
            self.assertEqual(len(res), 1)
        finally:
            srv.close()

    def test_known_service_label_and_risk_note(self):
        self.assertEqual(ps.COMMON_SERVICES[22], "ssh")
        self.assertIn("Telnet", ps.RISKY[23])

    def test_many_ports_fast(self):
        import time
        t = time.time()
        ps.scan("127.0.0.1", list(range(40000, 40300)), timeout=0.3)
        self.assertLess(time.time() - t, 10)


class TestCLI(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ps.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_json_output(self):
        srv = LocalServer()
        try:
            code, out, _ = self.run_cli(["127.0.0.1", "-p", str(srv.port), "--json"])
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["open"][0]["port"], srv.port)
            self.assertEqual(data["scanned"], 1)
        finally:
            srv.close()

    def test_text_output_no_open(self):
        code, out, _ = self.run_cli(["127.0.0.1", "-p", str(free_port())])
        self.assertEqual(code, 0)
        self.assertIn("No open ports", out)

    def test_bad_port_exit_2(self):
        code, _, err = self.run_cli(["127.0.0.1", "-p", "70000"])
        self.assertEqual(code, 2)
        self.assertIn("out of range", err)

    def test_unresolvable_host_exit_2(self):
        code, _, err = self.run_cli(["no-such-host.invalid", "-p", "80"])
        self.assertEqual(code, 2)
        self.assertIn("resolve", err)


if __name__ == "__main__":
    unittest.main()
