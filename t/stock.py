"""Exercise the unmodified u-sb image with only the checkout mounted."""
import hashlib
import http.client
import itertools
import json
import os
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "ghcr.io/u-sb/nginx:1.31.11"


def container(*args):
    return subprocess.check_output([os.getenv("RUNTIME", "docker"), *args], text=True).strip()


def solution(challenge):
    _, _, bits, rid, _ = challenge.split(".")
    for i in itertools.count():
        nonce = f"{i:08x}"
        digest = hashlib.sha256((rid + nonce).encode()).digest()
        if int.from_bytes(digest, "big") >> (256 - int(bits)) == 0:
            return json.dumps(dict(challenge=challenge, nonce=nonce, ms=1))


class Stock(unittest.TestCase):
    @contextmanager
    def server(self, bundle, **env):
        options = ["-e", "POW_SECRET=only-a-test-secret-at-least-32-bytes",
                   "-e", "POW_DIFFICULTY_BITS=8", "-e", f"POW_TEST_BUNDLE={int(bundle)}"]
        for key, value in env.items():
            options.extend(["-e", f"POW_{key}={value}"])
        cid = container("run", "-d", "-v", f"{ROOT}:/w:ro", "-p", "127.0.0.1::8080",
                        *options, "--entrypoint", "nginx", IMAGE,
                        "-g", "daemon off;", "-c", "/w/t/nginx-stock.conf")
        try:
            self.port = int(container("port", cid, "8080/tcp").split(":")[-1])
            for _ in range(50):
                try:
                    _, _, body = self.request("/__pow/status", 200)
                    self.assertIn("nonce", json.loads(body)["zones"])
                    break
                except (OSError, http.client.RemoteDisconnected):
                    time.sleep(0.1)
            else:
                self.fail("nginx failed to start")
            yield
        except Exception:
            print(container("logs", cid))
            raise
        finally:
            container("rm", "-f", cid)

    def request(self, path, expected, body=None, cookie=None, extra=None):
        headers = {"Accept": "application/json", "User-Agent": "Browser",
                   "Accept-Language": "en", "Accept-Encoding": "identity"}
        headers.update(extra or {})
        if cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            data = response.read()
            if expected is not None:
                self.assertEqual(response.status, expected, (path, data))
            return response.status, response.headers, data
        finally:
            conn.close()

    def test_cycle(self):
        for bundle in (False, True):
            with self.subTest(bundle=bundle), self.server(bundle):
                _, headers, body = self.request("/", 503)
                ch = json.loads(body)["challenge"]
                self.assertEqual(ch, headers["X-PoW-Challenge"])
                post = solution(ch)
                verify = "/__pow/verify"
                self.request(verify, 400, post + "garbage")
                self.request(verify, 403, '{"challenge":[]}')
                _, headers, _ = self.request(verify, 204, post)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.request("/", 200, cookie=cookie)
                _, _, body = self.request(verify, 403, post)
                self.assertEqual(json.loads(body)["error"], "replay")


    def challenge(self, path="/", cookie=None, extra=None):
        _, headers, data = self.request(path, 503, cookie=cookie, extra=extra)
        self.assertEqual(headers["X-Cerberus-Status"], "CHALLENGE")
        return json.loads(data)["challenge"]

    def approve(self, challenge, extra=None):
        _, headers, _ = self.request("/__pow/verify", 204, solution(challenge), extra=extra)
        self.assertEqual(headers["X-Cerberus-Status"], "PASS")
        self.assertIn("=s2.", headers["Set-Cookie"])
        return headers["Set-Cookie"].split(";")[0]

    def test_budget_and_binding(self):
        for bundle in (False, True):
            with self.subTest(bundle=bundle), self.server(
                bundle, POLICY="cerberus", RATE_LIMIT=200, ACCESS_PER_APPROVAL=3
            ):
                challenge = self.challenge()
                bad = {"Accept-Language": "fr"}
                verify = "/__pow/verify"
                self.request(verify, 403, solution(challenge), extra=bad)
                cookie = self.approve(challenge)
                self.request(verify, 403, solution(challenge))
                self.challenge(cookie=cookie, extra=bad)
                self.challenge(cookie=cookie, extra={"User-Agent": "Different"})
                self.challenge(cookie=cookie.replace(".8.", ".18."))
                with ThreadPoolExecutor(max_workers=12) as pool:
                    replies = list(pool.map(lambda _: self.request("/", None, cookie=cookie), range(20)))
                self.assertEqual(sorted(r[0] for r in replies), [200] * 3 + [503] * 17)
                for status, headers, _ in replies:
                    if status == 200:
                        self.assertEqual(headers["X-Cerberus-Status"], "PASS")
                    else:
                        self.assertIn("Max-Age=0", headers["Set-Cookie"])

    def test_step_up(self):
        for bundle in (False, True):
            with self.subTest(bundle=bundle), self.server(
                bundle, POLICY="cerberus", MAX_PENDING=1, MAX_DIFFICULTY_BITS=12,
                ACCESS_PER_APPROVAL=2, RATE_LIMIT=100
            ):
                low = self.approve(self.challenge())
                for risk in ("9", "10.5", "invalid", "10"):
                    _, headers, _ = self.request("/higher?risk=" + risk, 503, cookie=low)
                    self.assertEqual(headers["X-PoW-Bits"], "10")
                    self.assertNotIn("Set-Cookie", headers)
                self.request("/", 200, cookie=low)
                self.request("/", 200, cookie=low)
                high = self.approve(headers["X-PoW-Challenge"])
                self.request("/higher", 200, cookie=high)
                self.request("/", 200, cookie=high)
                ch = self.challenge("/higher?risk=500")
                self.assertEqual(ch.split(".")[2], "12")
                self.request("/higher", 403, cookie=low)

    def test_block(self):
        # Only this loopback-published test instance trusts the Docker bridge.
        with self.server(False, POLICY="cerberus", MAX_PENDING=1, V4_PREFIX=25,
                         BLOCK_TTL=1, PROXY_MODE="proxy", TRUSTED_PROXIES="0.0.0.0/0"):
            def ip(addr):
                return {"X-Forwarded-For": addr}

            a, b, c = (ip("192.0.2." + n) for n in ("1", "2", "129"))
            cookie = self.approve(self.challenge(extra=a), a)
            ch = self.challenge(cookie=cookie, extra=b)
            _, headers, _ = self.request("/public", 200, extra=a)
            self.assertEqual(headers["X-Cerberus-Status"], "DISABLED")
            for path in ("/", "/public", "/__pow/verify"):
                post = solution(ch) if path == "/__pow/verify" else None
                _, headers, _ = self.request(path, 403, post, extra=a)
                self.assertEqual(headers["X-Cerberus-Status"], "BLOCKED")
            self.request("/", 403, cookie=cookie, extra=a)
            self.request("/public", 403, extra=b)
            self.challenge(extra=c)
            self.challenge(extra=ip("2001:db8::1"))
            self.request("/", 403, extra=ip("2001:db8::2"))
            self.challenge(extra=ip("2001:db8:0:1::2"))
            time.sleep(1.2)
            self.request("/", 200, cookie=cookie, extra=a)

    def test_late_solution(self):
        with self.server(False, POLICY="cerberus", MAX_PENDING=1, BLOCK_TTL=1):
            old = self.challenge()
            self.request("/", 403)
            time.sleep(1.2)
            self.challenge()
            # The pre-block challenge is still valid, but its charge was
            # discarded on blocking. It cannot pay down the new request.
            self.approve(old)
            self.request("/", 403)

    def test_expiry_and_failed_attempts(self):
        with self.server(True, POLICY="cerberus", MAX_PENDING=1, PENDING_TTL=1, APPROVAL_TTL=1):
            cookie = self.approve(self.challenge())
            ch = self.challenge()
            post = solution(ch)
            answer = json.loads(post)
            wrong = next(f"{i:08x}" for i in itertools.count()
                         if hashlib.sha256((ch.split(".")[3] + f"{i:08x}").encode()).digest()[0])
            answer["nonce"] = wrong
            _, headers, body = self.request("/__pow/verify", 403, json.dumps(answer))
            self.assertEqual(json.loads(body)["error"], "wrong_solution")
            self.assertEqual(headers["X-Cerberus-Status"], "FAIL")
            _, _, body = self.request("/__pow/verify", 403, post)
            self.assertEqual(json.loads(body)["error"], "replay")
            time.sleep(1.2)
            self.challenge(cookie=cookie)
            self.request("/", 403)

    def test_drop(self):
        with self.server(True, POLICY="cerberus", MAX_PENDING=1, DROP="on",
                         HEADER_NAME="X-PoW-Status"):
            _, headers, _ = self.request("/", 503)
            self.assertEqual(headers["X-PoW-Status"], "CHALLENGE")
            with self.assertRaises(http.client.RemoteDisconnected):
                self.request("/", None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
