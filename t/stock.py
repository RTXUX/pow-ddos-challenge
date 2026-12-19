"""Exercise the unmodified u-sb image with only the checkout mounted."""
import hashlib
import http.client
import itertools
import json
import os
import subprocess
import tempfile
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
    def server(self, bundle, mapped=False, **settings):
        options = {"difficulty_bits": 8, **settings}
        loader = 'dofile("/w/pow_ddos_challenge.lua")' if bundle else 'require("pow.init")'
        with tempfile.TemporaryDirectory() as tmp:
            mapping = Path(tmp) / "test-map.conf"
            mapping.write_text("""map $uri $pow_required_bits {
                default          20;
                ~^/search        22;
                ~^/api/          23;
                ~^/downloads/    24;
            }""" if mapped else "")
            key = Path(tmp) / "pow.key"
            key.write_bytes(os.urandom(32))
            script = Path(tmp) / "test-options.lua"
            fields = [f"{k} = {json.dumps(v)}" for k, v in options.items()]
            script.write_text(f"""return {loader}, {{
                secret_file = "/tmp/pow.key", {", ".join(fields)},
                profiles = {{
                    api = {{policy = "cerberus", difficulty_bits = 9, access_per_approval = 1,
                           max_pending = 1, rate_limit = 20}},
                    other = {{policy = "cerberus", difficulty_bits = 10, access_per_approval = 3,
                             max_pending = 2, rate_limit = 20}},
                }},
            }}""")
            cid = container("run", "-d", "-v", f"{ROOT}:/w:ro", "-p", "127.0.0.1::8080",
                            "-v", f"{key}:/tmp/pow.key:ro", "-v", f"{script}:/tmp/test-options.lua:ro",
                            "-v", f"{mapping}:/tmp/test-map.conf:ro",
                            "--entrypoint", "nginx", IMAGE, "-g", "daemon off;",
                            "-c", "/w/t/nginx-stock.conf")
            with self.running(cid):
                yield

    @contextmanager
    def running(self, cid):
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

    def test_profiles(self):
        for bundle in (False, True):
            with self.subTest(bundle=bundle), self.server(bundle, rate_limit=1):
                _, _, data = self.request("/", 503)
                self.request("/", 429)
                self.request("/bad/", 500)
                self.request("/__pow/verify?profile=unknown", 400, "{}")
                self.request("/__pow/verify", 204, solution(json.loads(data)["challenge"]))

                def issue(path):
                    _, _, data = self.request(path, 503)
                    return json.loads(data)

                api = issue("/api/profile/a")
                other = issue("/other/")
                self.assertEqual(api["bits"], 9)
                self.assertEqual(other["bits"], 10)
                self.assertEqual(api["verify_url"], "/__pow/verify?profile=api")
                post = solution(api["challenge"])
                self.request(other["verify_url"], 403, post)
                self.request("/__pow/verify", 403, post)
                _, headers, _ = self.request(api["verify_url"], 204, post)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertTrue(cookie.startswith("pow_session-api=s2."))
                _, headers, _ = self.request(other["verify_url"], 204, solution(other["challenge"]))
                second = headers["Set-Cookie"].split(";")[0]
                both = cookie + "; " + second
                self.request("/api/profile/b", 200, cookie=both)
                self.request("/api/profile/a", 503, cookie=both)
                self.request("/api/profile/b", 403)
                self.request("/other/", 503, cookie=cookie.replace("-api=", "-other="))
                self.request("/other/", 200, cookie=both)
                _, _, html = self.request("/other/", 503, extra={"Accept": "text/html"})
                self.assertIn(b'name="pow-verify" content="/__pow/verify?profile=other"', html)
                _, _, data = self.request("/__pow/status?profile=api", 200)
                self.assertEqual(json.loads(data)["counters"]["blocked"], 1)
                _, _, data = self.request("/__pow/status?profile=other", 200)
                self.assertNotIn("blocked", json.loads(data)["counters"])

    def test_required_bits_map(self):
        for mode in ("session", "cerberus"):
            for bundle in (False, True):
                with self.subTest(mode=mode, bundle=bundle), self.server(
                    bundle, mapped=True, policy=mode, rate_limit=100
                ):
                    def mapped_challenge(path, bits, cookie=None):
                        _, headers, data = self.request(path, 503, cookie=cookie)
                        self.assertNotIn("Set-Cookie", headers)
                        self.assertEqual(headers["X-PoW-Bits"], str(bits))
                        self.assertEqual(json.loads(data)["bits"], bits)
                        challenge = headers["X-PoW-Challenge"]
                        self.assertEqual(challenge.split(".")[2], str(bits))
                        return challenge

                    ch = mapped_challenge("/", 20)
                    _, headers, _ = self.request("/__pow/verify", 204, solution(ch))
                    low = headers["Set-Cookie"].split(";")[0]
                    mapped_challenge("/search?q=abc", 22, low)
                    mapped_challenge("/api/item", 23, low)
                    mapped_challenge("/downloads/file", 24, low)
                    self.request("/", 200, cookie=low)

    def test_budget_and_binding(self):
        for bundle in (False, True):
            with self.subTest(bundle=bundle), self.server(
                bundle, policy="cerberus", rate_limit=200, access_per_approval=3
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
                bundle, policy="cerberus", max_pending=1, max_difficulty_bits=12,
                access_per_approval=2, rate_limit=100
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
        with self.server(False, policy="cerberus", max_pending=1, v4_prefix=25,
                         block_ttl=1, proxy_mode="proxy", trusted_proxies="0.0.0.0/0"):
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
        with self.server(False, policy="cerberus", max_pending=1, block_ttl=1):
            old = self.challenge()
            self.request("/", 403)
            time.sleep(1.2)
            self.challenge()
            # The pre-block challenge is still valid, but its charge was
            # discarded on blocking. It cannot pay down the new request.
            self.approve(old)
            self.request("/", 403)

    def test_expiry_and_failed_attempts(self):
        with self.server(True, policy="cerberus", max_pending=1, pending_ttl=1, approval_ttl=1):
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
        with self.server(True, policy="cerberus", max_pending=1, drop="on",
                         header_name="X-PoW-Status"):
            _, headers, _ = self.request("/", 503)
            self.assertEqual(headers["X-PoW-Status"], "CHALLENGE")
            with self.assertRaises(http.client.RemoteDisconnected):
                self.request("/", None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
