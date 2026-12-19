"""Exercise the unmodified u-sb image with only the checkout mounted."""
import hashlib
import http.client
import itertools
import json
import os
import subprocess
import time
import unittest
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

    def request(self, path, expected, body=None, cookie=None):
        headers = {"Accept": "application/json", "User-Agent": "Browser",
                   "Accept-Language": "en", "Accept-Encoding": "identity"}
        if cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            data = response.read()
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
