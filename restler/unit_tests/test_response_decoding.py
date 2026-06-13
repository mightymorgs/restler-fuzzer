# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

import unittest
from engine.transport_layer.messaging import HttpSock, UTF8


class _ScriptedSocket(object):
    """ Minimal stand-in for a TCP socket that yields a pre-scripted sequence of
    byte chunks from recv(), reproducing how a real server response arrives across
    multiple recv() boundaries. Drives HttpSock._recvResponse deterministically
    without a network. """
    def __init__(self, chunks):
        self._chunks = list(chunks)

    def settimeout(self, _timeout):
        pass

    def recv(self, _bufsize=None):
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def close(self):
        pass


def _make_sock(chunks, ignore_decoding_failures=False):
    # Bypass __init__ (which reads the global Settings() singleton). _recvResponse
    # only touches self._sock and self.ignore_decoding_failures.
    sock = HttpSock.__new__(HttpSock)
    sock._sock = _ScriptedSocket(chunks)
    sock.ignore_decoding_failures = ignore_decoding_failures
    return sock


class ResponseDecodingTest(unittest.TestCase):
    """ Regression tests for _recvResponse response decoding.

    The previous implementation decoded the socket stream to str chunk-by-chunk,
    which (a) aborted the entire fuzzing run with a UnicodeDecodeError on a binary
    (non-UTF-8) response body under the default config, and (b) corrupted multi-byte
    UTF-8 characters split across recv() boundaries even when ignore_decoding_failures
    was set. The fix accumulates the response as bytes and decodes once, after the
    full message is assembled. """

    def test_utf8_json_roundtrip(self):
        """ A normal UTF-8 JSON response decodes byte-identically (no regression). """
        body = b'{"name":"ok","n":1}'
        resp = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body)) + body
        sock = _make_sock([resp])
        out = sock._recvResponse(1, "GET")
        self.assertEqual(out, resp.decode(UTF8))

    def test_binary_body_does_not_abort(self):
        """ A binary (non-UTF-8) body must NOT raise; the run continues. 0xFF/0xFE are
        invalid UTF-8 start bytes -- the old per-chunk decode aborted the run here. """
        body = b"\xff\xfe\x00\x01\x02 binary payload"
        resp = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body)) + body
        sock = _make_sock([resp])
        out = sock._recvResponse(1, "GET")  # must not raise
        self.assertIn("200 OK", out)

    def test_multibyte_split_across_recv_boundary(self):
        """ A multi-byte char (EURO SIGN = e2 82 ac) split across two recv() chunks is
        preserved. The old per-chunk decode corrupted it; byte accumulation fixes it. """
        body = u"price: €5".encode(UTF8)
        resp = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body)) + body
        split = resp.index(b"\xe2\x82\xac") + 1   # split the euro sign mid-character
        sock = _make_sock([resp[:split], resp[split:]])
        out = sock._recvResponse(1, "GET")
        self.assertIn(u"€5", out)

    def test_chunked_transfer_encoding(self):
        """ A chunked response terminates on the 0\\r\\n\\r\\n sentinel and decodes whole. """
        resp = (b"HTTP/1.1 200 OK\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n")
        sock = _make_sock([resp])
        out = sock._recvResponse(1, "GET")
        self.assertIn("hello", out)


if __name__ == "__main__":
    unittest.main()
