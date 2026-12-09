"""Comprehensive unit and integration tests for Elasticsearch 8 & 9+ compatibility
and in-place cluster replacement resilience.
"""

import base64
import datetime
import decimal
import gzip
import http.server
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.abspath('.'))

from cmreslogging.handlers import CMRESBulkError, CMRESHandler, _build_base_urls  # noqa: E402
from cmreslogging.serializers import CMRESSerializer  # noqa: E402


_COMPAT_RE = re.compile(r'compatible-with=(\d+)', re.IGNORECASE)


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass):
        self._client_sockets = set()
        self._sockets_lock = threading.Lock()
        super(ReusableThreadingHTTPServer, self).__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address):
        with self._sockets_lock:
            self._client_sockets.add(request)
        try:
            super(ReusableThreadingHTTPServer, self).process_request_thread(request, client_address)
        finally:
            with self._sockets_lock:
                self._client_sockets.discard(request)

    def close_active_connections(self):
        with self._sockets_lock:
            sockets = list(self._client_sockets)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


class StrictMockESServer(object):
    """Local HTTP(S) mock server enforcing real Elasticsearch 8 / 9 / 10+ protocol rules.

    - Strictly rejects incompatible ``compatible-with=N`` headers with HTTP 400
      ``media_type_header_exception`` just like real Elasticsearch major versions:
        * ES 8 accepts compatible-with in {7, 8} or standard media types
        * ES 9 accepts compatible-with in {8, 9} or standard media types
        * ES 10 accepts compatible-with in {9, 10} or standard media types
    - Requires ``Content-Type`` of ``application/x-ndjson`` or ``application/json``
      (or matching vendor type) on ``/_bulk``, valid gzip when ``Content-Encoding: gzip``,
      and trailing newline on NDJSON bulk payloads.
    - Supports simulating in-place replacement (swapping ES major version or restarting
      on the exact same host:port), abrupt socket drops, and transient 502/503/504 errors.
    """

    def __init__(self, major_version=8, port=0, expected_basic_auth=None, ssl_context=None):
        self.major_version = major_version
        self.expected_basic_auth = expected_basic_auth
        self.ssl_context = ssl_context
        self.requests_received = []
        self.indexed_docs = []
        self.fail_next_statuses = []
        self.drop_next_connections = 0
        self.bulk_item_errors = False
        self.rolling_versions = None
        self._roll_idx = 0
        self._lock = threading.Lock()
        self._server = None
        self._thread = None
        self.port = port

    def _active_major_version(self):
        with self._lock:
            if self.rolling_versions:
                ver = self.rolling_versions[self._roll_idx % len(self.rolling_versions)]
                self._roll_idx += 1
                return ver
            return self.major_version

    def _validate_media_headers(self, headers, major_version, require_content_type=False):
        accept = headers.get('Accept', '')
        content_type = headers.get('Content-Type', '')

        accept_match = _COMPAT_RE.search(accept)
        ct_match = _COMPAT_RE.search(content_type)

        if (accept_match and not ct_match and require_content_type) or (
            ct_match and not accept_match
        ):
            return (
                400,
                'A compatible version is required on both Content-Type and Accept headers',
            )

        allowed_compat = {major_version, major_version - 1}
        for label, match in (('Accept', accept_match), ('Content-Type', ct_match)):
            if match:
                requested = int(match.group(1))
                if requested not in allowed_compat:
                    return (
                        400,
                        '{0} version must be in {1}, but found {2}'.format(
                            label, sorted(allowed_compat), requested
                        ),
                    )

        if require_content_type:
            base_ct = content_type.split(';', 1)[0].strip().lower()
            valid_cts = (
                'application/x-ndjson',
                'application/json',
                'application/vnd.elasticsearch+x-ndjson',
                'application/vnd.elasticsearch+json',
            )
            if base_ct not in valid_cts:
                return 406, 'Content-Type header [{0}] is not supported'.format(content_type)

        return None

    def start(self):
        parent = self

        class RequestHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, format_str, *args):
                pass

            def _should_drop(self):
                with parent._lock:
                    if parent.drop_next_connections > 0:
                        parent.drop_next_connections -= 1
                        return True
                return False

            def _pop_forced_status(self):
                with parent._lock:
                    if parent.fail_next_statuses:
                        return parent.fail_next_statuses.pop(0)
                return None

            def _check_auth(self):
                if parent.expected_basic_auth is None:
                    return True
                user, passwd = parent.expected_basic_auth
                token = base64.b64encode('{0}:{1}'.format(user, passwd).encode('utf-8')).decode('ascii')
                return self.headers.get('Authorization') == 'Basic {0}'.format(token)

            def _write_json(self, status_code, payload, major_version):
                body = json.dumps(payload).encode('utf-8')
                self.send_response(status_code)
                self.send_header('X-Elastic-Product', 'Elasticsearch')
                self.send_header('X-Mock-ES-Major', str(major_version))
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                if self._should_drop():
                    self.close_connection = True
                    return

                major_version = parent._active_major_version()
                forced = self._pop_forced_status()
                if forced is not None:
                    self.send_response(forced)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return

                if not self._check_auth():
                    self.send_response(401)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return

                err = parent._validate_media_headers(self.headers, major_version, require_content_type=False)
                if err is not None:
                    self.send_response(err[0])
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return

                with parent._lock:
                    parent.requests_received.append({
                        'method': 'HEAD',
                        'path': self.path,
                        'headers': dict(self.headers),
                        'major_version': major_version,
                    })

                self.send_response(200)
                self.send_header('X-Elastic-Product', 'Elasticsearch')
                self.send_header('X-Mock-ES-Major', str(major_version))
                self.send_header('Content-Length', '0')
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get('Content-Length', 0))
                raw_body = self.rfile.read(length) if length else b''

                if self._should_drop():
                    self.close_connection = True
                    return

                major_version = parent._active_major_version()
                forced = self._pop_forced_status()
                if forced is not None:
                    self._write_json(forced, {'error': 'forced error', 'status': forced}, major_version)
                    return

                if not self._check_auth():
                    self._write_json(401, {'error': 'unauthorized', 'status': 401}, major_version)
                    return

                err = parent._validate_media_headers(self.headers, major_version, require_content_type=True)
                if err is not None:
                    self._write_json(
                        err[0],
                        {'error': {'type': 'media_type_header_exception', 'reason': err[1]}, 'status': err[0]},
                        major_version,
                    )
                    return

                if self.headers.get('Content-Encoding', '').lower() == 'gzip':
                    body_bytes = gzip.decompress(raw_body)
                else:
                    body_bytes = raw_body

                if not body_bytes.endswith(b'\n'):
                    self._write_json(
                        400,
                        {'error': 'The bulk request must be terminated by a newline [\\n]', 'status': 400},
                        major_version,
                    )
                    return

                lines = body_bytes.decode('utf-8').split('\n')[:-1]
                if len(lines) % 2 != 0:
                    self._write_json(400, {'error': 'Malformed bulk payload', 'status': 400}, major_version)
                    return

                parsed_docs = []
                items = []
                for idx in range(0, len(lines), 2):
                    action = json.loads(lines[idx])
                    source = json.loads(lines[idx + 1])
                    if 'index' not in action or '_type' in action['index']:
                        self._write_json(
                            400,
                            {'error': 'Invalid bulk action or deprecated _type present', 'status': 400},
                            major_version,
                        )
                        return
                    parsed_docs.append({
                        'index': action['index']['_index'],
                        'source': source,
                        'major_version': major_version,
                    })
                    if parent.bulk_item_errors:
                        items.append({
                            'index': {
                                '_index': action['index']['_index'],
                                'status': 400,
                                'error': {'type': 'mapper_parsing_exception', 'reason': 'bad field'},
                            }
                        })
                    else:
                        items.append({
                            'index': {
                                '_index': action['index']['_index'],
                                '_id': str(idx // 2),
                                'status': 201,
                                'result': 'created',
                            }
                        })

                with parent._lock:
                    parent.requests_received.append({
                        'method': 'POST',
                        'path': self.path,
                        'headers': dict(self.headers),
                        'compressed': self.headers.get('Content-Encoding', '').lower() == 'gzip',
                        'major_version': major_version,
                        'doc_count': len(parsed_docs),
                    })
                    parent.indexed_docs.extend(parsed_docs)

                self._write_json(
                    200,
                    {'took': 1, 'errors': bool(parent.bulk_item_errors), 'items': items},
                    major_version,
                )

        self._server = ReusableThreadingHTTPServer(('127.0.0.1', self.port), RequestHandler)
        if self.ssl_context is not None:
            self._server.socket = self.ssl_context.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.close_active_connections()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


class ESCompatibilityTestCase(unittest.TestCase):

    def _make_logger(self, name, handler):
        logger = logging.getLogger(name)
        logger.handlers = []
        logger.propagate = False
        logger.setLevel(logging.DEBUG)
        logger.addHandler(handler)
        return logger

    def test_es8_es9_es10_ping_and_bulk_indexing(self):
        """A single implementation works cleanly against strict ES 8, ES 9, and ES 10 servers."""
        for major_version in (8, 9, 10):
            server = StrictMockESServer(major_version=major_version, expected_basic_auth=('cartel', 'secret')).start()
            handler = CMRESHandler(
                hosts=[{'host': '127.0.0.1', 'port': server.port, 'scheme': 'http'}],
                auth_type=CMRESHandler.AuthType.BASIC_AUTH,
                auth_details=('cartel', 'secret'),
                es_index_name='cartel',
                es_additional_fields={'cluster_name': 'prod', 'worker_id': 'w1'},
                buffer_size=10,
                flush_frequency_in_sec=60,
                raise_on_indexing_exceptions=True,
            )
            try:
                self.assertTrue(handler.test_es_source())
                logger = self._make_logger('test_es_{0}'.format(major_version), handler)
                logger.info('hello es %s', major_version, extra={'env': 'test'})
                handler.flush()

                self.assertEqual(len(server.indexed_docs), 1)
                doc = server.indexed_docs[0]
                self.assertEqual(doc['major_version'], major_version)
                self.assertTrue(doc['index'].startswith('cartel-'))
                self.assertEqual(doc['source']['msg'], 'hello es %s')
                self.assertEqual(doc['source']['args'], [str(major_version)])
                self.assertEqual(doc['source']['env'], 'test')
                self.assertEqual(doc['source']['cluster_name'], 'prod')
                self.assertIn('timestamp', doc['source'])

                # Verify standard version-agnostic media headers and gzip compression
                bulk_req = [r for r in server.requests_received if r['method'] == 'POST'][0]
                self.assertTrue(bulk_req['compressed'])
                headers_lower = {k.lower(): v for k, v in bulk_req['headers'].items()}
                self.assertEqual(headers_lower['content-type'], 'application/x-ndjson')
                self.assertEqual(headers_lower['accept'], 'application/json')
                self.assertNotIn('compatible-with', headers_lower['content-type'])
                self.assertNotIn('compatible-with', headers_lower['accept'])
            finally:
                handler.close()
                server.stop()

    def test_in_place_cluster_replacement_es8_to_es9_to_es10(self):
        """A single long-lived CMRESHandler survives in-place ES 8 -> ES 9 -> ES 10 replacement
        on the exact same host:port without restarting or losing logs.
        """
        server_v8 = StrictMockESServer(major_version=8, expected_basic_auth=('cartel', 'pw')).start()
        port = server_v8.port
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': port, 'scheme': 'http'}],
            auth_type=CMRESHandler.AuthType.BASIC_AUTH,
            auth_details=('cartel', 'pw'),
            es_index_name='hector',
            buffer_size=100,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        server_v9 = None
        server_v10 = None
        try:
            logger = self._make_logger('test_inplace_swap', handler)

            # Phase 1: Running against ES 8 (establishes pooled keep-alive connection)
            self.assertTrue(handler.test_es_source())
            logger.info('before replacement on es8')
            handler.flush()
            self.assertEqual(len(server_v8.indexed_docs), 1)
            self.assertEqual(server_v8.indexed_docs[0]['major_version'], 8)
            gen_on_v8 = handler._session_generation

            # Phase 2: Replace ES 8 cluster in-place with ES 9 on the exact same port
            server_v8.stop()
            server_v9 = StrictMockESServer(major_version=9, port=port, expected_basic_auth=('cartel', 'pw')).start()

            # Same handler instance flushes seamlessly to ES 9 (stale socket dropped & retried if needed)
            logger.info('after replacement on es9')
            handler.flush()
            self.assertTrue(handler.test_es_source())
            self.assertEqual(len(server_v9.indexed_docs), 1)
            self.assertEqual(server_v9.indexed_docs[0]['major_version'], 9)
            self.assertEqual(server_v9.indexed_docs[0]['source']['msg'], 'after replacement on es9')
            self.assertGreaterEqual(handler._session_generation, gen_on_v8)

            # Phase 3: Replace ES 9 cluster in-place with ES 10 on the exact same port
            server_v9.stop()
            server_v9 = None
            server_v10 = StrictMockESServer(major_version=10, port=port, expected_basic_auth=('cartel', 'pw')).start()

            logger.info('after replacement on es10')
            handler.flush()
            self.assertTrue(handler.test_es_source())
            self.assertEqual(len(server_v10.indexed_docs), 1)
            self.assertEqual(server_v10.indexed_docs[0]['major_version'], 10)
            self.assertEqual(server_v10.indexed_docs[0]['source']['msg'], 'after replacement on es10')
        finally:
            handler.close()
            server_v8.stop()
            if server_v9 is not None:
                server_v9.stop()
            if server_v10 is not None:
                server_v10.stop()

    def test_recovers_from_abrupt_socket_drop_and_transient_503_during_cutover(self):
        """Stale keep-alive disconnect and transient 502/503/504 trigger pool reset and retry."""
        server = StrictMockESServer(major_version=9).start()
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            use_ssl=False,
            buffer_size=100,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        try:
            logger = self._make_logger('test_cutover_recovery', handler)

            # Warm the keep-alive session
            logger.info('warmup')
            handler.flush()
            self.assertEqual(len(server.indexed_docs), 1)
            gen_before = handler._session_generation

            # Simulate abrupt socket drop on next request (e.g. old cluster closed keep-alive)
            server.drop_next_connections = 1
            logger.info('after socket drop')
            handler.flush()
            self.assertEqual(len(server.indexed_docs), 2)
            self.assertEqual(server.indexed_docs[1]['source']['msg'], 'after socket drop')
            self.assertGreater(handler._session_generation, gen_before)

            # Simulate transient 503 during NLB target swap
            gen_before_503 = handler._session_generation
            server.fail_next_statuses = [503]
            logger.info('after transient 503')
            handler.flush()
            self.assertEqual(len(server.indexed_docs), 3)
            self.assertEqual(server.indexed_docs[2]['source']['msg'], 'after transient 503')
            self.assertGreater(handler._session_generation, gen_before_503)
        finally:
            handler.close()
            server.stop()

    def test_rolling_mixed_es8_and_es9_cluster(self):
        """A rolling upgrade serving both ES 8 and ES 9 nodes behind one endpoint works seamlessly."""
        server = StrictMockESServer(major_version=8).start()
        server.rolling_versions = [8, 9, 8, 9, 10]
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port, 'scheme': 'http'}],
            buffer_size=1,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        try:
            logger = self._make_logger('test_rolling', handler)
            for idx in range(5):
                logger.info('rolling msg %d', idx)
            self.assertEqual([d['major_version'] for d in server.indexed_docs], [8, 9, 8, 9, 10])
        finally:
            handler.close()
            server.stop()

    def test_multi_host_failover(self):
        """When the first host is unreachable, requests fail over to the healthy second host."""
        # Find an unused closed port for host 1
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(('127.0.0.1', 0))
        dead_port = sock.getsockname()[1]
        sock.close()

        live_server = StrictMockESServer(major_version=9).start()
        handler = CMRESHandler(
            hosts=[
                {'host': '127.0.0.1', 'port': dead_port, 'scheme': 'http'},
                {'host': '127.0.0.1', 'port': live_server.port, 'scheme': 'http'},
            ],
            buffer_size=10,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
            timeout=2,
        )
        try:
            self.assertTrue(handler.test_es_source())
            logger = self._make_logger('test_failover', handler)
            logger.info('failover message')
            handler.flush()
            self.assertEqual(len(live_server.indexed_docs), 1)
            self.assertEqual(live_server.indexed_docs[0]['source']['msg'], 'failover message')
        finally:
            handler.close()
            live_server.stop()

    def test_https_with_verify_ssl_false_and_in_place_replacement(self):
        """Matches hector/goldenmoth/chow production setup: HTTPS + verify_ssl=False + BASIC_AUTH."""
        if not shutil.which('openssl'):
            self.skipTest('openssl binary not available to generate ephemeral test certificate')

        tmpdir = tempfile.mkdtemp(prefix='cmres_tls_')
        cert_file = os.path.join(tmpdir, 'cert.pem')
        key_file = os.path.join(tmpdir, 'key.pem')
        try:
            subprocess.check_call(
                [
                    'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key_file, '-out', cert_file,
                    '-days', '1', '-subj', '/CN=127.0.0.1',
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

            server_v8 = StrictMockESServer(
                major_version=8, expected_basic_auth=('cartel', 'pw'), ssl_context=ssl_ctx
            ).start()
            port = server_v8.port
            hosts = [{'host': '127.0.0.1', 'port': port, 'scheme': 'https'}]
            handler = CMRESHandler(
                hosts=hosts,
                use_ssl=True,
                verify_ssl=False,
                auth_type=CMRESHandler.AuthType.BASIC_AUTH,
                auth_details=('cartel', 'pw'),
                es_index_name='cartel',
                buffer_size=100,
                flush_frequency_in_sec=60,
                raise_on_indexing_exceptions=True,
            )
            server_v9 = None
            try:
                logger = self._make_logger('test_https_swap', handler)
                self.assertTrue(handler.test_es_source())
                logger.info('https es8 log')
                handler.flush()
                self.assertEqual(len(server_v8.indexed_docs), 1)

                # In-place HTTPS replacement from ES 8 to ES 9
                server_v8.stop()
                server_v9 = StrictMockESServer(
                    major_version=9, port=port, expected_basic_auth=('cartel', 'pw'), ssl_context=ssl_ctx
                ).start()
                logger.info('https es9 log')
                handler.flush()
                self.assertTrue(handler.test_es_source())
                self.assertEqual(len(server_v9.indexed_docs), 1)
                self.assertEqual(server_v9.indexed_docs[0]['source']['msg'], 'https es9 log')
            finally:
                handler.close()
                server_v8.stop()
                if server_v9 is not None:
                    server_v9.stop()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_hosts_preserved_for_goldenmoth_and_url_normalization(self):
        """self.hosts must remain unmutated (goldenmoth reads host['host']) while URLs honor scheme/use_ssl."""
        hosts = [{'host': 'logging-production.lphff.io', 'port': 9200}]
        handler = CMRESHandler(hosts=hosts, use_ssl=True, verify_ssl=False)
        try:
            self.assertIs(handler.hosts, hosts)
            self.assertEqual(handler.hosts, [{'host': 'logging-production.lphff.io', 'port': 9200}])
            self.assertEqual([h['host'] for h in handler.hosts], ['logging-production.lphff.io'])
            self.assertEqual(handler._base_urls, ['https://logging-production.lphff.io:9200'])
        finally:
            handler.close()

        self.assertEqual(
            _build_base_urls([{'host': 'es.local', 'port': 9200, 'scheme': 'https', 'url_prefix': '/es/'}], False),
            ['https://es.local:9200/es'],
        )
        self.assertEqual(
            _build_base_urls([{'host': 'es.local', 'port': 9200}], False),
            ['http://es.local:9200'],
        )
        self.assertEqual(
            _build_base_urls('https://es.local:9200/', False),
            ['https://es.local:9200'],
        )
        self.assertEqual(
            _build_base_urls(['es.local:9200'], True),
            ['https://es.local:9200'],
        )
        self.assertEqual(
            _build_base_urls({'host': '::1', 'port': 9200}, False),
            ['http://[::1]:9200'],
        )
        with self.assertRaises(ValueError):
            _build_base_urls([], False)

    def test_basic_auth_reuses_session_and_rejects_wrong_credentials(self):
        """BASIC_AUTH reuses its pooled session across flushes (fixing previous client leak)."""
        server = StrictMockESServer(major_version=9, expected_basic_auth=('u', 'p')).start()
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            auth_type=CMRESHandler.AuthType.BASIC_AUTH,
            auth_details=('u', 'p'),
            use_ssl=False,
            buffer_size=10,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        bad_handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            auth_type=CMRESHandler.AuthType.BASIC_AUTH,
            auth_details=('u', 'wrong'),
            use_ssl=False,
            buffer_size=10,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        try:
            logger = self._make_logger('test_session_reuse', handler)
            logger.info('msg 1')
            handler.flush()
            first_handle = handler._session_handle
            self.assertIsNotNone(first_handle)

            logger.info('msg 2')
            handler.flush()
            self.assertIs(handler._session_handle, first_handle)

            # Wrong credentials fail ping and raise on flush when raise_on_indexing_exceptions=True
            self.assertFalse(bad_handler.test_es_source())
            bad_logger = self._make_logger('test_bad_auth', bad_handler)
            bad_logger.info('should fail')
            with self.assertRaises(CMRESBulkError) as ctx:
                bad_handler.flush()
            self.assertEqual(ctx.exception.status_code, 401)
        finally:
            handler.close()
            bad_handler.close()
            server.stop()

    def test_auth_modes_kerberos_aws_and_invalid(self):
        """Verify KERBEROS_AUTH, AWS_SIGNED_AUTH, and unsupported auth_type handling."""
        # Unsupported auth_type
        bad = CMRESHandler(hosts=[{'host': '127.0.0.1', 'port': 9200}], auth_type='invalid')
        try:
            with self.assertRaises(ValueError):
                bad.test_es_source()
        finally:
            bad.close()

        # Kerberos unavailable vs available
        with mock.patch('cmreslogging.handlers.CMR_KERBEROS_SUPPORTED', False):
            h = CMRESHandler(hosts=[{'host': '127.0.0.1', 'port': 9200}], auth_type=CMRESHandler.AuthType.KERBEROS_AUTH)
            try:
                with self.assertRaises(EnvironmentError):
                    h._get_auth()
            finally:
                h.close()

        fake_krb = mock.MagicMock(side_effect=[object(), object()])
        with mock.patch('cmreslogging.handlers.CMR_KERBEROS_SUPPORTED', True), \
             mock.patch('cmreslogging.handlers.HTTPKerberosAuth', fake_krb, create=True), \
             mock.patch('cmreslogging.handlers.DISABLED', 'DISABLED', create=True):
            h = CMRESHandler(hosts=[{'host': '127.0.0.1', 'port': 9200}], auth_type=CMRESHandler.AuthType.KERBEROS_AUTH)
            try:
                a1 = h._get_auth()
                a2 = h._get_auth()
                self.assertIsNot(a1, a2)
                self.assertEqual(fake_krb.call_count, 2)
            finally:
                h.close()

        # AWS4Auth unavailable vs available
        with mock.patch('cmreslogging.handlers.AWS4AUTH_SUPPORTED', False):
            h = CMRESHandler(
                hosts=[{'host': '127.0.0.1', 'port': 9200}],
                auth_type=CMRESHandler.AuthType.AWS_SIGNED_AUTH,
            )
            try:
                with self.assertRaises(EnvironmentError):
                    h._get_auth()
            finally:
                h.close()

        fake_aws = mock.MagicMock(return_value=object())
        with mock.patch('cmreslogging.handlers.AWS4AUTH_SUPPORTED', True), \
             mock.patch('cmreslogging.handlers.AWS4Auth', fake_aws, create=True):
            h = CMRESHandler(
                hosts=[{'host': '127.0.0.1', 'port': 9200}],
                auth_type=CMRESHandler.AuthType.AWS_SIGNED_AUTH,
                aws_access_key='ak',
                aws_secret_key='sk',
                aws_region='us-east-1',
            )
            try:
                a1 = h._get_auth()
                a2 = h._get_auth()
                self.assertIs(a1, a2)
                fake_aws.assert_called_once_with('ak', 'sk', 'us-east-1', 'es')
            finally:
                h.close()

    def test_bulk_item_errors_and_raise_on_indexing_exceptions(self):
        """HTTP 200 with errors=True raises CMRESBulkError only when raise_on_indexing_exceptions=True."""
        server = StrictMockESServer(major_version=9).start()
        server.bulk_item_errors = True

        raising_handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            buffer_size=10,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
        )
        silent_handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            buffer_size=10,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=False,
        )
        try:
            l1 = self._make_logger('test_bulk_err_raise', raising_handler)
            l1.info('bad doc')
            with self.assertRaises(CMRESBulkError) as ctx:
                raising_handler.flush()
            self.assertEqual(len(ctx.exception.errors), 1)

            l2 = self._make_logger('test_bulk_err_silent', silent_handler)
            l2.info('bad doc swallowed')
            silent_handler.flush()  # must not raise
        finally:
            raising_handler.close()
            silent_handler.close()
            server.stop()

    def test_bulk_chunking_and_uncompressed_mode(self):
        """Large buffers are split into multiple /_bulk requests bounded by _max_chunk_bytes."""
        server = StrictMockESServer(major_version=9).start()
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            buffer_size=100,
            flush_frequency_in_sec=60,
            raise_on_indexing_exceptions=True,
            http_compress=False,
        )
        handler._max_chunk_bytes = 500
        try:
            logger = self._make_logger('test_chunking', handler)
            for idx in range(10):
                logger.info('payload-%d-%s', idx, 'x' * 120)
            handler.flush()

            self.assertEqual(len(server.indexed_docs), 10)
            post_reqs = [r for r in server.requests_received if r['method'] == 'POST']
            self.assertGreater(len(post_reqs), 1)
            self.assertTrue(all(not r['compressed'] for r in post_reqs))
        finally:
            handler.close()
            server.stop()

    def test_concurrent_emit_and_flush_during_in_place_replacement(self):
        """Multiple threads emitting and flushing concurrently survive an in-place ES 8 -> ES 9 swap."""
        server = StrictMockESServer(major_version=8).start()
        handler = CMRESHandler(
            hosts=[{'host': '127.0.0.1', 'port': server.port}],
            buffer_size=5,
            flush_frequency_in_sec=0.05,
            raise_on_indexing_exceptions=True,
        )
        errors = []
        try:
            logger = self._make_logger('test_concurrent', handler)

            def worker(tid):
                try:
                    for i in range(25):
                        logger.info('thread %d msg %d', tid, i)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            # Flip backend server major version mid-flight and inject a transient socket drop
            server.major_version = 9
            server.drop_next_connections = 1
            for t in threads:
                t.join(timeout=10)
            handler.flush()

            self.assertEqual(errors, [])
            self.assertEqual(len(server.indexed_docs), 100)
        finally:
            handler.close()
            server.stop()

    def test_serializer_standalone_types(self):
        """CMRESSerializer handles dates, datetimes, UUIDs, Decimals, exc_info, and custom objects."""
        serializer = CMRESSerializer()
        sample_uuid = uuid.uuid4()
        sample_dt = datetime.datetime(2026, 12, 9, 14, 30, 0, tzinfo=datetime.timezone.utc)
        sample_date = datetime.date(2026, 12, 9)

        class CustomObj(object):
            def __str__(self):
                return 'custom-repr'

        payload = {
            'dt': sample_dt,
            'date': sample_date,
            'uuid': sample_uuid,
            'dec': decimal.Decimal('12.5'),
            'obj': CustomObj(),
        }
        dumped = serializer.dumps(payload)
        loaded = serializer.loads(dumped)
        self.assertEqual(loaded['dt'], sample_dt.isoformat())
        self.assertEqual(loaded['date'], sample_date.isoformat())
        self.assertEqual(loaded['uuid'], str(sample_uuid))
        self.assertEqual(loaded['dec'], 12.5)
        self.assertEqual(loaded['obj'], 'custom-repr')
        self.assertIsNone(serializer.loads(b''))


if __name__ == '__main__':
    unittest.main()
