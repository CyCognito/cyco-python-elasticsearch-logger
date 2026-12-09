""" Elasticsearch logging handler
"""

import datetime
import gzip
import logging
import socket
from enum import Enum
from threading import Lock, Timer

import requests
from requests.adapters import HTTPAdapter
try:
    import urllib3
except ImportError:
    urllib3 = None

try:
    from requests_kerberos import HTTPKerberosAuth, DISABLED
    CMR_KERBEROS_SUPPORTED = True
except ImportError:
    CMR_KERBEROS_SUPPORTED = False

try:
    from requests_aws4auth import AWS4Auth
    AWS4AUTH_SUPPORTED = True
except ImportError:
    AWS4AUTH_SUPPORTED = False

from .serializers import CMRESSerializer


_RETRYABLE_STATUS_CODES = (502, 503, 504)
_DEFAULT_MAX_CHUNK_BYTES = 5 * 1024 * 1024
_DEFAULT_POOL_MAXSIZE = 2


class _SessionHandle(object):
    """Reference-counted wrapper around a requests.Session for safe pool rotation."""

    def __init__(self, session, generation):
        self.session = session
        self.generation = generation
        self.active_requests = 0
        self.retired = False


def _format_host_dict(host_entry, use_ssl):
    """Build a base URL string from a host dictionary without mutating it."""
    if 'host' not in host_entry or not host_entry['host']:
        raise ValueError("Host dictionary must contain a non-empty 'host' key")

    scheme = host_entry.get('scheme') or ('https' if use_ssl else 'http')
    host = str(host_entry['host']).strip()
    if ':' in host and not host.startswith('['):
        host = '[{0}]'.format(host)

    port = host_entry.get('port')
    netloc = '{0}:{1}'.format(host, port) if port is not None else host
    url = '{0}://{1}'.format(scheme, netloc)

    prefix = (host_entry.get('url_prefix') or host_entry.get('path_prefix') or '').strip('/')
    if prefix:
        url = '{0}/{1}'.format(url, prefix)
    return url


def _format_host_entry(entry, use_ssl):
    """Normalize a single host entry (dict or URL string) to a base URL."""
    if isinstance(entry, dict):
        return _format_host_dict(entry, use_ssl)
    if isinstance(entry, str):
        cleaned = entry.strip().rstrip('/')
        if not cleaned:
            raise ValueError("Host string must not be empty")
        if '://' not in cleaned:
            scheme = 'https' if use_ssl else 'http'
            cleaned = '{0}://{1}'.format(scheme, cleaned)
        return cleaned
    raise ValueError("Unsupported host specification: {0!r}".format(entry))


def _build_base_urls(hosts, use_ssl):
    """Convert a hosts specification to a list of base URLs without mutating hosts."""
    if isinstance(hosts, (str, dict)):
        entries = [hosts]
    else:
        entries = list(hosts)

    if not entries:
        raise ValueError("At least one Elasticsearch host must be provided")

    return [_format_host_entry(entry, use_ssl) for entry in entries]


def _extract_bulk_errors(response_body):
    """Return a list of failed item entries from an Elasticsearch _bulk response."""
    if not isinstance(response_body, dict) or not response_body.get('errors'):
        return []

    failed_items = []
    for item in response_body.get('items', []):
        if not isinstance(item, dict):
            continue
        for action_result in item.values():
            if isinstance(action_result, dict) and (
                'error' in action_result or action_result.get('status', 200) >= 300
            ):
                failed_items.append(item)
                break
    return failed_items


class CMRESBulkError(RuntimeError):
    """Raised when an Elasticsearch _bulk request fails or reports item errors."""

    def __init__(self, message, errors=None, status_code=None):
        super(CMRESBulkError, self).__init__(message)
        self.errors = errors or []
        self.status_code = status_code


class CMRESHandler(logging.Handler):
    """ Elasticsearch log handler

    Allows to log to Elasticsearch in JSON format using standard version-agnostic
    REST endpoints (HEAD / and POST /_bulk), supporting Elasticsearch 8, 9, and
    future major versions as well as in-place cluster replacements.
    """

    class AuthType(Enum):
        """ Authentication types supported

        The handler supports
         - No authentication
         - Basic authentication
         - Kerberos or SSO authentication (on windows and linux)
         - AWS signed authentication
        """
        NO_AUTH = 0
        BASIC_AUTH = 1
        KERBEROS_AUTH = 2
        AWS_SIGNED_AUTH = 3

    class IndexNameFrequency(Enum):
        """ Index type supported
        the handler supports
        - Daily indices
        - Weekly indices
        - Monthly indices
        - Year indices
        """
        DAILY = 0
        WEEKLY = 1
        MONTHLY = 2
        YEARLY = 3

    # Defaults for the class
    __DEFAULT_ELASTICSEARCH_HOST = [{'host': 'localhost', 'port': 9200}]
    __DEFAULT_AUTH_USER = ''
    __DEFAULT_AUTH_PASSWD = ''
    __DEFAULT_AWS_ACCESS_KEY = ''
    __DEFAULT_AWS_SECRET_KEY = ''
    __DEFAULT_AWS_REGION = ''
    __DEFAULT_USE_SSL = False
    __DEFAULT_VERIFY_SSL = True
    __DEFAULT_AUTH_TYPE = AuthType.NO_AUTH
    __DEFAULT_INDEX_FREQUENCY = IndexNameFrequency.DAILY
    __DEFAULT_BUFFER_SIZE = 1000
    __DEFAULT_FLUSH_FREQ_INSEC = 1
    __DEFAULT_ADDITIONAL_FIELDS = {}
    __DEFAULT_ES_INDEX_NAME = 'python_logger'
    __DEFAULT_ES_DOC_TYPE = 'python_log'
    __DEFAULT_RAISE_ON_EXCEPTION = False
    __DEFAULT_TIMESTAMP_FIELD_NAME = "timestamp"
    __DEFAULT_TIMEOUT = 10
    __DEFAULT_HTTP_COMPRESS = True

    __LOGGING_FILTER_FIELDS = ['msecs',
                               'relativeCreated',
                               'levelno',
                               'created']

    @staticmethod
    def _get_daily_index_name(es_index_name):
        """ Returns elasticsearch index name
        :param: es_index_name the prefix to be used in the index
        :return: A string containing the elasticsearch index name including the date.
        """
        return "{0!s}-{1!s}".format(es_index_name, datetime.datetime.now().strftime('%Y.%m.%d'))

    @staticmethod
    def _get_weekly_index_name(es_index_name):
        """ Return elasticsearch index name
        :param: es_index_name the prefix to be used in the index
        :return: A string containing the elasticsearch index name including the week start date
        """
        current_date = datetime.datetime.now()
        start_of_the_week = current_date - datetime.timedelta(days=current_date.weekday())
        return "{0!s}-{1!s}".format(es_index_name, start_of_the_week.strftime('%Y.%m.%d'))

    @staticmethod
    def _get_monthly_index_name(es_index_name):
        """ Return elasticsearch index name
        :param: es_index_name the prefix to be used in the index
        :return: A string containing the elasticsearch index name including the month
        """
        return "{0!s}-{1!s}".format(es_index_name, datetime.datetime.now().strftime('%Y.%m'))

    @staticmethod
    def _get_yearly_index_name(es_index_name):
        """ Return elasticsearch index name
        :param: es_index_name the prefix to be used in the index
        :return: A string containing the elasticsearch index name including the year
        """
        return "{0!s}-{1!s}".format(es_index_name, datetime.datetime.now().strftime('%Y'))

    _INDEX_FREQUENCY_FUNCION_DICT = {
        IndexNameFrequency.DAILY: _get_daily_index_name,
        IndexNameFrequency.WEEKLY: _get_weekly_index_name,
        IndexNameFrequency.MONTHLY: _get_monthly_index_name,
        IndexNameFrequency.YEARLY: _get_yearly_index_name
    }

    def __init__(self,
                 hosts=__DEFAULT_ELASTICSEARCH_HOST,
                 auth_details=(__DEFAULT_AUTH_USER, __DEFAULT_AUTH_PASSWD),
                 aws_access_key=__DEFAULT_AWS_ACCESS_KEY,
                 aws_secret_key=__DEFAULT_AWS_SECRET_KEY,
                 aws_region=__DEFAULT_AWS_REGION,
                 auth_type=__DEFAULT_AUTH_TYPE,
                 use_ssl=__DEFAULT_USE_SSL,
                 verify_ssl=__DEFAULT_VERIFY_SSL,
                 buffer_size=__DEFAULT_BUFFER_SIZE,
                 flush_frequency_in_sec=__DEFAULT_FLUSH_FREQ_INSEC,
                 es_index_name=__DEFAULT_ES_INDEX_NAME,
                 index_name_frequency=__DEFAULT_INDEX_FREQUENCY,
                 es_doc_type=__DEFAULT_ES_DOC_TYPE,
                 es_additional_fields=__DEFAULT_ADDITIONAL_FIELDS,
                 raise_on_indexing_exceptions=__DEFAULT_RAISE_ON_EXCEPTION,
                 default_timestamp_field_name=__DEFAULT_TIMESTAMP_FIELD_NAME,
                 timeout=__DEFAULT_TIMEOUT,
                 http_compress=__DEFAULT_HTTP_COMPRESS):
        """ Handler constructor

        :param hosts: The list of hosts that Elasticsearch requests will connect to. The list can be provided
                    in the format ``[{'host':'host1','port':9200}, {'host':'host2','port':9200}]`` (with optional
                    ``scheme`` and ``url_prefix``) or as URL strings to support failover.
        :param auth_details: When ``CMRESHandler.AuthType.BASIC_AUTH`` is used this argument must contain
                    a tuple of strings with the user and password, for example ``('User', 'Password')``
        :param aws_access_key: When ``CMRESHandler.AuthType.AWS_SIGNED_AUTH`` is used this argument must contain
                    the AWS key id of the AWS IAM user
        :param aws_secret_key: When ``CMRESHandler.AuthType.AWS_SIGNED_AUTH`` is used this argument must contain
                    the AWS secret key of the AWS IAM user
        :param aws_region: When ``CMRESHandler.AuthType.AWS_SIGNED_AUTH`` is used this argument must contain
                    the AWS region of the AWS Elasticsearch servers, for example ``'us-east-1'``
        :param auth_type: The authentication type to be used in the connection ``CMRESHandler.AuthType``
                    Currently, NO_AUTH, BASIC_AUTH, KERBEROS_AUTH, AWS_SIGNED_AUTH are supported
        :param use_ssl: A boolean that defines if communications should use HTTPS when host dicts omit ``scheme``
        :param verify_ssl: A boolean that defines if SSL certificates are validated
        :param buffer_size: An int; once this size is reached on the internal buffer, results are flushed to ES
        :param flush_frequency_in_sec: A float representing how often the buffer will be flushed even
                    if buffer_size has not been reached yet
        :param es_index_name: A string prefix of the Elasticsearch index that will be created
        :param index_name_frequency: Date postfix granularity (DAILY, WEEKLY, MONTHLY, YEARLY)
        :param es_doc_type: Legacy parameter kept for backward compatibility (unused on ES 8+)
        :param es_additional_fields: A dictionary with additional fields added to every log record
        :param raise_on_indexing_exceptions: A boolean; if True, indexing/transport exceptions are raised
        :param default_timestamp_field_name: Name of the UTC timestamp field added to each log record
        :param timeout: HTTP request timeout in seconds
        :param http_compress: Whether to gzip-compress bulk request payloads
        """
        logging.Handler.__init__(self)

        self.hosts = hosts
        self.auth_details = auth_details
        self.aws_access_key = aws_access_key
        self.aws_secret_key = aws_secret_key
        self.aws_region = aws_region
        self.auth_type = auth_type
        self.use_ssl = use_ssl
        self.verify_certs = verify_ssl
        if not self.verify_certs and urllib3 is not None:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.buffer_size = buffer_size
        self.flush_frequency_in_sec = flush_frequency_in_sec
        self.es_index_name = es_index_name
        self.index_name_frequency = index_name_frequency
        self.es_doc_type = es_doc_type
        self.es_additional_fields = es_additional_fields.copy()
        try:
            self.es_additional_fields.update({'host': socket.gethostname(),
                                              'host_ip': socket.gethostbyname(socket.gethostname())})
        except Exception:
            pass
        self.raise_on_indexing_exceptions = raise_on_indexing_exceptions
        self.default_timestamp_field_name = default_timestamp_field_name
        self.timeout = timeout
        self.http_compress = http_compress
        self._max_chunk_bytes = _DEFAULT_MAX_CHUNK_BYTES

        self._base_urls = _build_base_urls(hosts, use_ssl)
        self._host_index = 0
        self._session_lock = Lock()
        self._session_handle = None
        self._session_generation = 0
        self._aws_auth = None
        self._client = None

        self._buffer = []
        self._buffer_lock = Lock()
        self._timer = None
        self._index_name_func = CMRESHandler._INDEX_FREQUENCY_FUNCION_DICT[self.index_name_frequency]
        self.serializer = CMRESSerializer()

    def _create_session(self):
        session = requests.Session()
        pool_connections = max(len(self._base_urls), _DEFAULT_POOL_MAXSIZE)
        adapter = HTTPAdapter(pool_connections=pool_connections, pool_maxsize=_DEFAULT_POOL_MAXSIZE)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        return session

    def _acquire_session(self):
        with self._session_lock:
            if self._session_handle is None:
                self._session_handle = _SessionHandle(self._create_session(), self._session_generation)
            handle = self._session_handle
            handle.active_requests += 1
            return handle

    def _release_session(self, handle):
        session_to_close = None
        with self._session_lock:
            handle.active_requests -= 1
            if handle.retired and handle.active_requests <= 0:
                session_to_close = handle.session
        if session_to_close is not None:
            session_to_close.close()

    def _retire_session(self, expected_generation=None):
        """Retire the current session so the next request opens fresh connections and DNS lookups."""
        session_to_close = None
        with self._session_lock:
            handle = self._session_handle
            if handle is not None and (expected_generation is None or handle.generation == expected_generation):
                handle.retired = True
                self._session_handle = None
                self._session_generation += 1
                if handle.active_requests <= 0:
                    session_to_close = handle.session
        if session_to_close is not None:
            session_to_close.close()

    def _get_auth(self):
        if self.auth_type == CMRESHandler.AuthType.NO_AUTH:
            return None

        if self.auth_type == CMRESHandler.AuthType.BASIC_AUTH:
            if isinstance(self.auth_details, (list, tuple)):
                return tuple(self.auth_details)
            return self.auth_details

        if self.auth_type == CMRESHandler.AuthType.KERBEROS_AUTH:
            if not CMR_KERBEROS_SUPPORTED:
                raise EnvironmentError('Kerberos module not available. Please install "requests-kerberos"')
            # Create a fresh Kerberos auth object per request so tokens stay up to date
            return HTTPKerberosAuth(mutual_authentication=DISABLED)

        if self.auth_type == CMRESHandler.AuthType.AWS_SIGNED_AUTH:
            if not AWS4AUTH_SUPPORTED:
                raise EnvironmentError('AWS4Auth not available. Please install "requests-aws4auth"')
            if self._aws_auth is None:
                self._aws_auth = AWS4Auth(self.aws_access_key, self.aws_secret_key, self.aws_region, 'es')
            return self._aws_auth

        raise ValueError("Authentication method not supported")

    def _send_request(self, method, path, headers, data=None):
        """Send an HTTP request across configured hosts with stale-pool recovery.

        On connection errors, timeouts, or transient gateway errors (502/503/504)
        such as during an in-place ES cluster replacement, the current session pool
        is immediately retired so the retry establishes a fresh TCP/TLS connection
        and DNS resolution.
        """
        num_hosts = len(self._base_urls)
        total_attempts = max(num_hosts + 1, 2)
        last_exception = None
        last_response = None

        with self._session_lock:
            start_index = self._host_index

        for attempt in range(total_attempts):
            auth = self._get_auth()
            host_idx = (start_index + attempt) % num_hosts
            url = '{0}{1}'.format(self._base_urls[host_idx], path)
            handle = self._acquire_session()
            try:
                response = handle.session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    data=data,
                    auth=auth,
                    verify=self.verify_certs,
                    timeout=self.timeout,
                )
            except (
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout,
                requests.exceptions.ChunkedEncodingError,
            ) as exc:
                last_exception = exc
                self._retire_session(expected_generation=handle.generation)
                continue
            finally:
                self._release_session(handle)

            if response.status_code in _RETRYABLE_STATUS_CODES:
                if last_response is not None:
                    last_response.close()
                last_response = response
                self._retire_session(expected_generation=handle.generation)
                continue

            if last_response is not None:
                last_response.close()
            with self._session_lock:
                self._host_index = host_idx
            return response

        if last_response is not None:
            return last_response
        raise last_exception

    def _schedule_flush_locked(self):
        if self._timer is None:
            self._timer = Timer(self.flush_frequency_in_sec, self.flush)
            self._timer.daemon = True
            self._timer.start()

    def __schedule_flush(self):
        with self._buffer_lock:
            self._schedule_flush_locked()

    def test_es_source(self):
        """ Returns True if the handler can ping the Elasticsearch servers

        Can be used to confirm the setup of a handler has been properly done and confirm
        that things like the authentication is working properly

        :return: A boolean, True if the connection against Elasticsearch host was successful
        """
        # Validate auth configuration up front so misconfigurations raise immediately
        self._get_auth()
        try:
            response = self._send_request(
                method='HEAD',
                path='/',
                headers={'Accept': 'application/json'},
            )
            return 200 <= response.status_code < 300
        except requests.exceptions.RequestException:
            return False

    @staticmethod
    def __get_es_datetime_str(timestamp):
        """ Returns elasticsearch utc formatted time for an epoch timestamp

        :param timestamp: epoch, including milliseconds
        :return: A string valid for elasticsearch time record
        """
        current_date = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
        return "{0!s}.{1:03d}Z".format(current_date.strftime('%Y-%m-%dT%H:%M:%S'), int(current_date.microsecond / 1000))

    def _build_bulk_chunks(self, logs_buffer):
        """Serialize log records into NDJSON byte chunks bounded by _max_chunk_bytes."""
        index_name = self._index_name_func.__func__(self.es_index_name)
        action_line = self.serializer.dumps({'index': {'_index': index_name}}) + '\n'
        action_bytes = action_line.encode('utf-8', 'surrogatepass')

        chunks = []
        current_chunk = bytearray()

        for log_record in logs_buffer:
            source_line = self.serializer.dumps(log_record) + '\n'
            entry_bytes = action_bytes + source_line.encode('utf-8', 'surrogatepass')
            if current_chunk and len(current_chunk) + len(entry_bytes) > self._max_chunk_bytes:
                chunks.append(bytes(current_chunk))
                current_chunk = bytearray()
            current_chunk.extend(entry_bytes)

        if current_chunk:
            chunks.append(bytes(current_chunk))
        return chunks

    def _send_bulk_chunk(self, ndjson_bytes):
        headers = {
            'Content-Type': 'application/x-ndjson',
            'Accept': 'application/json',
            'Accept-Encoding': 'gzip',
        }
        payload = ndjson_bytes
        if self.http_compress:
            payload = gzip.compress(ndjson_bytes)
            headers['Content-Encoding'] = 'gzip'

        response = self._send_request(
            method='POST',
            path='/_bulk',
            headers=headers,
            data=payload,
        )

        if not (200 <= response.status_code < 300):
            raise CMRESBulkError(
                'Elasticsearch bulk request failed with HTTP {0}: {1}'.format(
                    response.status_code, response.text[:500]
                ),
                status_code=response.status_code,
            )

        body = self.serializer.loads(response.content)
        failed_items = _extract_bulk_errors(body)
        if failed_items:
            raise CMRESBulkError(
                'Elasticsearch bulk indexing failed for {0} document(s)'.format(len(failed_items)),
                errors=failed_items,
                status_code=response.status_code,
            )

    def flush(self):
        """ Flushes the buffer into ES
        :return: None
        """
        with self._buffer_lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            logs_buffer = self._buffer
            self._buffer = []

        if logs_buffer:
            try:
                for chunk in self._build_bulk_chunks(logs_buffer):
                    self._send_bulk_chunk(chunk)
            except Exception as exception:
                if self.raise_on_indexing_exceptions:
                    raise exception

    def close(self):
        """ Flushes the buffer and releases any outstanding resources

        :return: None
        """
        try:
            self.flush()
        finally:
            self._retire_session()
            logging.Handler.close(self)

    def emit(self, record):
        """ Emit overrides the abstract logging.Handler logRecord emit method

        Format and records the log

        :param record: A class of type ``logging.LogRecord``
        :return: None
        """
        self.format(record)

        rec = self.es_additional_fields.copy()
        for key, value in record.__dict__.items():
            if key not in CMRESHandler.__LOGGING_FILTER_FIELDS:
                if key == "args" and value is not None:
                    value = tuple(str(arg) for arg in value)
                rec[key] = "" if value is None else value
        rec[self.default_timestamp_field_name] = self.__get_es_datetime_str(record.created)

        should_flush = False
        with self._buffer_lock:
            self._buffer.append(rec)
            if len(self._buffer) >= self.buffer_size:
                should_flush = True
            else:
                self._schedule_flush_locked()

        if should_flush:
            self.flush()
