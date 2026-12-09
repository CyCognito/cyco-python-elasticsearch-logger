""" JSON serializer for Elasticsearch use
"""

import datetime
import json
import uuid
from decimal import Decimal


class CMRESSerializer(object):
    """ Standalone JSON serializer for Elasticsearch log payloads.

    Compatible with Elasticsearch 8, 9, and future major versions without
    coupling to a specific elasticsearch-py client version.
    Handles dates, datetimes, UUIDs, Decimals, and falls back to str()
    for unknown types such as record.exc_info tuples.
    """

    mimetype = "application/json"

    def default(self, data):
        """ Transform non-JSON-native types into JSON-serializable values.

        :param data: The value to serialize before sending it to Elasticsearch
        """
        if isinstance(data, (datetime.date, datetime.datetime)):
            formatted = data.isoformat()
            if formatted != "NaT":
                return formatted
        if isinstance(data, uuid.UUID):
            return str(data)
        if isinstance(data, Decimal):
            return float(data)
        return str(data)

    def dumps(self, data):
        """ Serialize a Python object to a compact JSON string.

        :param data: The data to serialize
        :return: Compact JSON string
        """
        return json.dumps(
            data,
            default=self.default,
            ensure_ascii=False,
            separators=(",", ":"),
        )

    def loads(self, data):
        """ Deserialize a JSON string or bytes payload.

        :param data: JSON string or bytes
        :return: Deserialized Python object, or None if empty
        """
        if not data:
            return None
        return json.loads(data)
