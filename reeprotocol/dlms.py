"""DLMS/COSEM protocol client for electric meter load curve retrieval over TCP/IP.

Implements:
  - IEC 62056-47: COSEM transport wrapper over TCP/IP (used for GPRS/Ethernet)
  - ACSE AARQ/AARE association (IEC 62056-53)
  - DLMS GET service for Profile Generic objects (class 7)
  - Selective access by range (date/time) to retrieve load curves

Typical usage::

    from datetime import datetime, timedelta
    from reeprotocol.dlms import DlmsClient

    end   = datetime.now()
    start = end - timedelta(days=7)

    with DlmsClient('192.168.1.1', 4059) as client:
        client.connect(authentication_value=b'password')
        entries = client.read_load_profile(start, end, profile=1)
        for e in entries:
            print(e['timestamp'], e['values'])

Load profile OBIS codes:
  - Profile 1 (hourly)         : 1.0.99.1.0.255  (register=11 in IEC-870-5-102)
  - Profile 2 (quarter-hourly) : 1.0.99.2.0.255  (register=12 in IEC-870-5-102)
"""

from __future__ import absolute_import
import logging
import socket
import struct
from datetime import datetime

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# IEC 62056-47 TCP/IP wrapper constants
# ---------------------------------------------------------------------------
_WRAPPER_VERSION = 0x0001
_WRAPPER_HEADER_SIZE = 8        # version(2) + wPort_src(2) + wPort_dst(2) + length(2)

# ---------------------------------------------------------------------------
# DLMS APDU tags
# ---------------------------------------------------------------------------
_TAG_AARQ = 0x60                # ACSE Association Request
_TAG_AARE = 0x61                # ACSE Association Response
_TAG_RELEASE_REQUEST  = 0x62
_TAG_RELEASE_RESPONSE = 0x63
_TAG_GET_REQUEST  = 0xC0
_TAG_GET_RESPONSE = 0xC4

_GET_REQUEST_NORMAL = 0x01
_GET_REQUEST_NEXT   = 0x02
_GET_RESPONSE_NORMAL    = 0x01
_GET_RESPONSE_DATABLOCK = 0x02

# ---------------------------------------------------------------------------
# COSEM class IDs
# ---------------------------------------------------------------------------
CLASS_PROFILE_GENERIC = 7
CLASS_CLOCK = 8

# ---------------------------------------------------------------------------
# OBIS codes for load profiles
# ---------------------------------------------------------------------------
OBIS_LOAD_PROFILE_1 = bytes([1, 0, 99, 1, 0, 255])   # hourly
OBIS_LOAD_PROFILE_2 = bytes([1, 0, 99, 2, 0, 255])   # quarter-hourly

# ---------------------------------------------------------------------------
# Authentication level constants
# ---------------------------------------------------------------------------
AUTH_NONE = 0
AUTH_LOW  = 1    # Low Level Security (password)
AUTH_HIGH = 2    # High Level Security (HMAC)

# ---------------------------------------------------------------------------
# COSEM data type tags
# ---------------------------------------------------------------------------
_DTYPE_NULL        = 0x00
_DTYPE_ARRAY       = 0x01
_DTYPE_STRUCTURE   = 0x02
_DTYPE_BOOLEAN     = 0x03
_DTYPE_INT32       = 0x05
_DTYPE_UINT32      = 0x06
_DTYPE_OCTET_STR   = 0x09
_DTYPE_INT8        = 0x0F
_DTYPE_INT16       = 0x10
_DTYPE_UINT8       = 0x11
_DTYPE_UINT16      = 0x12
_DTYPE_INT64       = 0x14
_DTYPE_UINT64      = 0x15
_DTYPE_ENUM        = 0x16
_DTYPE_FLOAT32     = 0x17
_DTYPE_FLOAT64     = 0x18
_DTYPE_DATETIME    = 0x19
_DTYPE_DATE        = 0x1A
_DTYPE_TIME        = 0x1B

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class DlmsException(Exception):
    """Base DLMS exception."""

class DlmsAssociationException(DlmsException):
    """Raised when AARE indicates the association was rejected."""

class DlmsGetException(DlmsException):
    """Raised when a GET.response indicates a data-access error."""

class DlmsConnectionException(DlmsException):
    """Raised on TCP/IP connection problems."""

# ---------------------------------------------------------------------------
# BER helpers
# ---------------------------------------------------------------------------

def _ber_encode_length(length):
    """Encode an integer as BER length."""
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])


def _ber_decode_length(data, offset):
    """Decode BER length at *offset*.  Returns (length, new_offset)."""
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    if first == 0x81:
        return data[offset], offset + 1
    if first == 0x82:
        return struct.unpack('>H', data[offset:offset + 2])[0], offset + 2
    raise DlmsException(
        'Unsupported BER length byte: 0x{:02X}'.format(first))


def _ber_tlv(data, offset):
    """Decode one BER TLV at *offset*.  Returns (tag, value_bytes, next_offset)."""
    tag = data[offset]
    offset += 1
    length, offset = _ber_decode_length(data, offset)
    value = data[offset:offset + length]
    return tag, value, offset + length

# ---------------------------------------------------------------------------
# COSEM datetime helpers
# ---------------------------------------------------------------------------

def _encode_cosem_datetime(dt):
    """Encode a Python datetime to the 12-byte COSEM date-time octet-string."""
    # year(2) month(1) dom(1) dow(1) hour(1) min(1) sec(1) hundredths(1)
    # deviation(2, big-endian signed) clock-status(1)
    return struct.pack(
        '>HBBBBBBBhB',
        dt.year, dt.month, dt.day,
        0xFF,                    # day-of-week: not specified
        dt.hour, dt.minute, dt.second,
        0x00,                    # hundredths
        -32768,                  # deviation = 0x8000 (not specified)
        0x00                     # clock-status
    )


def _decode_cosem_datetime(raw):
    """Decode 12-byte COSEM date-time.  Returns datetime or None on failure."""
    if len(raw) < 12:
        return None
    year  = struct.unpack('>H', raw[0:2])[0]
    month = raw[2]
    day   = raw[3]
    hour  = raw[5]
    minute= raw[6]
    second= raw[7]
    try:
        return datetime(year, month, day, hour, minute, second)
    except (ValueError, OverflowError):
        return None

# ---------------------------------------------------------------------------
# DlmsClient
# ---------------------------------------------------------------------------

class DlmsClient:
    """DLMS/COSEM client – connects to a meter over TCP/IP and reads load curves.

    Parameters
    ----------
    host : str
        IP address or hostname of the meter (GPRS endpoint).
    port : int
        TCP port (default: 4059, the registered DLMS port).
    logical_device : int
        Logical device address / wPort destination SAP (default: 1).
    client_id : int
        Client ID / wPort source SAP.  Common values:
          16  = public client (no authentication)
          32  = reader client (LLS authentication)
          48  = management client
    timeout : float
        Socket timeout in seconds (default: 30).
    """

    DEFAULT_PORT = 4059

    def __init__(self, host, port=DEFAULT_PORT,
                 logical_device=1, client_id=16, timeout=30):
        self.host = host
        self.port = port
        self.logical_device = logical_device
        self.client_id = client_id
        self.timeout = timeout
        self._sock = None
        self._connected = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def connect(self, authentication_value=None, auth_level=None):
        """Open TCP connection and establish DLMS COSEM association (AARQ/AARE).

        Parameters
        ----------
        authentication_value : bytes or str, optional
            Password for LLS (Low Level Security).  If *None*, the
            association is opened without authentication (AUTH_NONE).
        auth_level : int, optional
            Override authentication mechanism.  Auto-detected when *None*:
            AUTH_LOW if a password is given, AUTH_NONE otherwise.
        """
        logger.info('Connecting to %s:%s', self.host, self.port)
        try:
            self._sock = socket.create_connection(
                (self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise DlmsConnectionException(
                'Cannot connect to {}:{}: {}'.format(
                    self.host, self.port, exc)) from exc
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        if auth_level is None:
            auth_level = AUTH_LOW if authentication_value else AUTH_NONE
        if isinstance(authentication_value, str):
            authentication_value = authentication_value.encode('latin-1')

        aarq = self._build_aarq(auth_level, authentication_value)
        logger.debug('TX AARQ [%d bytes]: %s', len(aarq), aarq.hex())
        self._send_wrapper(aarq)

        aare = self._recv_wrapper()
        logger.debug('RX AARE [%d bytes]: %s', len(aare), aare.hex())
        self._parse_aare(aare)

        self._connected = True
        logger.info('DLMS association established with %s:%s', self.host, self.port)

    def disconnect(self):
        """Send RELEASE.request and close the TCP connection."""
        if self._connected:
            try:
                self._send_wrapper(self._build_release_request())
                self._recv_wrapper()
            except Exception as exc:
                logger.warning('Error during DLMS release: %s', exc)
            self._connected = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def read_load_profile(self, start_date, end_date, profile=1):
        """Read a load profile (curva de carga) from the meter.

        Sends a GET.request for the Profile Generic buffer (attribute 2)
        with selective access by date/time range.

        Parameters
        ----------
        start_date : datetime
            Start of the requested period.
        end_date : datetime
            End of the requested period.
        profile : int
            1 = hourly load profile   (OBIS 1.0.99.1.0.255)
            2 = quarter-hourly profile (OBIS 1.0.99.2.0.255)

        Returns
        -------
        list of dict
            Each dict has:
              'timestamp' : datetime | None
              'values'    : list of numeric values (one per capture column)

        Raises
        ------
        DlmsGetException
            If the meter returns a data-access error.
        """
        obis = OBIS_LOAD_PROFILE_1 if profile == 1 else OBIS_LOAD_PROFILE_2
        logger.info(
            'Requesting load profile %d from %s to %s via OBIS %s',
            profile, start_date, end_date,
            '.'.join(str(b) for b in obis))

        req = self._build_get_request(
            class_id=CLASS_PROFILE_GENERIC,
            obis=obis,
            attribute_id=2,
            start_date=start_date,
            end_date=end_date)
        logger.debug('TX GET.request [%d bytes]: %s', len(req), req.hex())
        self._send_wrapper(req)

        raw = self._recv_get_response()
        return self._parse_load_profile(raw)

    def read_load_profile_raw(self, start_date, end_date, profile=1):
        """Like :meth:`read_load_profile` but returns the raw COSEM data bytes."""
        obis = OBIS_LOAD_PROFILE_1 if profile == 1 else OBIS_LOAD_PROFILE_2
        req = self._build_get_request(
            class_id=CLASS_PROFILE_GENERIC,
            obis=obis,
            attribute_id=2,
            start_date=start_date,
            end_date=end_date)
        self._send_wrapper(req)
        return self._recv_get_response()

    # ------------------------------------------------------------------
    # IEC 62056-47 TCP/IP wrapper
    # ------------------------------------------------------------------

    def _send_wrapper(self, apdu):
        """Wrap *apdu* in the IEC 62056-47 8-byte header and send."""
        header = struct.pack(
            '>HHHH',
            _WRAPPER_VERSION,
            self.client_id,       # wPort source
            self.logical_device,  # wPort destination
            len(apdu))
        self._sock.sendall(header + apdu)

    def _recv_wrapper(self):
        """Receive one IEC 62056-47 frame and return the raw APDU."""
        header = self._recv_exact(_WRAPPER_HEADER_SIZE)
        version, _src, _dst, length = struct.unpack('>HHHH', header)
        if version != _WRAPPER_VERSION:
            raise DlmsException(
                'Unexpected wrapper version: 0x{:04X}'.format(version))
        return self._recv_exact(length)

    def _recv_exact(self, n):
        """Receive exactly *n* bytes from the socket."""
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise DlmsConnectionException('Connection closed by meter')
            buf.extend(chunk)
        return bytes(buf)

    # ------------------------------------------------------------------
    # ACSE – AARQ / AARE
    # ------------------------------------------------------------------

    def _build_aarq(self, auth_level, authentication_value):
        """Build the ACSE AARQ APDU (BER-encoded)."""
        # [1] application-context-name – LN referencing, no ciphering
        # OID 2.16.756.5.8.1.1
        ctx_oid = bytes([0x06, 0x07,
                         0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01])
        ctx_name = bytes([0xA1]) + _ber_encode_length(len(ctx_oid)) + ctx_oid

        # [30] user-information – xDLMS InitiateRequest
        # Tag 0x01: InitiateRequest, then:
        #   00 = dedicated-key absent
        #   00 00 = response-allowed + proposed-quality (defaults)
        #   06 = proposed-DLMS-version-number
        #   5F 1F 04 00 00 10 00 = conformance (GET service)
        #   04 00 = client-max-receive-pdu-size (1024)
        init_req = bytes([
            0x01,                   # xDLMS InitiateRequest tag
            0x00,                   # dedicated-key: absent
            0x00, 0x00,             # response-allowed + quality (defaults)
            0x06,                   # proposed-DLMS-version 6
            0x5F, 0x1F, 0x04,       # xDLMS-Conformance APPLICATION 31, len 4
            0x00, 0x00, 0x10, 0x00, # conformance bits (general + GET + SET)
            0x04, 0x00              # client-max-receive-pdu-size = 1024
        ])
        user_info_inner = bytes([0x04]) + _ber_encode_length(len(init_req)) + init_req
        user_info = bytes([0xBE]) + _ber_encode_length(len(user_info_inner)) + user_info_inner

        # Optional authentication fields
        auth_fields = b''
        if auth_level != AUTH_NONE and authentication_value:
            # [10] IMPLICIT acse-requirements BIT STRING – authentication bit
            acse_reqs = bytes([0x8A, 0x02, 0x07, 0x80])
            # [11] IMPLICIT mechanism-name OID – LLS: 2.16.756.5.8.2.{auth_level}
            mech_oid = bytes([0x06, 0x07,
                              0x60, 0x85, 0x74, 0x05, 0x08, 0x02, auth_level])
            mech_name = bytes([0x8B]) + _ber_encode_length(len(mech_oid)) + mech_oid
            # [12] IMPLICIT authentication-value CHOICE [0] charstring
            av_inner = bytes([0x80]) + _ber_encode_length(len(authentication_value)) \
                       + authentication_value
            auth_val = bytes([0xAC]) + _ber_encode_length(len(av_inner)) + av_inner
            auth_fields = acse_reqs + mech_name + auth_val

        body = ctx_name + auth_fields + user_info
        return bytes([_TAG_AARQ]) + _ber_encode_length(len(body)) + body

    def _parse_aare(self, data):
        """Parse AARE APDU and raise DlmsAssociationException if rejected."""
        if not data or data[0] != _TAG_AARE:
            raise DlmsAssociationException(
                'Expected AARE (0x{:02X}), got 0x{:02X}'.format(
                    _TAG_AARE, data[0] if data else 0))

        _tag, content, _end = _ber_tlv(data, 0)
        result = None
        offset = 0
        while offset < len(content):
            try:
                t, v, next_off = _ber_tlv(content, offset)
            except Exception:
                break
            if t == 0xA2:           # [2] result
                # ENUMERATED value is at v[2] (tag=0x0A + length=0x01 + value)
                result = v[2] if len(v) >= 3 else (v[-1] if v else 1)
            offset = next_off

        if result is not None and result != 0:
            raise DlmsAssociationException(
                'Association rejected by meter (result={})'.format(result))
        logger.debug('AARE: association accepted')

    # ------------------------------------------------------------------
    # DLMS GET service
    # ------------------------------------------------------------------

    def _build_get_request(self, class_id, obis, attribute_id,
                           start_date, end_date):
        """Build a GET.request Normal with selective access by date range.

        Access selector 1 = range-descriptor:
          restricting-object  : Clock (class 8, OBIS 0.0.1.0.0.255, attr 2)
          from-value          : COSEM date-time (start_date)
          to-value            : COSEM date-time (end_date)
          selected-values     : empty (all capture columns)
        """
        # cosem-attribute-descriptor
        attr_desc = (struct.pack('>H', class_id)  # class-id (2 bytes)
                     + obis                        # instance-id (6 raw bytes)
                     + bytes([attribute_id]))       # attribute-id (1 byte)

        # restricting-object: structure{uint16(class), octet-str(obis),
        #                               uint8(attr-idx), uint16(data-idx)}
        clock_obis = bytes([0, 0, 1, 0, 0, 255])
        restrict_obj = (
            bytes([_DTYPE_STRUCTURE, 0x04])        # structure, 4 elements
            + bytes([_DTYPE_UINT16])               # class-id tag
            + struct.pack('>H', CLASS_CLOCK)
            + bytes([_DTYPE_OCTET_STR, 0x06])      # OBIS octet-string(6)
            + clock_obis
            + bytes([_DTYPE_UINT8, 0x02])          # attribute-index = 2
            + bytes([_DTYPE_UINT16])               # data-index = 0
            + struct.pack('>H', 0)
        )

        from_dt = bytes([_DTYPE_OCTET_STR, 0x0C]) + _encode_cosem_datetime(start_date)
        to_dt   = bytes([_DTYPE_OCTET_STR, 0x0C]) + _encode_cosem_datetime(end_date)
        selected_values = bytes([_DTYPE_ARRAY, 0x00])  # empty array

        range_desc = (
            bytes([_DTYPE_STRUCTURE, 0x04])        # structure, 4 elements
            + restrict_obj
            + from_dt
            + to_dt
            + selected_values
        )

        # access-selection: present(01) + selector(01) + range-descriptor
        access_sel = bytes([0x01, 0x01]) + range_desc

        # invoke-id-and-priority: invoke_id=1, confirmed, high priority
        invoke = bytes([0xC1])

        body = invoke + attr_desc + access_sel
        return (bytes([_TAG_GET_REQUEST, _GET_REQUEST_NORMAL])
                + _ber_encode_length(len(body))
                + body)

    def _recv_get_response(self):
        """Receive GET.response, reassembling segmented data-blocks if needed.

        Returns raw COSEM data bytes (the *data* field of the response).
        """
        full_data = bytearray()
        block_number = 0

        while True:
            apdu = self._recv_wrapper()
            logger.debug('RX GET.response [%d bytes]: %s', len(apdu), apdu.hex())

            if not apdu or apdu[0] != _TAG_GET_RESPONSE:
                raise DlmsGetException(
                    'Expected GET.response (0x{:02X}), got 0x{:02X}'.format(
                        _TAG_GET_RESPONSE, apdu[0] if apdu else 0))

            resp_type = apdu[1]
            _tag, content, _ = _ber_tlv(apdu, 0)
            # content = type_byte(1) + invoke-id(1) + result...
            # apdu[1]=type, apdu[2]=invoke-id-and-priority, apdu[3]=result tag
            invoke_id = apdu[2]
            result_tag = apdu[3]

            if resp_type == _GET_RESPONSE_NORMAL:
                if result_tag != 0x00:
                    error_code = apdu[4] if len(apdu) > 4 else 0xFF
                    raise DlmsGetException(
                        'GET error: data-access-result=0x{:02X}'.format(error_code))
                full_data.extend(apdu[4:])
                break

            elif resp_type == _GET_RESPONSE_DATABLOCK:
                # apdu[3]=last-block(bool), apdu[4..7]=block-number, apdu[8]=result-tag
                last_block  = apdu[3] != 0x00
                block_number = struct.unpack('>I', apdu[4:8])[0]
                result_tag2  = apdu[8]
                if result_tag2 != 0x00:
                    raise DlmsGetException(
                        'GET data-block error at block {}'.format(block_number))
                full_data.extend(apdu[9:])
                if last_block:
                    break
                # Request next block
                self._send_get_next(invoke_id, block_number)

            else:
                raise DlmsGetException(
                    'Unexpected GET.response type: 0x{:02X}'.format(resp_type))

        return bytes(full_data)

    def _send_get_next(self, invoke_id, block_number):
        """Send GET.request next to retrieve the next data block."""
        body = bytes([invoke_id]) + struct.pack('>I', block_number + 1)
        apdu = (bytes([_TAG_GET_REQUEST, _GET_REQUEST_NEXT])
                + _ber_encode_length(len(body))
                + body)
        self._send_wrapper(apdu)

    # ------------------------------------------------------------------
    # RELEASE
    # ------------------------------------------------------------------

    def _build_release_request(self):
        """Build RELEASE.request APDU with reason=normal(0)."""
        reason = bytes([0x80, 0x01, 0x00])
        return bytes([_TAG_RELEASE_REQUEST]) + _ber_encode_length(len(reason)) + reason

    # ------------------------------------------------------------------
    # COSEM data parsing
    # ------------------------------------------------------------------

    def _parse_load_profile(self, data):
        """Parse a COSEM array-of-structures (Profile Generic buffer).

        Parameters
        ----------
        data : bytes
            Raw COSEM data bytes starting with array tag 0x01.

        Returns
        -------
        list of dict
            Each dict: {'timestamp': datetime | None, 'values': [numbers...]}
        """
        entries = []
        if not data:
            return entries

        try:
            offset = 0
            if data[offset] != _DTYPE_ARRAY:
                logger.warning(
                    'Expected COSEM array (0x01), got 0x{:02X}'.format(data[offset]))
                return entries
            offset += 1

            count, offset = _ber_decode_length(data, offset)
            logger.info('Load profile buffer: %d entries', count)

            for _ in range(count):
                entry, offset = self._parse_cosem_structure(data, offset)
                if entry is not None:
                    entries.append(entry)

        except Exception as exc:
            logger.error('Error parsing load profile: %s', exc)

        return entries

    def _parse_cosem_structure(self, data, offset):
        """Parse one structure entry from the load profile buffer.

        Returns (entry_dict, next_offset).
        """
        if data[offset] != _DTYPE_STRUCTURE:
            raise DlmsException(
                'Expected structure (0x02) at offset {}, got 0x{:02X}'.format(
                    offset, data[offset]))
        offset += 1
        num_elements, offset = _ber_decode_length(data, offset)

        timestamp = None
        values = []

        for _i in range(num_elements):
            dtype = data[offset]
            offset += 1

            if dtype == _DTYPE_NULL:
                values.append(None)

            elif dtype == _DTYPE_OCTET_STR:
                length, offset = _ber_decode_length(data, offset)
                raw = data[offset:offset + length]
                offset += length
                if length == 12:
                    dt = _decode_cosem_datetime(raw)
                    if timestamp is None and dt is not None:
                        timestamp = dt
                    else:
                        values.append(raw.hex())
                else:
                    values.append(raw.hex())

            elif dtype == _DTYPE_DATETIME:
                raw = data[offset:offset + 12]
                offset += 12
                timestamp = _decode_cosem_datetime(raw)

            elif dtype == _DTYPE_UINT8:
                values.append(data[offset])
                offset += 1

            elif dtype == _DTYPE_UINT16:
                values.append(struct.unpack('>H', data[offset:offset + 2])[0])
                offset += 2

            elif dtype == _DTYPE_UINT32:
                values.append(struct.unpack('>I', data[offset:offset + 4])[0])
                offset += 4

            elif dtype == _DTYPE_UINT64:
                values.append(struct.unpack('>Q', data[offset:offset + 8])[0])
                offset += 8

            elif dtype == _DTYPE_INT8:
                values.append(struct.unpack('>b', data[offset:offset + 1])[0])
                offset += 1

            elif dtype == _DTYPE_INT16:
                values.append(struct.unpack('>h', data[offset:offset + 2])[0])
                offset += 2

            elif dtype == _DTYPE_INT32:
                values.append(struct.unpack('>i', data[offset:offset + 4])[0])
                offset += 4

            elif dtype == _DTYPE_INT64:
                values.append(struct.unpack('>q', data[offset:offset + 8])[0])
                offset += 8

            elif dtype == _DTYPE_FLOAT32:
                values.append(struct.unpack('>f', data[offset:offset + 4])[0])
                offset += 4

            elif dtype == _DTYPE_FLOAT64:
                values.append(struct.unpack('>d', data[offset:offset + 8])[0])
                offset += 8

            elif dtype == _DTYPE_ENUM:
                values.append(data[offset])
                offset += 1

            elif dtype == _DTYPE_BOOLEAN:
                values.append(bool(data[offset]))
                offset += 1

            else:
                # Unknown type: attempt to skip using next byte as length
                logger.debug(
                    'Unknown COSEM data type 0x{:02X} at offset {}, attempting to skip'.format(
                        dtype, offset - 1))
                skip_len, offset = _ber_decode_length(data, offset)
                offset += skip_len

        return {'timestamp': timestamp, 'values': values}, offset

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()
        return False
