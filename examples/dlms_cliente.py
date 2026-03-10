"""Example: download load curve (curva de carga) from an electric meter
using DLMS/COSEM over TCP/IP (suitable for GPRS/Ethernet connections).

Protocol stack
--------------
  Physical  : TCP/IP socket
  Transport : IEC 62056-47 wrapper (8-byte header)
  Application: DLMS/COSEM (ACSE AARQ/AARE + GET service)
  Object    : Profile Generic class 7, attribute 2 (buffer)
  Auth      : Low Level Security (password) or no authentication

OBIS codes used
---------------
  1.0.99.1.0.255  profile 1  – hourly load curve     (= registro 11 IEC-870-5-102)
  1.0.99.2.0.255  profile 2  – quarter-hourly curve  (= registro 12 IEC-870-5-102)

Usage
-----
  python dlms_cliente.py <ip> [port] [options]

  python dlms_cliente.py 192.168.1.10 4059 --password 12345678 --days 7
  python dlms_cliente.py 10.0.0.5 --profile 2 --start 2026-01-01 --end 2026-01-31
"""

import sys
import logging
import getopt
from datetime import datetime, timedelta
from os.path import dirname, realpath, sep, pardir

# Allow running from the examples directory
sys.path.insert(0, dirname(realpath(__file__)) + sep + pardir)

import reeprotocol.dlms as dlms


def print_usage():
    print(__doc__)


def run_example(ip, port, password, logical_device, client_id,
                profile, start_date, end_date):
    """Connect to a meter and print the requested load profile."""

    print('Connecting to {}:{} ...'.format(ip, port))
    print('Profile {}: {} – {}'.format(
        profile,
        start_date.strftime('%Y-%m-%d'),
        end_date.strftime('%Y-%m-%d')))
    print()

    auth_value = password.encode('latin-1') if password else None

    with dlms.DlmsClient(
            host=ip,
            port=port,
            logical_device=logical_device,
            client_id=client_id) as client:

        client.connect(authentication_value=auth_value)

        entries = client.read_load_profile(start_date, end_date, profile=profile)

    if not entries:
        print('No data returned by the meter.')
        return

    print('{:<22}  {}'.format('Timestamp', 'Values'))
    print('-' * 70)
    for entry in entries:
        ts = (entry['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
              if entry['timestamp'] else 'N/A')
        vals = '  '.join(str(v) for v in entry['values'])
        print('{:<22}  {}'.format(ts, vals))

    print()
    print('Total entries: {}'.format(len(entries)))


def main():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s %(levelname)-8s %(name)s: %(message)s')

    argv = sys.argv[1:]
    try:
        opts, args = getopt.getopt(
            argv, 'hi:t:w:c:p:P:s:e:d:v',
            ['help', 'ip=', 'port=', 'password=', 'logical-device=',
             'client-id=', 'profile=', 'start=', 'end=', 'days=', 'verbose'])
    except getopt.GetoptError as exc:
        print('Error: {}'.format(exc))
        print_usage()
        sys.exit(2)

    # Defaults
    ip             = args[0] if args else None
    port           = int(args[1]) if len(args) > 1 else dlms.DlmsClient.DEFAULT_PORT
    password       = ''
    logical_device = 1
    client_id      = 16
    profile        = 1
    start_date     = None
    end_date       = datetime.now().replace(microsecond=0)
    days           = 7

    for opt, arg in opts:
        if opt in ('-h', '--help'):
            print_usage()
            sys.exit(0)
        elif opt in ('-i', '--ip'):
            ip = arg
        elif opt in ('-t', '--port'):
            port = int(arg)
        elif opt in ('-w', '--password'):
            password = arg
        elif opt in ('--logical-device',):
            logical_device = int(arg)
        elif opt in ('-c', '--client-id'):
            client_id = int(arg)
        elif opt in ('-P', '--profile'):
            profile = int(arg)
        elif opt in ('-s', '--start'):
            start_date = datetime.strptime(arg, '%Y-%m-%d')
        elif opt in ('-e', '--end'):
            end_date = datetime.strptime(arg, '%Y-%m-%d')
        elif opt in ('-d', '--days'):
            days = int(arg)
        elif opt in ('-v', '--verbose'):
            logging.getLogger().setLevel(logging.DEBUG)

    if not ip:
        print('Error: IP address required.')
        print_usage()
        sys.exit(2)

    if start_date is None:
        start_date = end_date - timedelta(days=days)

    try:
        run_example(ip, port, password, logical_device, client_id,
                    profile, start_date, end_date)
    except dlms.DlmsAssociationException as exc:
        print('[ERROR] Association rejected: {}'.format(exc), file=sys.stderr)
        sys.exit(1)
    except dlms.DlmsGetException as exc:
        print('[ERROR] GET request failed: {}'.format(exc), file=sys.stderr)
        sys.exit(1)
    except dlms.DlmsConnectionException as exc:
        print('[ERROR] Connection error: {}'.format(exc), file=sys.stderr)
        sys.exit(1)
    except dlms.DlmsException as exc:
        print('[ERROR] DLMS error: {}'.format(exc), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
