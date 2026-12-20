import sys
import socket
import struct

for line in sys.stdin:
    if not line.startswith("NG_TCP6|"):
        continue

    try:
        _, pid, process, raw = line.strip().split("|", 3)
        data = bytes.fromhex(raw)

        if len(data) != 28:
            raise ValueError("Invalid sockaddr_in6 length")

        family = struct.unpack_from("<H", data, 0)[0]

        if family != socket.AF_INET6:
            raise ValueError("Unexpected address family")

        port = struct.unpack_from("!H", data, 2)[0]
        ip = socket.inet_ntop(socket.AF_INET6, data[8:24])

        print(
            f"NG-LINUX-014 | PID={pid} PROCESS={process} "
            f"DST={ip} PORT={port}",
            flush=True
        )

    except (ValueError, OSError, struct.error) as error:
        print(f"DECODE ERROR: {error}", file=sys.stderr)
