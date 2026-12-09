"""Extract completed TCP and UDP flows from existing packet captures."""

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, _IPv6ExtHdr
from scapy.packet import Padding
from scapy.utils import PcapReader

from nids.features import FEATURES, flow_features

IDLE_US = 30_000_000
MAX_DURATION_US = 120_000_000
MAX_ACTIVE_FLOWS = 100_000
Endpoint = tuple[str, int]


@dataclass
class Flow:
    source: Endpoint
    destination: Endpoint
    protocol: str
    first_us: int
    last_us: int
    packets: list[int] = field(default_factory=lambda: [0, 0])
    payload_bytes: list[int] = field(default_factory=lambda: [0, 0])

    def add(self, source: Endpoint, timestamp_us: int, payload_bytes: int) -> None:
        direction = int(source != self.source)
        self.first_us = min(self.first_us, timestamp_us)
        self.last_us = max(self.last_us, timestamp_us)
        self.packets[direction] += 1
        self.payload_bytes[direction] += payload_bytes

    def features(self) -> dict[str, int]:
        values = flow_features(
            self.last_us - self.first_us, *self.packets, *self.payload_bytes
        )
        return {name: int(value) for name, value in zip(FEATURES, values, strict=True)}


def read_flows(path: Path):
    active: OrderedDict[tuple, Flow] = OrderedDict()
    capture_time = 0
    next_sweep = 0
    with PcapReader(str(path)) as capture:
        for packet in capture:
            timestamp = round(packet.time * 1_000_000)
            capture_time = max(capture_time, timestamp)
            if capture_time >= next_sweep:
                next_sweep = capture_time + 1_000_000
                expired = [
                    key for key, flow in active.items()
                    if capture_time - flow.last_us >= IDLE_US
                    or capture_time - flow.first_us >= MAX_DURATION_US
                ]
                for key in expired:
                    yield active.pop(key)

            ip = packet
            while ip and not isinstance(ip, (IP, IPv6)):
                ip = ip.payload
            if not ip:
                continue
            # Ignore IP fragments, including first fragments.
            if isinstance(ip, IP) and (ip.frag or ip.flags.MF):
                continue
            transport = ip.payload
            if isinstance(ip, IPv6):
                while isinstance(transport, _IPv6ExtHdr):
                    if isinstance(transport, IPv6ExtHdrFragment):
                        break
                    transport = transport.payload
            if not isinstance(transport, (TCP, UDP)):
                continue
            source = (ip.src, int(transport.sport))
            destination = (ip.dst, int(transport.dport))
            protocol = transport.name
            key = (protocol, *sorted((source, destination)))
            flow = active.get(key)
            if flow is not None and (
                capture_time - flow.last_us >= IDLE_US
                or capture_time - flow.first_us >= MAX_DURATION_US
            ):
                yield active.pop(key)
                flow = None
            if flow is None:
                if len(active) >= MAX_ACTIVE_FLOWS:
                    yield active.popitem(last=False)[1]
                flow = active[key] = Flow(source, destination, protocol, timestamp, timestamp)
            payload_bytes = len(transport.payload)
            padding = transport.payload.getlayer(Padding)
            if padding is not None:
                payload_bytes -= len(padding)
            flow.add(source, timestamp, payload_bytes)
            active.move_to_end(key)
            if isinstance(transport, TCP) and transport.flags.R:
                yield active.pop(key)

    yield from active.values()
