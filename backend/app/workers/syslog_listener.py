"""Syslog listener (UDP + TCP). Buffers lines per sender and enqueues jobs for the shared pipeline.
UDP is lossy and unauthenticated; only senders matching a registered 'syslog' source address are accepted."""
import asyncio
import logging
import os
from collections import defaultdict
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.database import get_engine
from app.models import LogSource
from app.services.health import beat
from app.services.ingestion.jobs import create_job
from app.utils.time import utcnow

log = logging.getLogger("alixer.syslog")
MAX_LINE = 8192
FLUSH_LINES = 500
FLUSH_SECONDS = 2.0


class Collector:
    def __init__(self, session_factory):
        self.sf, self.buf = session_factory, defaultdict(list)
        self.received = self.dropped = 0
        self.last_message_at = None

    def handle(self, line: str, sender_ip: str) -> None:
        line = line.strip()
        if not line:
            return
        if len(line) > MAX_LINE:
            self.dropped += 1
            return
        self.received += 1
        self.last_message_at = utcnow().isoformat()
        self.buf[sender_ip].append(line)

    def flush(self) -> int:
        jobs = 0
        pending, self.buf = self.buf, defaultdict(list)
        for ip, lines in pending.items():
            with self.sf() as db:
                src = db.scalar(select(LogSource).where(LogSource.address == ip, LogSource.method == "syslog"))
                if src is None:
                    self.dropped += len(lines)  # unregistered sender: never auto-trust
                    log.warning("dropped %d message(s) from unregistered sender %s", len(lines), ip)
                    continue
                create_job(db, src, "syslog", "\n".join(lines))
                jobs += 1
        return jobs

    def heartbeat(self) -> None:
        with self.sf() as db:
            beat(db, "syslog", {"last_message_at": self.last_message_at, "received": self.received, "dropped": self.dropped})


class UdpProto(asyncio.DatagramProtocol):
    def __init__(self, c: Collector):
        self.c = c

    def datagram_received(self, data, addr):
        self.c.handle(data.decode("utf-8", "replace"), addr[0])


async def _tcp_client(c: Collector, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    ip = writer.get_extra_info("peername")[0]
    try:
        while not reader.at_eof():
            try:
                line = await asyncio.wait_for(reader.readline(), 60)
            except (asyncio.TimeoutError, ValueError):  # idle or over-long line
                break
            if not line:
                break
            c.handle(line.decode("utf-8", "replace"), ip)
    finally:
        writer.close()


async def run() -> None:
    logging.basicConfig(level=logging.INFO, format='{"ts":"%(asctime)s","level":"%(levelname)s","svc":"syslog","msg":"%(message)s"}')
    bind, udp_port, tcp_port = os.getenv("ALIXER_SYSLOG_BIND", "0.0.0.0"), int(os.getenv("ALIXER_SYSLOG_UDP_PORT", "5514")), int(os.getenv("ALIXER_SYSLOG_TCP_PORT", "5514"))
    c = Collector(lambda: Session(get_engine()))
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: UdpProto(c), local_addr=(bind, udp_port))
    await asyncio.start_server(lambda r, w: _tcp_client(c, r, w), bind, tcp_port, limit=MAX_LINE)
    log.info("listening on %s udp/%d tcp/%d", bind, udp_port, tcp_port)
    ticks = 0
    while True:
        await asyncio.sleep(FLUSH_SECONDS)
        try:
            await loop.run_in_executor(None, c.flush)
            ticks += 1
            if ticks % 3 == 0:
                await loop.run_in_executor(None, c.heartbeat)
        except Exception as e:
            log.error("flush error: %s", type(e).__name__)


if __name__ == "__main__":
    asyncio.run(run())
