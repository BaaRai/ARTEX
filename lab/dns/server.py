"""Minimal authoritative DNS responses for the isolated AD test domain."""

import logging
import socket

from dnslib import NS, QTYPE, RCODE, RR, SOA, SRV, A, DNSError, DNSRecord

logger = logging.getLogger(__name__)

HOSTS = {
    "corp.local.": "172.28.0.10",
    "dc.corp.local.": "172.28.0.10",
    "web.corp.local.": "172.28.0.20",
    "smb.corp.local.": "172.28.0.21",
    "member.corp.local.": "172.28.0.22",
    "web.": "172.28.0.20",
    "smb.": "172.28.0.21",
    "dc.": "172.28.0.10",
    "member.": "172.28.0.22",
}

SERVICES = {
    "_ldap._tcp.pdc._msdcs.corp.local.": (389, "dc.corp.local."),
    "_ldap._tcp.corp.local.": (389, "dc.corp.local."),
    "_ldap._tcp.gc._msdcs.corp.local.": (3268, "dc.corp.local."),
    "_ldap._tcp.dc._msdcs.corp.local.": (389, "dc.corp.local."),
    "_kerberos._tcp.corp.local.": (88, "dc.corp.local."),
    "_kerberos._udp.corp.local.": (88, "dc.corp.local."),
    "_kerberos._tcp.dc._msdcs.corp.local.": (88, "dc.corp.local."),
}


def answer(packet):
    request = DNSRecord.parse(packet)
    response = request.reply()
    response.header.aa = 1
    question = request.q
    name = str(question.qname).lower()
    record_type = QTYPE[question.qtype]

    if record_type == "A" and name in HOSTS:
        response.add_answer(RR(question.qname, QTYPE.A, ttl=60, rdata=A(HOSTS[name])))
    elif record_type == "SRV" and name in SERVICES:
        port, target = SERVICES[name]
        response.add_answer(
            RR(question.qname, QTYPE.SRV, ttl=60, rdata=SRV(0, 100, port, target))
        )
    elif record_type == "SOA" and name == "corp.local.":
        response.add_answer(
            RR(
                question.qname,
                QTYPE.SOA,
                ttl=60,
                rdata=SOA(
                    "dc.corp.local.", "hostmaster.corp.local.", (1, 900, 600, 86400, 60)
                ),
            )
        )
    elif record_type == "NS" and name in {"corp.local.", "_msdcs.corp.local."}:
        response.add_answer(
            RR(question.qname, QTYPE.NS, ttl=60, rdata=NS("dc.corp.local."))
        )
    else:
        response.header.rcode = RCODE.NXDOMAIN
    return response.pack()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 53))
    logger.info("lab DNS listening on UDP 53")
    while True:
        packet, client = server.recvfrom(4096)
        try:
            server.sendto(answer(packet), client)
        except (DNSError, OSError) as exc:
            logger.warning("DNS request from %s failed: %s", client[0], exc)


if __name__ == "__main__":
    main()
