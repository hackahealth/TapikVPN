"""Scoped local SOCKS UDP front-end for explicit named-service UDP sessions."""
import asyncio
import ipaddress

from .protocol import BridgeError, decode_address, encode_address, MAX_DATAGRAM
from .egress_policy import EgressDenied
from .tor_resolve import canonical_tor_hostname
from .smartdns import _public as public_address

MAX_ASSOCIATIONS=16
FLOW_QUEUE=8
IDLE_TIMEOUT=60

async def local_udp_associate(client,reader,writer,requested_host,requested_port):
    """Bind local peer; every UDP flow opens its own hostname-bound MUX stream.

    Only applications explicitly sending SOCKS domain addresses are supported;
    there is no local DNS mapping, generic UDP proxy, or TUN/system modification.
    """
    loop=asyncio.get_running_loop()
    def reject():
        writer.write(b"\x05\x01\x00\x01"+b"\x00"*6)
    try:
        tcp_peer=ipaddress.ip_address(writer.get_extra_info("peername")[0])
        requested=ipaddress.ip_address(requested_host)
        if not tcp_peer.is_loopback or not (requested.is_unspecified or requested==tcp_peer):
            raise ValueError("not a local UDP association")
        if not await client._get_session() or not client.negotiated_service_udp:
            raise BridgeError("service UDP not acknowledged")
    except (BridgeError,OSError,ValueError,TypeError):
        reject(); await writer.drain(); return

    transport=None
    local_peer=None
    flows={}
    tasks=set()

    async def flow(key,pending):
        host,port=key
        stream=None
        workers=[]
        try:
            stream=await client._open_stream(True,host,port)
            pinned=None
            async def uplink():
                while True:
                    message=await asyncio.wait_for(pending.get(),IDLE_TIMEOUT)
                    await stream.write_message(message)
                    client.bytes_up+=len(message)
            async def downlink():
                nonlocal pinned
                while True:
                    message=await stream.read_message()
                    if message is None:
                        return
                    ip,dport,used=decode_address(message)
                    if dport!=port or not public_address(ip) or used>=len(message):
                        return
                    if pinned is not None and ip!=pinned:
                        return
                    pinned=ip
                    # Local SOCKS UDP response must fit actual datagram bound.
                    if len(message)+3>65507:
                        continue
                    if transport and local_peer:
                        transport.sendto(b"\x00\x00\x00"+message,local_peer)
                        client.bytes_down+=len(message)
            workers=[asyncio.create_task(uplink()),asyncio.create_task(downlink())]
            done,_=await asyncio.wait(workers,return_when=asyncio.FIRST_COMPLETED)
            for task in done: task.result()
        except (BridgeError,OSError,asyncio.TimeoutError,ConnectionError,ValueError):
            pass
        finally:
            if stream is not None: stream.close()
            for task in workers: task.cancel()
            if workers: await asyncio.gather(*workers,return_exceptions=True)
            if flows.get(key) is pending: flows.pop(key,None)

    class LocalUDP(asyncio.DatagramProtocol):
        def datagram_received(self,packet,addr):
            nonlocal local_peer
            try:
                if (ipaddress.ip_address(addr[0])!=tcp_peer or (requested_port and addr[1]!=requested_port)
                        or (local_peer is not None and addr!=local_peer)):
                    return
                if len(packet)<5 or packet[:3]!=b"\x00\x00\x00" or packet[3]!=3 or len(packet)>65507:
                    return
                host,port,used=decode_address(packet,3)
                host=canonical_tor_hostname(host)
                if not 1<=port<=65535 or port in (53,853) or (port==443 and client.block_quic):
                    return
                data=packet[used:]
                message=encode_address(host,port)+data
                if not 0<len(data)<=65507 or len(message)>MAX_DATAGRAM:
                    return
            except (BridgeError,EgressDenied,ValueError):
                return
            local_peer=addr
            key=(host,port)
            pending=flows.get(key)
            if pending is None:
                if len(flows)>=MAX_ASSOCIATIONS:
                    return
                pending=flows[key]=asyncio.Queue(maxsize=FLOW_QUEUE)
                task=asyncio.create_task(flow(key,pending))
                tasks.add(task); task.add_done_callback(tasks.discard)
            try: pending.put_nowait(message)
            except asyncio.QueueFull: pass

    try:
        transport,_=await loop.create_datagram_endpoint(LocalUDP,local_addr=(writer.get_extra_info("sockname")[0],0))
        bound=transport.get_extra_info("sockname")
        writer.write(b"\x05\x00\x00"+encode_address(bound[0],bound[1]))
        await writer.drain()
        while await reader.read(1024):
            pass
    except (OSError,ConnectionError):
        pass
    finally:
        if transport is not None: transport.close()
        running=list(tasks)
        for task in running: task.cancel()
        if running: await asyncio.gather(*running,return_exceptions=True)
