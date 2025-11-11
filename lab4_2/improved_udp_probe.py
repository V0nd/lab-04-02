import socket, struct, select, sys, time

TARGET_HOST = "scanme.nmap.org" 
TARGET_PORT = 23
TIMEOUT_SEC = 2.0

def scan_udp_port(host, port, timeout):
    try:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)
        
        #raw socket 
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        raw_sock.setblocking(0) # Non-blocking for use with select

    except socket.error as e:
        print(f"Error creating sockets (Check if running as root/admin): {e}")
        return

    print(f"Scanning {host}:{port}...")

    udp_sock.sendto(b"\x00", (host, port))
    
    start_time = time.time()
    
    #list of sockets to monitor for incoming data
    monitor_socks = [udp_sock, raw_sock]

    while (time.time() - start_time) < timeout:
        time_left = timeout - (time.time() - start_time)
        if time_left <= 0:
            break

        # Wait for data on either socket
        ready_to_read, _, _ = select.select(monitor_socks, [], [], time_left)

        for sock in ready_to_read:
            if sock is udp_sock:
                try:
                    data, addr = udp_sock.recvfrom(1024)
                    print(f"Result: **OPEN** - Received service reply from {addr[0]}")
                    return
                except socket.error:
                    continue

            elif sock is raw_sock:
                packet, addr = raw_sock.recvfrom(1024)
                
                #we only care about packets from the target host
                if addr[0] != host:
                    continue

                #the IP header length is in the first byte (4 bits * 4)
                ip_header_len = (packet[0] & 0xF) * 4 
                
                # ICMP header starts after the IP header
                icmp_type = packet[ip_header_len]
                icmp_code = packet[ip_header_len + 1]

                #check for "Destination Unreachable" (Type 3) and "Port Unreachable" (Code 3)
                if icmp_type == 3 and icmp_code == 3:
                    print(f"Result: **CLOSED** - Received ICMP Port Unreachable from {addr[0]}")
                    return

    # If the loop completes without returning, it timed out
    print("Result: **OPEN|FILTERED**")


if __name__ == "__main__":
    scan_udp_port(TARGET_HOST, TARGET_PORT, TIMEOUT_SEC)