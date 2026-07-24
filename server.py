import socket 
import struct 


IP = "0.0.0.0"
PORT = 53
MY_COMPUTER_IP = ""

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP, PORT))
print(f" DNS Server listening on {IP}:{PORT}...")




DNS_RECORDS = {
    "mycoolapp.test": MY_COMPUTER_IP,
    "google.com": "192.168.1.100",
    "example.com": "93.184.216.34",
    "localhost": "127.0.0.1",
}

while 1: 
    try: 
        data, addr = sock.recvfrom(512)
        
        header_bytes = data[:12]
        
        if len(header_bytes) < 12:
            continue
        
        # Unpack the 12-byte header
        transaction_id, flags, qd_count, an_count, ns_count, ar_count = struct.unpack("!HHHHHH", header_bytes)
        
        offset = 12
        labels = []
        
        # Parse QNAME length-prefixed labels
        while True: 
            length = data[offset] 
            if length == 0:
                offset += 1
                break
            label = data[offset + 1 : offset + 1 + length].decode('ascii', errors='ignore')
            labels.append(label)
            offset += 1 + length
        
        domain_name = ".".join(labels)
        
        # Parse QTYPE & QCLASS
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        
        print(f"[REQUEST] Domain: '{domain_name}' from {addr[0]}:{addr[1]}")
        
        resolved_ip = DNS_RECORDS.get(domain_name.lower())
        
        if resolved_ip:
            print(f"  └─> [MATCH] Returning local IP {resolved_ip}")
            
            res_flags = 0x8180
            response_header = struct.pack("!HHHHHH", transaction_id, res_flags, 1, 1, 0, 0)
            

            response_question = data[12:offset]
            
            # Answer: Pointer to domain at byte 12 (0xc00c), Type A (1), Class IN (1), TTL 300s, Len 4
            answer_header = struct.pack('!HHHLH', 0xc00c, 1, 1, 300, 4)
            ip_bytes = socket.inet_aton(resolved_ip)
            response_answer = answer_header + ip_bytes
            
            response = response_header + response_question + response_answer
            sock.sendto(response, addr)
            
        else:
            print(f"  └─> [FORWARD] Unknown domain. Proxying query to 8.8.8.8...")
            forward_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            forward_sock.settimeout(2.0)
            try:
                forward_sock.sendto(data, ("8.8.8.8", 53))
                google_response, _ = forward_sock.recvfrom(512)
                sock.sendto(google_response, addr)
            except socket.timeout:
                print("  └─> [TIMEOUT] Forwarding to 8.8.8.8 timed out.")
            finally:
                forward_sock.close()
        
    except KeyboardInterrupt:
        print("\nShutting down DNS server.")
        break
    except Exception as e:
        print(f"Error processing query: {e}")