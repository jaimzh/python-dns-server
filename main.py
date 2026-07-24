import socket 
import struct 

IP = "127.0.0.1"  
PORT = 53

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM )
sock.bind((IP, PORT))
print(f"DNS Server listening on {IP}:{PORT}...")

 
#b Our In-Memory DNS Database
DNS_RECORDS = {
    "google.com": "192.168.1.100",
    "example.com": "93.184.216.34",
    "localhost": "127.0.0.1",
}



while True: 
    try: 
        data, addr = sock.recvfrom(512)
        print(f"Received request from {addr}")
        
        #r Extract 12 byte header
        # we now have to unpack the 12 byte header from the socket data request using python's struct 
        header_bytes = data[0:12]
        
        if len(header_bytes) < 12:
            raise ValueError("Data too short to contain a valid 12-byte DNS header.")
        
        # so now we unpack which means converting to the binary or bytes to python number integars    
        # the ! means the format we are returning to must follow big enidian standard, which means read the bytes or convert the bytes foward from left to right 
        # the HHHHHHHshould basically means that, first H means HUGE, it says take the next 2 bytes and group  the into one positive 
        #unsigned number, so we are using 6 H's because if we were already working with 12 bytes then to make sure they are unsigned 
        # that is without negatives we commbine two of them so half of 12 is 6.  
        
        #the "!HHHHHH" means !: read from left to right, "H" group the 2 bytes into unsigned positive single number, 
        transaction_id, flags, qd_count, an_count, ns_count, ar_count = struct.unpack( "!HHHHHH", header_bytes) 
        
        #r Parse the Question Name  into Length Prefix label, so google.com to \x06 g o o g l e \x03 c o m \x00
        offset = 12 #header ends at byte 12, and questoin section starts here 
        labels = []
        
        while True: 
            length = data[offset]
            if length == 0:
                offset += 1
                break 
            
            label = data[offset + 1 : offset + 1 + length].decode('ascii') #this gets exactly google without the hexdec binary 
            labels.append(label)
            
            offset += 1 + length  # increment to get offset to start at well the next dot or hex dec so when it loops agaain we get com
        
        domain_name = ".".join(labels) 
        print(domain_name)
        
        #r so after the last hexdec offset \x00 we get query metadat so we extract that too 
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4  # Move offset past QTYPE and QCLASS, so this is the end of the Question section #offset- end of question 
        
        
        print(f"Domain Requested : {domain_name}")
        print(f"Query Type (QTYPE): {qtype}  (1 = A Record / IPv4)")
        print(f"Query Class      : {qclass}  (1 = IN / Internet)")
        
        
        #b -checking if the ip from the socket client, that qname is in our dnsrecodr 
        
        resolved_ip = DNS_RECORDS.get(domain_name.lower())
        
        if resolved_ip:
            print(f"[SUCCESS] Found IP for {domain_name}: {resolved_ip}")
        else:
             print(f"[NOT FOUND] No record for {domain_name}")
             
             
        #o Building Response answer header
        res_transaction_id = transaction_id
        res_flags = 0x8180
        res_qdcount = 1
        res_ancount = 1 if resolved_ip else 0
        res_nscount = 0
        res_arcount = 0
        
        response_header = struct.pack("!HHHHHH", res_transaction_id, res_flags, res_qdcount, res_ancount, res_nscount, res_arcount)
        
        #o repeating the question sectoin for the response question 
        
        full_question_section = data[12:offset] # slice from the begining of question to the end using #offset 
        response_question = full_question_section
        
        #o answer section, these seem like metadata of the answer
        response_answer = b"" #converting the strings to bytes, so this is an empty byte
        ans_pointer = 0xc00c # pointer to byte at 12 QName , yeahh the pointer address is always at index 12 hardcodd 
        ans_type= 1 # 1 = A Record (IPv4) The type of ip address format the dns resolver should return
        ans_class = 1  # 1 means  IN (Internet) 
        ans_ttl = 300  # 300seconds TTL,this will be a long unsigned format L
        ans_data_length = 4 # 4 bytes for an IPv4 address 
        
        if resolved_ip:
            answer_header = struct.pack('!HHHLH', ans_pointer, ans_type, ans_class, ans_ttl, ans_data_length)
            ip_bytes = socket.inet_aton(resolved_ip) #converting ip to bytes that dns understands 
            response_answer = answer_header + ip_bytes #The Metadata (12 bytes) + The Actual ip Answer (4 bytes)
            
            
        #o FINAL RESPONSE 
        response = response_header + response_question + response_answer
        
        sock.sendto(response, addr)
        print(f"[SENT] Sent response to {addr}")

        
        
        
    except KeyboardInterrupt: 
        print("\nShutting down server.")
        break
        