import socket
import struct
import random
import time
from collections import deque

class RawTCP:
    def _init_(self, source_ip, dest_ip, dest_port, source_port=None):
        # Initialize TCP connection parameters
        self.source_ip = source_ip
        self.dest_ip = dest_ip
        self.dest_port = dest_port
        self.source_port = source_port or random.randint(1024, 65535)
        
        # TCP state variables
        self.seq_num = random.randint(0, 2**32 - 1)  # Random initial sequence number
        self.ack_num = 0
        self.window_size = 65535
        self.connection_state = "CLOSED"  # CLOSED, SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED
        
        # Create raw socket (requires root privileges)
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            # Tell kernel not to add IP header (we'll build it ourselves)
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except PermissionError:
            print("Error: Root privileges required for raw sockets")
            raise
        
        # Buffer for received data
        self.receive_buffer = deque()
        self.expected_seq = 0

    def calculate_checksum(self, data):
        """Calculate TCP checksum for the packet"""
        # If length is odd, pad with zero
        if len(data) % 2 != 0:
            data += b'\x00'
        
        checksum = 0
        # Process 16-bit words
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word
        
        # Add pseudo-header (source IP, dest IP, protocol, TCP length)
        src_ip = socket.inet_aton(self.source_ip)
        dest_ip = socket.inet_aton(self.dest_ip)
        
        pseudo_header = struct.pack('!4s4sBBH', 
                                   src_ip, dest_ip, 0, socket.IPPROTO_TCP, len(data))
        
        # Calculate pseudo-header checksum
        for i in range(0, len(pseudo_header), 2):
            word = (pseudo_header[i] << 8) + pseudo_header[i + 1]
            checksum += word
        
        # Fold 32-bit checksum to 16 bits
        checksum = (checksum >> 16) + (checksum & 0xFFFF)
        checksum += (checksum >> 16)
        
        return ~checksum & 0xFFFF

    def create_tcp_header(self, flags, payload=b'', window=65535, urg_ptr=0):
        """Create TCP header with specified flags"""
        # TCP header fields
        source_port = self.source_port
        dest_port = self.dest_port
        seq_number = self.seq_num
        ack_number = self.ack_num
        data_offset = 5  # 5 * 4 = 20 bytes (header length without options)
        reserved = 0
        tcp_flags = flags
        
        # Build TCP header without checksum first
        tcp_header = struct.pack('!HHIIBBHHH', 
                                source_port, dest_port, seq_number, ack_number,
                                (data_offset << 4) | reserved, tcp_flags, window,
                                0, urg_ptr)  # 0 for checksum initially
        
        # Calculate and add checksum
        checksum = self.calculate_checksum(tcp_header + payload)
        tcp_header = struct.pack('!HHIIBBH', 
                                source_port, dest_port, seq_number, ack_number,
                                (data_offset << 4) | reserved, tcp_flags, window)
        tcp_header += struct.pack('H', checksum) + struct.pack('!H', urg_ptr)
        
        return tcp_header

    def create_ip_header(self, tcp_length):
        """Create IP header for the packet"""
        # IP header fields
        version = 4
        ihl = 5  # Internet Header Length (5 * 4 = 20 bytes)
        version_ihl = (version << 4) | ihl
        tos = 0  # Type of Service
        total_length = 20 + tcp_length  # IP header + TCP segment
        identification = random.randint(0, 65535)
        flags_fragment = 0x4000  # Don't fragment
        ttl = 64
        protocol = socket.IPPROTO_TCP
        checksum = 0  # Will calculate
        source_addr = socket.inet_aton(self.source_ip)
        dest_addr = socket.inet_aton(self.dest_ip)
        
        # Build IP header without checksum
        ip_header = struct.pack('!BBHHHBBH4s4s', 
                               version_ihl, tos, total_length, identification,
                               flags_fragment, ttl, protocol, checksum,
                               source_addr, dest_addr)
        
        # Calculate IP checksum
        checksum = self.calculate_ip_checksum(ip_header)
        ip_header = struct.pack('!BBHHHBBH4s4s', 
                               version_ihl, tos, total_length, identification,
                               flags_fragment, ttl, protocol, checksum,
                               source_addr, dest_addr)
        
        return ip_header

    def calculate_ip_checksum(self, header):
        """Calculate IP header checksum"""
        if len(header) % 2 != 0:
            header += b'\x00'
        
        checksum = 0
        for i in range(0, len(header), 2):
            word = (header[i] << 8) + header[i + 1]
            checksum += word
        
        checksum = (checksum >> 16) + (checksum & 0xFFFF)
        checksum += (checksum >> 16)
        return ~checksum & 0xFFFF

    def send_packet(self, flags, payload=b''):
        """Send TCP packet with specified flags and payload"""
        # Create TCP header
        tcp_header = self.create_tcp_header(flags, payload)
        
        # Create IP header
        ip_header = self.create_ip_header(len(tcp_header) + len(payload))
        
        # Combine headers and payload
        packet = ip_header + tcp_header + payload
        
        # Send packet
        self.sock.sendto(packet, (self.dest_ip, self.dest_port))
        
        # Update sequence number if we sent data
        if payload:
            self.seq_num += len(payload)
        elif flags & 0x02:  # SYN flag
            self.seq_num += 1
        elif flags & 0x01:  # FIN flag
            self.seq_num += 1

    def receive_packet(self, timeout=5):
        """Receive and parse TCP packet"""
        self.sock.settimeout(timeout)
        
        try:
            packet, addr = self.sock.recvfrom(65535)
        except socket.timeout:
            return None
        
        # Parse IP header (first 20 bytes)
        ip_header = packet[:20]
        ip_ihl_ver = ip_header[0]
        ip_ihl = (ip_ihl_ver & 0x0F) * 4
        
        # Extract TCP header (starts after IP header)
        tcp_header = packet[ip_ihl:ip_ihl + 20]
        
        # Parse TCP header
        (src_port, dest_port, seq_num, ack_num, offset_reserved_flags, 
         window, checksum, urg_ptr) = struct.unpack('!HHIIBBHHH', tcp_header[:18])
        
        # Extract flags
        flags = offset_reserved_flags & 0x3F
        
        # Extract data payload
        data_offset = (offset_reserved_flags >> 4) * 4
        payload = packet[ip_ihl + data_offset:]
        
        return {
            'src_ip': addr[0],
            'src_port': src_port,
            'dest_port': dest_port,
            'seq_num': seq_num,
            'ack_num': ack_num,
            'flags': flags,
            'window': window,
            'payload': payload
        }

    def connect(self):
        """Initiate TCP three-way handshake"""
        if self.connection_state != "CLOSED":
            raise Exception("Connection already in progress")
        
        print(f"Connecting to {self.dest_ip}:{self.dest_port}")
        
        # Send SYN packet
        print("Sending SYN")
        self.send_packet(0x02)  # SYN flag
        self.connection_state = "SYN_SENT"
        
        # Wait for SYN-ACK
        response = self.receive_packet(10)
        if not response or not (response['flags'] & 0x12):  # SYN-ACK flags
            raise Exception("No SYN-ACK received")
        
        print("Received SYN-ACK")
        self.ack_num = response['seq_num'] + 1
        self.expected_seq = response['seq_num'] + 1
        
        # Send ACK
        print("Sending ACK")
        self.send_packet(0x10)  # ACK flag
        self.connection_state = "ESTABLISHED"
        print("Connection established")

    def send(self, data):
        """Send data over established connection"""
        if self.connection_state != "ESTABLISHED":
            raise Exception("Connection not established")
        
        # Send data with PSH and ACK flags
        self.send_packet(0x18, data)  # PSH + ACK flags
        print(f"Sent {len(data)} bytes")

    def receive(self, timeout=10):
        """Receive data from connection"""
        if self.connection_state != "ESTABLISHED":
            raise Exception("Connection not established")
        
        response = self.receive_packet(timeout)
        if response:
            # Check if it's a data packet
            if response['flags'] & 0x18:  # PSH + ACK
                payload = response['payload']
                if payload:
                    # Update ACK number
                    self.ack_num = response['seq_num'] + len(payload)
                    # Send ACK for received data
                    self.send_packet(0x10)  # ACK flag
                    return payload
        return None

    def close(self):
        """Close TCP connection"""
        if self.connection_state != "ESTABLISHED":
            return
        
        print("Closing connection")
        
        # Send FIN
        self.send_packet(0x11)  # FIN + ACK flags
        self.connection_state = "FIN_WAIT"
        
        # Wait for FIN-ACK
        response = self.receive_packet(10)
        if response and (response['flags'] & 0x11):  # FIN + ACK
            self.ack_num = response['seq_num'] + 1
            # Send final ACK
            self.send_packet(0x10)  # ACK flag
        
        self.connection_state = "CLOSED"
        self.sock.close()
        print("Connection closed")

# Example usage
if _name_ == "_main_":
    # Note: This requires root privileges and a valid IP configuration
    try:
        # Create TCP connection
        tcp = RawTCP(
            source_ip="192.168.1.100",      # Your source IP
            dest_ip="93.184.216.34",        # example.com
            dest_port=80                    # HTTP port
        )
        
        # Establish connection
        tcp.connect()
        
        # Send HTTP GET request
        http_request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        tcp.send(http_request.encode())
        
        # Receive response
        response = tcp.receive()
        if response:
            print("Received response:")
            print(response.decode('utf-8', errors='ignore')[:500])
        
        # Close connection
        tcp.close()
        
    except Exception as e:
        print(f"Error: {e}")
        print("Note: This script requires root privileges and valid IP addresses")