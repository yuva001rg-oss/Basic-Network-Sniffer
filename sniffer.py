
from scapy.all import sniff, IP, TCP, UDP, ICMP

# Function to analyze packets
def analyze_packet(packet):

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        # Identify protocol
        if TCP in packet:
            protocol = "TCP"

        elif UDP in packet:
            protocol = "UDP"

        elif ICMP in packet:
            protocol = "ICMP"

        else:
            protocol = "Other"

        # Display packet information
        print("--------------------------------")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)
        print("Packet Size:", packet_size, "bytes")


# Main program
print("================================")
print("      BASIC NETWORK SNIFFER")
print("================================")

print("Starting packet capture...")
print("Capturing 10 packets...")

# Capture 10 IP packets
sniff(
    filter="ip",
    prn=analyze_packet,
    count=10,
    store=False
)

print("--------------------------------")
print("Packet capture completed!")
